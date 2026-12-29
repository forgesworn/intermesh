#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use intermesh::check::run_check_with_options;
use intermesh::cli_ops::{cmd_init, cmd_ports, cmd_probe, cmd_status};
use intermesh::config::{check_owner_only_file, Config};
use intermesh::daemon;
use intermesh_core::wire::nostr::encode_npub;
use intermesh_nostr::event::sign_event;
use intermesh_nostr::identity::{
    create_full_proof, encode_nsec, generate_secret, pubkey_from_secret, to_nip78_unsigned_event,
    NsecTreeRoot,
};
use serde::Serialize;
use zeroize::Zeroizing;

fn print_help() {
    println!(
        "intermesh {} — Meshtastic, MeshCore, and Nostr bridge\n\n\
         Usage:\n  \
           intermesh run --config <config.toml>\n  \
           intermesh check --config <config.toml> [--verbose] [--json]\n  \
           intermesh status --config <config.toml> [--json]\n  \
           intermesh ports [--json]\n  \
           intermesh probe (--meshtastic <serial|host> | --meshcore <serial|host>) [--json]\n  \
           intermesh init --mode <local|solo-mt|solo-mc|cross-country> --out <path> [--mt-serial <p> | --mt-host <h>] [--mc-serial <p> | --mc-host <h>] [--relay <url>] [--nsec-file <p>] [--force]\n  \
           intermesh keygen [--out <file>] [--print-nsec] [--json]\n  \
           intermesh derive --persona <name> [--index <n>] (--nsec-file <file> | --nsec-env <VAR>) [--out <file>] [--print-proof] [--json]\n  \
           intermesh --version\n  \
           intermesh --help",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "--version" | "-V" => {
            println!("intermesh {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        "run" => cmd_run(&args[1..]).await,
        "--config" | "-c" => cmd_run(&args).await,
        "check" => cmd_check(&args[1..]).await,
        "status" => cmd_status(&args[1..]),
        "ports" => cmd_ports(&args[1..]),
        "probe" => cmd_probe(&args[1..]).await,
        "init" => cmd_init(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "derive" => cmd_derive(&args[1..]),
        other => {
            eprintln!("unknown command '{other}'; run 'intermesh --help'");
            ExitCode::from(2)
        }
    }
}

fn parse_config_arg(args: &[String]) -> Result<PathBuf, String> {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing path after --config".to_string())?;
                return Ok(PathBuf::from(val));
            }
            _ => i += 1,
        }
    }
    Err("expected --config <path>".into())
}

async fn cmd_run(args: &[String]) -> ExitCode {
    let path = match parse_config_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let cfg = match Config::load_file(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::from(1);
        }
    };

    let handle = match daemon::start(cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("startup error: {e}");
            return ExitCode::from(1);
        }
    };

    if let Some(npub) = &handle.nostr_npub {
        eprintln!("intermesh active (nostr identity: {npub})");
    } else {
        eprintln!("intermesh active (local mesh mode)");
    }

    if let Err(e) = wait_for_shutdown_signal().await {
        eprintln!("signal wait error: {e}");
    }
    if let Err(e) = handle.shutdown().await {
        eprintln!("shutdown error: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        res = tokio::signal::ctrl_c() => res,
        _ = term.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}

async fn cmd_check(args: &[String]) -> ExitCode {
    let mut config_path: Option<PathBuf> = None;
    let mut verbose = false;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing path after --config");
                    return ExitCode::from(2);
                };
                config_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--verbose" | "-v" => {
                verbose = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => {
                eprintln!("unknown option '{other}' for 'check'");
                return ExitCode::from(2);
            }
        }
    }

    let Some(path) = config_path else {
        eprintln!("error: expected --config <path>");
        return ExitCode::from(2);
    };
    let report = run_check_with_options(&path, verbose).await;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        report.print();
    }
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[derive(Serialize)]
struct KeygenJson<'a> {
    npub: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    nsec: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_file: Option<String>,
}

fn cmd_keygen(args: &[String]) -> ExitCode {
    let mut out_path: Option<PathBuf> = None;
    let mut print_nsec = false;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing path after --out");
                    return ExitCode::from(2);
                };
                out_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--print-nsec" => {
                print_nsec = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => {
                eprintln!("unknown option '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    let sk = generate_secret();
    let pk = match pubkey_from_secret(&sk) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("keygen error: {e}");
            return ExitCode::from(1);
        }
    };
    let nsec = encode_nsec(&sk);
    let npub = encode_npub(&pk);

    if let Some(path) = &out_path {
        if let Err(e) = write_secret_file(path, &nsec) {
            eprintln!("failed to write '{}': {e}", path.display());
            return ExitCode::from(1);
        }
        if !json {
            println!("wrote owner-only nsec file: {}", path.display());
        }
    }
    if json {
        let out = KeygenJson {
            npub: &npub,
            nsec: (print_nsec || out_path.is_none()).then_some(&*nsec),
            out_file: out_path.as_ref().map(|p| p.display().to_string()),
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("npub: {npub}");
        if print_nsec || out_path.is_none() {
            println!("nsec: {}", *nsec);
        }
    }
    ExitCode::SUCCESS
}

#[derive(Serialize)]
struct DeriveJson<'a> {
    master_npub: &'a str,
    persona: &'a str,
    index: u32,
    child_npub: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nip78_proof_event: Option<serde_json::Value>,
}

fn cmd_derive(args: &[String]) -> ExitCode {
    let mut persona: Option<String> = None;
    let mut index: u32 = 0;
    let mut nsec_file: Option<PathBuf> = None;
    let mut nsec_env: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut print_proof = false;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--persona" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing value after --persona");
                    return ExitCode::from(2);
                };
                persona = Some(v.clone());
                i += 2;
            }
            "--index" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing value after --index");
                    return ExitCode::from(2);
                };
                match v.parse::<u32>() {
                    Ok(n) => index = n,
                    Err(_) => {
                        eprintln!("invalid --index '{v}'");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--nsec-file" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing path after --nsec-file");
                    return ExitCode::from(2);
                };
                nsec_file = Some(PathBuf::from(v));
                i += 2;
            }
            "--nsec-env" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing var name after --nsec-env");
                    return ExitCode::from(2);
                };
                nsec_env = Some(v.clone());
                i += 2;
            }
            "--out" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing path after --out");
                    return ExitCode::from(2);
                };
                out_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--print-proof" => {
                print_proof = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => {
                eprintln!("unknown option '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    let Some(persona_name) = persona else {
        eprintln!("--persona <name> is required");
        return ExitCode::from(2);
    };

    let raw_nsec: Zeroizing<String> = match (nsec_file, nsec_env) {
        (Some(path), None) => {
            if let Err(e) = check_owner_only_file(&path, "--nsec-file") {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
            match fs::read_to_string(&path) {
                Ok(text) => Zeroizing::new(text.trim().to_string()),
                Err(e) => {
                    eprintln!("failed to read '{}': {e}", path.display());
                    return ExitCode::from(1);
                }
            }
        }
        (None, Some(var)) => match std::env::var(&var) {
            Ok(v) => Zeroizing::new(v.trim().to_string()),
            Err(_) => {
                eprintln!("environment variable '{var}' is not set");
                return ExitCode::from(1);
            }
        },
        _ => {
            eprintln!("specify exactly one of --nsec-file or --nsec-env");
            return ExitCode::from(2);
        }
    };

    let root = match NsecTreeRoot::from_nsec(&raw_nsec) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invalid root nsec: {e}");
            return ExitCode::from(1);
        }
    };
    let child = match root.derive_persona(&persona_name, Some(index)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("derive error: {e}");
            return ExitCode::from(1);
        }
    };

    let child_nsec = child.nsec();
    if let Some(path) = &out_path {
        if let Err(e) = write_secret_file(path, &child_nsec) {
            eprintln!("failed to write '{}': {e}", path.display());
            return ExitCode::from(1);
        }
        if !json {
            println!("wrote derived persona nsec: {}", path.display());
        }
    }

    let proof_value = if print_proof {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let proof = match create_full_proof(&root, &child) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("proof error: {e}");
                return ExitCode::from(1);
            }
        };
        let unsigned = match to_nip78_unsigned_event(&proof, now) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("NIP-78 build error: {e}");
                return ExitCode::from(1);
            }
        };
        let signed = match sign_event(
            root.master_secret(),
            unsigned.created_at,
            unsigned.kind,
            unsigned.tags,
            unsigned.content,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("NIP-78 sign error: {e}");
                return ExitCode::from(1);
            }
        };
        Some(serde_json::to_value(&signed).unwrap_or_default())
    } else {
        None
    };

    if json {
        let out = DeriveJson {
            master_npub: root.master_npub(),
            persona: &persona_name,
            index: child.index,
            child_npub: &child.npub,
            out_file: out_path.as_ref().map(|p| p.display().to_string()),
            nip78_proof_event: proof_value,
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("master_npub: {}", root.master_npub());
        println!("persona: {} (index {})", persona_name, child.index);
        println!("child_npub: {}", child.npub);
        if let Some(val) = proof_value {
            println!("nip78_proof_event: {val}");
        }
    }

    ExitCode::SUCCESS
}

fn write_secret_file(path: &Path, secret: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir '{}': {e}", parent.display()))?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| e.to_string())?;
    writeln!(file, "{secret}").map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())
}
