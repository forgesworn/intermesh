#![forbid(unsafe_code)]

use std::process::ExitCode;

fn print_help() {
    println!(
        "intermesh {} — Meshtastic, MeshCore, and Nostr bridge\n\n\
         Usage:\n  \
           intermesh --version\n  \
           intermesh --help\n\n\
         Status: Phase 2 (intermesh-core codecs and translators) is built.\n\
         Serial/TCP radio connectors, Nostr relay I/O, and daemon routing arrive in Phases 3-5.",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") | Some("-V") => {
            println!("intermesh {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help") | Some("-h") | None => {
            print_help();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown argument '{other}'; run 'intermesh --help'");
            ExitCode::from(2)
        }
    }
}
