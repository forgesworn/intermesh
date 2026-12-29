//! Byte streams to radio hardware: TCP API (`host:port`) or 115200-baud raw Unix serial.

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

/// Outbound byte sink to a connected radio.
pub enum Writer {
    Tcp(OwnedWriteHalf),
    Serial(Arc<std::fs::File>),
}

/// Inbound byte source from a connected radio.
pub enum Reader {
    Tcp(OwnedReadHalf),
    Serial(UnboundedReceiver<Vec<u8>>),
}

impl Reader {
    pub async fn next(&mut self, buf: &mut [u8]) -> Option<Vec<u8>> {
        match self {
            Self::Tcp(r) => match r.read(buf).await {
                Ok(n) if n > 0 => Some(buf[..n].to_vec()),
                _ => None,
            },
            Self::Serial(rx) => rx.recv().await,
        }
    }
}

impl Writer {
    pub async fn write(&mut self, bytes: Vec<u8>) -> bool {
        match self {
            Self::Tcp(stream) => stream.write_all(&bytes).await.is_ok(),
            Self::Serial(file) => {
                let file = file.clone();
                tokio::task::spawn_blocking(move || std::io::Write::write_all(&mut &*file, &bytes))
                    .await
                    .is_ok_and(|res| res.is_ok())
            }
        }
    }

    #[must_use]
    pub fn is_serial(&self) -> bool {
        matches!(self, Self::Serial(_))
    }
}

/// Opens a radio byte stream over USB serial (when `serial` is `Some`) or TCP (`host`).
pub async fn open(host: Option<&str>, serial: Option<&str>) -> Result<(Reader, Writer), String> {
    match (serial, host) {
        (Some(path), _) => {
            let path_owned = path.to_string();
            let file = tokio::task::spawn_blocking(move || serial::open_device(&path_owned))
                .await
                .map_err(|e| format!("serial open join error: {e}"))?
                .map_err(|e| format!("failed to open serial '{path}': {e}"))?;
            let file = Arc::new(file);
            let (tx, rx) = unbounded_channel();
            let reader_file = file.clone();
            std::thread::spawn(move || serial::pump(&reader_file, &tx));
            Ok((Reader::Serial(rx), Writer::Serial(file)))
        }
        (None, Some(addr)) => {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("failed to connect TCP '{addr}': {e}"))?;
            let _ = stream.set_nodelay(true);
            let (r, w) = stream.into_split();
            Ok((Reader::Tcp(r), Writer::Tcp(w)))
        }
        (None, None) => Err("neither serial nor host configured".into()),
    }
}

#[cfg(unix)]
mod serial {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    use tokio::sync::mpsc::UnboundedSender;

    pub fn open_device(path: &str) -> std::io::Result<std::fs::File> {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(path)?;
        let fd = f.as_raw_fd();
        // SAFETY: `fd` is a valid open file descriptor owned by `f` for the duration of this
        // block, and `termios` is initialised via `zeroed` + `tcgetattr` before modification.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut t) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::cfmakeraw(&mut t);
            libc::cfsetspeed(&mut t, libc::B115200);
            t.c_cflag = (t.c_cflag | libc::CLOCAL | libc::CREAD) & !libc::HUPCL;
            t.c_cc[libc::VMIN] = 0;
            t.c_cc[libc::VTIME] = 5;
            if libc::tcsetattr(fd, libc::TCSANOW, &t) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Assert DTR without toggling RTS so native ESP32-S3 USB-Serial/JTAG
            // boards answer cleanly while CP2102 bridges avoid auto-reset.
            let dtr: libc::c_int = libc::TIOCM_DTR;
            let _ = libc::ioctl(fd, libc::TIOCMBIS, &dtr);
            libc::tcflush(fd, libc::TCIOFLUSH);
        }
        Ok(f)
    }

    pub fn pump(f: &std::fs::File, tx: &UnboundedSender<Vec<u8>>) {
        let mut buf = [0u8; 1024];
        loop {
            match (&*f).read(&mut buf) {
                Ok(0) => {
                    if tx.is_closed() {
                        return;
                    }
                }
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }
}

#[cfg(not(unix))]
mod serial {
    use tokio::sync::mpsc::UnboundedSender;
    pub fn open_device(_path: &str) -> std::io::Result<std::fs::File> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "serial devices require Unix termios",
        ))
    }
    pub fn pump(_f: &std::fs::File, _tx: &UnboundedSender<Vec<u8>>) {}
}
