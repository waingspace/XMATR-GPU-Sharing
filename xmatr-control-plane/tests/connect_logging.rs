mod common;

use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_rustls::TlsConnector;

use xmatr_control_plane::node_channel;
use xmatr_control_plane::registry::NodeRegistry;
use xmatr_control_plane::tls;

/// Shared buffer the capturing tracing layer appends formatted log lines to.
#[derive(Clone)]
struct BufWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for BufWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
    type Writer = BufWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn capture_buffer() -> Arc<Mutex<Vec<u8>>> {
    static BUF: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    BUF.get_or_init(|| Arc::new(Mutex::new(Vec::new()))).clone()
}

/// Install a global tracing subscriber that writes WARN+ events into the shared
/// buffer, exactly once for the process. Other tests in this binary do not
/// install a subscriber, so this is the only global default.
fn install_capture() {
    use std::sync::Once;
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(BufWriter(capture_buffer()))
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

/// Snapshot the captured log bytes since `before` as an owned `String`. The
/// mutex guard is dropped before returning, so no lock is ever held across an
/// `.await` in the caller.
fn captured_since(before: usize) -> String {
    let arc = capture_buffer();
    let buf = arc.lock().unwrap();
    String::from_utf8_lossy(&buf[before..]).to_string()
}

/// A client that presents no certificate must fail the server-side mTLS
/// handshake, and that failure must be logged at `warn!` (B1 / 08) rather than
/// `debug!`. The raw error body is intentionally not echoed, so peer-supplied
/// material cannot leak into the log line.
#[tokio::test]
async fn failed_tls_handshake_logs_warn_not_debug() {
    install_capture();

    let certs = common::make_certs();
    tls::install_default_provider();
    let tls_config = tls::build_server_config(
        certs.ca_pem.as_bytes(),
        certs.server_cert_pem.as_bytes(),
        certs.server_key_pem.as_bytes(),
        true, // require a client certificate
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
    let registry = NodeRegistry::new();
    tokio::spawn(async move {
        let _ = node_channel::run(listener, tls_config, registry, None, shutdown_rx).await;
    });

    // Wait until the listener is accepting.
    let ready = std::time::Instant::now();
    while ready.elapsed() < Duration::from_secs(2) {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let arc = capture_buffer();
    let before = arc.lock().unwrap().len();
    drop(arc);

    // Connect trusting the server CA but presenting NO client certificate. The
    // server requires client auth, so the handshake fails server-side.
    let no_auth =
        xmatr_protocol::cert::build_client_config_no_auth(certs.ca_pem.as_bytes()).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let _ = TlsConnector::from(no_auth).connect(name, tcp).await;

    // Poll the captured log until the warn line appears.
    let mut found = false;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        if captured_since(before).contains("TLS handshake failed") {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let text = captured_since(before);

    assert!(
        found,
        "expected a warn 'TLS handshake failed' line, captured since connect:\n{text}"
    );
    assert!(
        text.lines()
            .any(|l| l.contains("WARN") && l.contains("TLS handshake failed")),
        "handshake failure was not logged at WARN, captured:\n{text}"
    );

    let _ = shutdown_tx.send(());
}
