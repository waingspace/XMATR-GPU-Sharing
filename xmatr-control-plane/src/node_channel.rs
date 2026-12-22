use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::error::{Error, Result};
use crate::protocol::{Message, MessageBody};
use crate::registry::NodeRegistry;
use crate::tls::cert_fingerprint_sha256;

/// Run the mTLS node channel on a pre-bound listener. Each accepted connection
/// must complete a TLS handshake presenting a client certificate chained to
/// the configured CA; the first line must be a `NODE_REGISTER` whose
/// `cert_fingerprint` matches the peer certificate.
pub async fn run(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    registry: NodeRegistry,
    mut shutdown: broadcast::Receiver<()>,
) -> Result<()> {
    let bound = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_config);
    info!(addr = %bound, "node channel (mTLS) listening");
    loop {
        tokio::select! {
            _ = shutdown.recv() => break,
            accept = listener.accept() => {
                let (stream, peer) = accept?;
                let acceptor = acceptor.clone();
                let registry = registry.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, acceptor, registry).await {
                        debug!(peer = %peer, error = %e, "node connection ended");
                    }
                });
            }
        }
    }
    Ok(())
}

async fn handle_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    registry: NodeRegistry,
) -> Result<()> {
    let tls = acceptor.accept(stream).await?;
    let peer_fp = {
        let (_, conn) = tls.get_ref();
        let certs = conn
            .peer_certificates()
            .ok_or_else(|| Error::Protocol("no peer certificate on mTLS connection".into()))?;
        cert_fingerprint_sha256(certs[0].as_ref())
    };

    let (r, w) = tokio::io::split(tls);
    let mut reader = BufReader::new(r);
    let mut line = String::new();

    reader.read_line(&mut line).await?;
    let msg: Message = serde_json::from_str(line.trim())?;
    let node_info = match msg.body {
        MessageBody::NodeRegister(reg) => *reg,
        other => {
            return Err(Error::Protocol(format!(
                "expected NODE_REGISTER, got {:?}",
                other
            )));
        }
    };
    if node_info.cert_fingerprint != peer_fp {
        return Err(Error::Protocol(format!(
            "cert fingerprint mismatch: peer={peer_fp} payload={}",
            node_info.cert_fingerprint
        )));
    }

    let node_id = node_info.node_id.clone();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    registry.register(node_info, tx);
    info!(node_id = %node_id, "node registered");

    let mut writer = w;
    let writer_handle = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let mut s = match serde_json::to_string(&msg) {
                Ok(s) => s,
                Err(_) => continue,
            };
            s.push('\n');
            if writer.write_all(s.as_bytes()).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        }
    });

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        match serde_json::from_str::<Message>(line.trim()) {
            Ok(m) => match m.body {
                MessageBody::Heartbeat(hb) => {
                    debug!(node_id = %hb.node_id, "heartbeat");
                }
                MessageBody::TaskComplete(tc) => {
                    info!(task_id = %tc.task_id, status = %tc.status, "task complete reported");
                }
                other => {
                    debug!(?other, "ignored inbound message");
                }
            },
            Err(e) => warn!(error = %e, "malformed message from node"),
        }
    }

    registry.mark_offline(&node_id);
    let _ = writer_handle.await;
    Ok(())
}
