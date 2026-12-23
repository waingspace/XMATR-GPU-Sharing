use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, Semaphore};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::error::{Error, Result};
use crate::nodes;
use crate::protocol::{Message, MessageBody, NodeAck, MAX_LINE_BYTES};
use crate::registry::NodeRegistry;
use crate::tls::{cert_fingerprint_sha256, PeerCert};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Concurrent mTLS connections the node channel accepts (S11).
const MAX_CONNECTIONS: usize = 1024;

/// Run the mTLS node channel on a pre-bound listener. Each accepted connection
/// must complete a TLS handshake presenting a client certificate chained to
/// the configured CA; the first line must be a `NODE_REGISTER` that passes the
/// full identity-binding checks (B1).
pub async fn run(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    registry: NodeRegistry,
    db: Option<Arc<sqlx::PgPool>>,
    mut shutdown: broadcast::Receiver<()>,
) -> Result<()> {
    let bound = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_config);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    info!(addr = %bound, "node channel (mTLS) listening");
    loop {
        tokio::select! {
            _ = shutdown.recv() => break,
            accept = listener.accept() => {
                let (stream, peer) = accept?;
                let permit = match conn_sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        warn!(peer = %peer, "connection limit reached; dropping peer");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let registry = registry.clone();
                let db = db.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = handle_connection(stream, acceptor, registry, db).await {
                        // Connection-level security events: a failed TLS
                        // handshake or a read timeout is anomalous for an
                        // authenticated node channel and is logged at warn.
                        // Normal disconnects stay at debug. The raw error body
                        // is intentionally not echoed for the warn cases, to
                        // avoid logging any peer-supplied material.
                        match connection_end_severity(&e) {
                            ConnectionEndSeverity::WarnTls => {
                                warn!(peer = %peer, "node connection ended: TLS handshake failed")
                            }
                            ConnectionEndSeverity::WarnReadTimeout => {
                                warn!(peer = %peer, "node connection ended: read timed out")
                            }
                            ConnectionEndSeverity::Debug => {
                                debug!(peer = %peer, error = %e, "node connection ended")
                            }
                        }
                    }
                });
            }
        }
    }
    Ok(())
}

async fn read_line_capped<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut String,
) -> Result<usize> {
    buf.clear();
    let mut taken = (&mut *reader).take(MAX_LINE_BYTES as u64);
    let n = tokio::time::timeout(READ_TIMEOUT, taken.read_line(buf))
        .await
        .map_err(|_| Error::Protocol("node channel read timed out".into()))??;
    if n == 0 {
        return Ok(0);
    }
    if !buf.ends_with('\n') {
        return Err(Error::Protocol(
            "node channel line too long or truncated".into(),
        ));
    }
    Ok(n)
}

/// Severity a connection-end error is logged at. A failed TLS handshake
/// or a read timeout on the authenticated node channel is anomalous → warn;
/// everything else is a normal disconnect → debug.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConnectionEndSeverity {
    WarnTls,
    WarnReadTimeout,
    Debug,
}

/// Classify a connection-end error into [`ConnectionEndSeverity`]. The raw
/// error body is never echoed for the warn cases, so peer-supplied material
/// cannot leak into logs.
pub(crate) fn connection_end_severity(e: &Error) -> ConnectionEndSeverity {
    match e {
        Error::Tls(_) => ConnectionEndSeverity::WarnTls,
        Error::Protocol(msg) if msg.contains("read timed out") => {
            ConnectionEndSeverity::WarnReadTimeout
        }
        _ => ConnectionEndSeverity::Debug,
    }
}

async fn handle_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    registry: NodeRegistry,
    db: Option<Arc<sqlx::PgPool>>,
) -> Result<()> {
    // A failed TLS handshake (no client cert, untrusted CA, protocol error,
    // ...) surfaces from `acceptor.accept` as an io::Error. Map it to
    // `Error::Tls` so connection-end logging classifies it as a security
    // event at warn! instead of an ordinary io error at debug!.
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| Error::Tls("mTLS handshake timed out".into()))?
        .map_err(|e| Error::Tls(format!("mTLS handshake failed: {}", e.kind())))?;

    let (peer_cert_der, peer_fp) = {
        let (_, conn) = tls.get_ref();
        let certs = conn
            .peer_certificates()
            .ok_or_else(|| Error::Protocol("no peer certificate on mTLS connection".into()))?;
        (
            certs[0].as_ref().to_vec(),
            cert_fingerprint_sha256(certs[0].as_ref()),
        )
    };
    let peer = PeerCert::from_der(&peer_cert_der)?;

    let (r, w) = tokio::io::split(tls);
    let mut reader = BufReader::new(r);
    let mut line = String::new();

    read_line_capped(&mut reader, &mut line).await?;
    let msg: Message = serde_json::from_str(line.trim())?;
    msg.check_protocol_version().map_err(|e| {
        warn!(error = %e, "security: registration rejected (protocol version)");
        e
    })?;
    let registration_message_id = msg.message_id.clone();
    let node_info = match msg.body {
        MessageBody::NodeRegister(reg) => *reg,
        other => {
            return Err(Error::Protocol(format!(
                "expected NODE_REGISTER, got {:?}",
                other
            )));
        }
    };

    // ---- B1: identity binding checks ----
    // S14: require explicit clientAuth EKU (rustls treats it as required-if-present).
    if !peer.client_auth {
        warn!(
            node_id = %node_info.node_id,
            "security: registration rejected (cert missing clientAuth EKU)"
        );
        return Err(Error::Protocol(
            "peer certificate does not include clientAuth EKU".into(),
        ));
    }
    // ② CN == node_id: binds the CA-signed certificate to the node identity.
    match peer.common_name.as_deref() {
        Some(cn) if cn == node_info.node_id => {}
        _ => {
            warn!(
                declared = %node_info.node_id,
                cert_cn = ?peer.common_name,
                "security: registration rejected (cert CN != node_id)"
            );
            return Err(Error::Protocol(
                "peer certificate CN does not match node_id".into(),
            ));
        }
    }
    // ① declared fingerprint must match the peer cert re-derived SHA-256.
    if node_info.cert_fingerprint != peer_fp {
        warn!(
            node_id = %node_info.node_id,
            "security: registration rejected (cert fingerprint mismatch)"
        );
        return Err(Error::Protocol(format!(
            "cert fingerprint mismatch: peer={peer_fp} payload={}",
            node_info.cert_fingerprint
        )));
    }
    // ③ declared serial must match the peer cert serial.
    if node_info.cert_serial.to_lowercase() != peer.serial_hex.to_lowercase() {
        warn!(
            node_id = %node_info.node_id,
            "security: registration rejected (cert serial mismatch)"
        );
        return Err(Error::Protocol(format!(
            "cert serial mismatch: peer={} payload={}",
            peer.serial_hex, node_info.cert_serial
        )));
    }
    // ② signature over the payload must verify with the ed25519 public key
    // embedded in node_id.
    if let Err(e) = node_info.verify_signature() {
        warn!(node_id = %node_info.node_id, error = %e, "security: registration rejected (bad signature)");
        return Err(e.into());
    }

    // B3: an explicitly revoked node (nodes.revoked_at set out-of-band by an
    // operator) must not be admitted, even with a valid, unexpired cert. Fail
    // closed: without a DB the revocation state cannot be verified, so the
    // registration is rejected rather than admitted; a check error also
    // rejects rather than admitting.
    let pool = db.as_ref().ok_or_else(|| {
        warn!(
            node_id = %node_info.node_id,
            "security: registration rejected (revocation check unavailable: no DB)"
        );
        Error::Protocol("revocation check unavailable".into())
    })?;
    match nodes::get_revoked_at(pool, &node_info.node_id).await {
        Ok(Some(revoked_at)) => {
            warn!(
                node_id = %node_info.node_id,
                revoked_at = %revoked_at,
                "security: registration rejected (node is revoked)"
            );
            return Err(Error::Protocol("node is revoked".into()));
        }
        Ok(None) => {}
        Err(e) => {
            warn!(
                node_id = %node_info.node_id,
                error = %e,
                "security: revocation check failed; rejecting registration"
            );
            return Err(Error::Protocol("revocation check failed".into()));
        }
    }

    let node_id = node_info.node_id.clone();
    let cert_not_after = peer.not_after;
    let reg_snapshot = node_info.clone();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    // Queue ACK before registry publication so leases cannot overtake it; the writer starts after persistence.
    tx.send(Message::new(MessageBody::NodeAck(Box::new(NodeAck {
        message_id: registration_message_id,
        accepted: true,
    }))))
    .map_err(|_| Error::Protocol("registration ACK channel closed".into()))?;
    // B1: registry rejects a different fingerprint hijacking the same node_id.
    let conn_id = registry.register(node_info, tx).await.map_err(|e| {
        warn!(node_id = %node_id, error = %e, "security: registration rejected");
        e
    })?;

    if let Err(e) = nodes::upsert_registration(pool, &reg_snapshot, cert_not_after).await {
        registry.remove_registration(&node_id, conn_id).await;
        warn!(
            node_id = %node_id,
            error = %e,
            "registration rejected: failed to persist node registration"
        );
        return Err(e);
    }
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
        let n = read_line_capped(&mut reader, &mut line).await?;
        if n == 0 {
            break;
        }
        match serde_json::from_str::<Message>(line.trim()) {
            Ok(m) => match m.body {
                MessageBody::Heartbeat(hb) => {
                    // A heartbeat is only trusted for the node that
                    // authenticated this connection. A peer declaring a
                    // different node_id is trying to mutate another node's
                    // registry/DB state — reject it and close the channel.
                    if hb.node_id != node_id {
                        warn!(
                            declared = %hb.node_id,
                            authenticated = %node_id,
                            "security: heartbeat node_id mismatch; closing connection"
                        );
                        return Err(Error::Protocol(
                            "heartbeat node_id does not match authenticated node".into(),
                        ));
                    }
                    debug!(node_id = %node_id, "heartbeat");
                    if let Some(pool) = &db {
                        let _ = nodes::touch_heartbeat(pool, &node_id, hb.healthy).await;
                    }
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

    // S8: only mark offline if this connection still owns the entry.
    registry.mark_offline(&node_id, conn_id).await;
    if let Some(pool) = &db {
        let _ = nodes::mark_offline(pool, &node_id).await;
    }
    let _ = writer_handle.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_handshake_errors_are_warn() {
        // Both the handshake-timeout path and the acceptor.accept failure path
        // (no client cert, untrusted CA, ...) map to Error::Tls → warn.
        assert_eq!(
            connection_end_severity(&Error::Tls("mTLS handshake timed out".into())),
            ConnectionEndSeverity::WarnTls
        );
        assert_eq!(
            connection_end_severity(&Error::Tls("peer sent no certificates".into())),
            ConnectionEndSeverity::WarnTls
        );
    }

    #[test]
    fn read_timeout_is_warn_but_other_protocol_errors_are_debug() {
        assert_eq!(
            connection_end_severity(&Error::Protocol("node channel read timed out".into())),
            ConnectionEndSeverity::WarnReadTimeout
        );
        assert_eq!(
            connection_end_severity(&Error::Protocol(
                "expected NODE_REGISTER, got Heartbeat".into()
            )),
            ConnectionEndSeverity::Debug
        );
    }

    #[test]
    fn io_and_other_errors_are_debug() {
        assert_eq!(
            connection_end_severity(&Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "peer reset"
            ))),
            ConnectionEndSeverity::Debug
        );
        assert_eq!(
            connection_end_severity(&Error::NotFound("task".into())),
            ConnectionEndSeverity::Debug
        );
    }
}
