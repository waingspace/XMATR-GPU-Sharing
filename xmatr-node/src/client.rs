use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};
use xmatr_protocol::cert::install_default_provider;
use xmatr_protocol::protocol::{Message, MessageBody, PROTOCOL_VERSION};

use crate::cert::LoadedCert;
use crate::error::{Error, Result};
use crate::identity::NodeIdentity;
use crate::register::build_register_message;

const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// A connected, registered node session over the mTLS control-plane channel.
pub struct NodeClient {
    stream: BufReader<TlsStream<TcpStream>>,
    identity: Arc<NodeIdentity>,
    heartbeat_interval: Duration,
}

impl NodeClient {
    /// Connect to the control plane's mTLS node channel, send a signed
    /// `NODE_REGISTER`, and wait for its matching accepted `NODE_ACK`.
    pub async fn connect(
        addr: &str,
        ca_cert_pem: &[u8],
        cert: &LoadedCert,
        identity: Arc<NodeIdentity>,
        hostname: &str,
        heartbeat_interval: Duration,
    ) -> Result<Self> {
        install_default_provider();
        let client_cfg =
            xmatr_protocol::cert::build_client_config(ca_cert_pem, &cert.cert_pem, &cert.key_pem)?;

        // The node must present a certificate whose CN equals its node_id (B1
        // check ②). Validate locally before connecting so a mis-provisioned
        // cert fails fast with a clear error instead of a vague TLS reject.
        if cert.common_name.as_deref() != Some(identity.node_id.as_str()) {
            return Err(Error::Config(format!(
                "cert CN {:?} does not match node_id {}; re-provision the node cert",
                cert.common_name, identity.node_id
            )));
        }
        // Consistency: the declared fingerprint must be derivable from the cert
        // we are actually presenting, and the node_id must embed our public key.
        if !identity.verify_self_consistency() {
            return Err(Error::Identity(
                "node_id does not embed this identity's public key".into(),
            ));
        }

        let tcp = TcpStream::connect(addr).await?;
        let connector = TlsConnector::from(client_cfg);
        // SNI must be the host the server cert is issued for — derived from the
        // configured address, never a hardcoded fallback, so a mismatched cert
        // (wrong host) fails the TLS handshake instead of silently connecting.
        let host = parse_host(addr)?;
        let server_name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|e| Error::Tls(format!("invalid server name: {e}")))?;
        let tls = connector.connect(server_name, tcp).await?;
        let mut stream = BufReader::new(tls);

        let msg = build_register_message(
            &identity,
            cert,
            hostname,
            heartbeat_interval.as_secs().max(1),
        );
        write_message(&mut stream, &msg).await?;
        debug!(node_id = %identity.node_id, "NODE_REGISTER sent");
        await_registration_ack(&mut stream, &msg.message_id).await?;
        info!(node_id = %identity.node_id, "node registration accepted");

        Ok(Self {
            stream,
            identity,
            heartbeat_interval,
        })
    }

    /// Send one heartbeat. Returns Ok on success.
    pub async fn send_heartbeat(&mut self, healthy: bool) -> Result<()> {
        let hb = Message::new(MessageBody::Heartbeat(Box::new(
            xmatr_protocol::protocol::Heartbeat {
                node_id: self.identity.node_id.clone(),
                healthy,
            },
        )));
        write_message(&mut self.stream, &hb).await
    }

    /// Read the next line-delimited message from the channel (e.g. a
    /// `LEASE_ASSIGN`). Returns `Ok(None)` on clean EOF.
    pub async fn read_message(&mut self) -> Result<Option<Message>> {
        read_message_from(&mut self.stream).await
    }

    /// Run the session loop: dispatch received leases and emit heartbeats until
    /// the channel closes. Skeleton: leases are accepted and logged; execution
    /// (Supervisor/Runtime) lands in WP-4.
    pub async fn run(mut self) -> Result<()> {
        info!(
            node_id = %self.identity.node_id,
            protocol = PROTOCOL_VERSION,
            "node session started"
        );
        let mut heartbeat = tokio::time::interval(self.heartbeat_interval);
        loop {
            tokio::select! {
                _ = heartbeat.tick() => {
                    if let Err(e) = self.send_heartbeat(true).await {
                        warn!(error = %e, "heartbeat send failed");
                        return Err(e);
                    }
                    debug!("heartbeat sent");
                }
                msg = self.read_message() => {
                    match msg? {
                        Some(m) => self.handle_message(m).await?,
                        None => {
                            info!("control plane closed the channel");
                            return Ok(());
                        }
                    }
                }
            }
        }
    }

    async fn handle_message(&mut self, msg: Message) -> Result<()> {
        match msg.body {
            MessageBody::LeaseAssign(lease) => {
                info!(
                    task_id = %lease.task_id,
                    attempt_id = %lease.attempt_id,
                    "LEASE_ASSIGN received (skeleton: execution lands in WP-4)"
                );
            }
            MessageBody::NodeAck(ack) => {
                debug!(message_id = %ack.message_id, accepted = ack.accepted, "NODE_ACK");
            }
            other => {
                debug!(?other, "ignored message from control plane");
            }
        }
        Ok(())
    }
}

async fn await_registration_ack<S: AsyncBufReadExt + Unpin>(
    stream: &mut S,
    register_message_id: &str,
) -> Result<()> {
    let msg = read_message_from(stream).await?.ok_or_else(|| {
        Error::Protocol("control plane closed the channel before registration ACK".into())
    })?;
    msg.check_protocol_version()?;
    match msg.body {
        MessageBody::NodeAck(ack) if ack.message_id != register_message_id => {
            Err(Error::Protocol(format!(
                "registration ACK message_id mismatch: expected {register_message_id}, got {}",
                ack.message_id
            )))
        }
        MessageBody::NodeAck(ack) if !ack.accepted => Err(Error::Protocol(
            "node registration rejected by control plane".into(),
        )),
        MessageBody::NodeAck(_) => Ok(()),
        other => Err(Error::Protocol(format!(
            "expected NODE_ACK after NODE_REGISTER, got {other:?}"
        ))),
    }
}

async fn read_message_from<S: AsyncBufReadExt + Unpin>(stream: &mut S) -> Result<Option<Message>> {
    let mut line = String::new();
    let n = tokio::time::timeout(READ_TIMEOUT, stream.read_line(&mut line))
        .await
        .map_err(|_| Error::Protocol("node channel read timed out".into()))??;
    if n == 0 {
        return Ok(None);
    }
    let msg: Message = serde_json::from_str(line.trim())?;
    Ok(Some(msg))
}

async fn write_message<S: AsyncWriteExt + Unpin>(stream: &mut S, msg: &Message) -> Result<()> {
    let mut line = serde_json::to_string(msg)?;
    line.push('\n');
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Extract the host part of a `host:port` control-plane address, for use as the
/// TLS SNI server name. Supports IPv4 (`127.0.0.1:8091`), DNS hostnames
/// (`control.example.com:8091`), and bracketed IPv6 (`[::1]:8091`).
fn parse_host(addr: &str) -> Result<String> {
    if let Some(rest) = addr.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| Error::Config(format!("invalid bracketed address: {addr}")))?;
        let host = &rest[..end];
        if host.is_empty() {
            return Err(Error::Config(format!("empty host in address: {addr}")));
        }
        let tail = &rest[end + 1..];
        if !tail.is_empty() && (tail.len() == 1 || !tail.starts_with(':')) {
            return Err(Error::Config(format!("invalid bracketed address: {addr}")));
        }
        return Ok(host.to_string());
    }
    match addr.rsplit_once(':') {
        Some((host, _port)) => {
            if host.is_empty() {
                Err(Error::Config(format!("empty host in address: {addr}")))
            } else {
                Ok(host.to_string())
            }
        }
        None => {
            if addr.is_empty() {
                Err(Error::Config("empty control plane address".into()))
            } else {
                Ok(addr.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair,
    };
    use std::sync::Arc;
    use std::time::Duration;

    use crate::cert::{parse, LoadedCert};
    use crate::identity::NodeIdentity;

    fn issue_cert(cn: &str) -> LoadedCert {
        xmatr_protocol::cert::install_default_provider();
        let mut params = CertificateParams::new(vec!["XMATR Test CA".to_string()]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = params.self_signed(&ca_key).unwrap();

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        let mut ee_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        ee_params.distinguished_name = dn;
        ee_params.is_ca = IsCa::NoCa;
        ee_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let ee_key = KeyPair::generate().unwrap();
        let ee = ee_params.signed_by(&ee_key, &ca, &ca_key).unwrap();
        parse(ee.pem().as_bytes(), ee_key.serialize_pem().as_bytes()).expect("parse cert")
    }

    /// The local CN==node_id check runs before any TCP connect, so a
    /// mis-provisioned cert fails fast without a server present.
    #[tokio::test]
    async fn connect_rejects_cert_cn_mismatch_locally() {
        let id = NodeIdentity::generate().expect("generate");
        // Cert CN bound to a *different* node_id.
        let other = NodeIdentity::generate().expect("generate other");
        let cert = issue_cert(&other.node_id);

        let err = match NodeClient::connect(
            "127.0.0.1:9",
            b"unused",
            &cert,
            Arc::new(id),
            "host",
            Duration::from_secs(30),
        )
        .await
        {
            Ok(_) => panic!("must reject CN mismatch"),
            Err(e) => e,
        };
        assert!(matches!(err, Error::Config(_)), "got {err:?}");
    }

    async fn registration_response(response: Option<Message>) -> Result<()> {
        let (mut server, client) = tokio::io::duplex(4096);
        if let Some(msg) = response {
            write_message(&mut server, &msg)
                .await
                .expect("write response");
        }
        drop(server);
        let mut client = BufReader::new(client);
        await_registration_ack(&mut client, "register-1").await
    }

    fn registration_ack(message_id: &str, accepted: bool) -> Message {
        Message::new(MessageBody::NodeAck(Box::new(
            xmatr_protocol::protocol::NodeAck {
                message_id: message_id.into(),
                accepted,
            },
        )))
    }

    #[tokio::test]
    async fn registration_accepts_matching_positive_ack() {
        registration_response(Some(registration_ack("register-1", true)))
            .await
            .expect("registration must succeed");
    }

    #[tokio::test]
    async fn registration_rejects_negative_ack() {
        let err = registration_response(Some(registration_ack("register-1", false)))
            .await
            .expect_err("negative ACK must fail registration");
        assert!(matches!(err, Error::Protocol(msg) if msg.contains("rejected")));
    }

    #[tokio::test]
    async fn registration_rejects_eof_without_ack() {
        let err = registration_response(None)
            .await
            .expect_err("EOF before ACK must fail registration");
        assert!(matches!(err, Error::Protocol(msg) if msg.contains("before registration ACK")));
    }

    #[tokio::test]
    async fn registration_rejects_mismatched_ack() {
        let err = registration_response(Some(registration_ack("another-message", true)))
            .await
            .expect_err("ACK for another message must fail registration");
        assert!(matches!(err, Error::Protocol(msg) if msg.contains("message_id mismatch")));
    }

    #[test]
    fn parse_host_ipv4() {
        assert_eq!(parse_host("127.0.0.1:8091").unwrap(), "127.0.0.1");
        assert_eq!(parse_host("10.0.0.5:8091").unwrap(), "10.0.0.5");
    }

    #[test]
    fn parse_host_dns_name() {
        assert_eq!(
            parse_host("control.example.com:8091").unwrap(),
            "control.example.com"
        );
        assert_eq!(parse_host("node-gw:8091").unwrap(), "node-gw");
    }

    #[test]
    fn parse_host_ipv6_brackets() {
        assert_eq!(parse_host("[::1]:8091").unwrap(), "::1");
        assert_eq!(parse_host("[2001:db8::1]:8091").unwrap(), "2001:db8::1");
        // Bracketed without a port is still a valid host.
        assert_eq!(parse_host("[fe80::1]").unwrap(), "fe80::1");
    }

    #[test]
    fn parse_host_rejects_empty_or_malformed() {
        assert!(parse_host("").is_err());
        assert!(parse_host(":8091").is_err());
        assert!(parse_host("[::1").is_err()); // missing closing bracket
        assert!(parse_host("[]:8091").is_err()); // empty bracketed host
        assert!(parse_host("[::1]junk").is_err());
        assert!(parse_host("[::1]junk:8091").is_err());
        assert!(parse_host("[::1]:").is_err());
    }
}
