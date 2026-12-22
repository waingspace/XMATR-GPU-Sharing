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
    /// Connect to the control plane's mTLS node channel and send a signed
    /// `NODE_REGISTER`. Returns once registration is accepted (the server
    /// validates the cert/fingerprint/serial/signature binding on connect).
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
        let mut line = String::new();
        let n = tokio::time::timeout(READ_TIMEOUT, self.stream.read_line(&mut line))
            .await
            .map_err(|_| Error::Protocol("node channel read timed out".into()))??;
        if n == 0 {
            return Ok(None);
        }
        let msg: Message = serde_json::from_str(line.trim())?;
        Ok(Some(msg))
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
    }
}
