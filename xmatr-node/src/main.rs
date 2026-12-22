use std::sync::Arc;

use clap::Parser;
use tracing::info;
use tracing_subscriber::EnvFilter;
use xmatr_node::cert::{self, LoadedCert};
use xmatr_node::identity::NodeIdentity;
use xmatr_node::register::DEFAULT_HEARTBEAT_INTERVAL;
use xmatr_node::Error;

/// XMATR node client: registers over mTLS, receives leases, reports heartbeats.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Control plane mTLS node channel address (host:port).
    #[arg(
        long,
        env = "XMATR_CONTROL_PLANE_ADDR",
        default_value = "127.0.0.1:8091"
    )]
    control_plane_addr: String,

    /// Path to the CA certificate PEM that signs the control plane's server cert.
    #[arg(long, env = "XMATR_CA_CERT")]
    ca_cert: String,

    /// Directory holding `node.crt` / `node.key` and the identity key.
    /// Defaults to the platform secrets dir; override with `XMATR_SECRETS_DIR`.
    #[arg(long, env = "XMATR_SECRETS_DIR")]
    secrets_dir: Option<String>,

    /// Hostname advertised in NODE_REGISTER.
    #[arg(long, env = "XMATR_HOSTNAME")]
    hostname: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or(EnvFilter::new("info")))
        .init();

    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(|s| s.as_str()) == Some("supervisor") {
        let cli = xmatr_node::supervisor::SupervisorCli::parse_from(&argv[1..]);
        let code = xmatr_node::supervisor::run(cli)?;
        std::process::exit(code);
    }

    let args = Args::parse();
    let secrets_dir = args
        .secrets_dir
        .map(std::path::PathBuf::from)
        .unwrap_or_else(cert::secrets_dir);
    std::fs::create_dir_all(&secrets_dir)?;
    // Restrict the secrets dir to the node service account on Unix (Windows ACL
    // is applied at install time, WP-6).
    set_mode(&secrets_dir, 0o700)?;

    let ca_cert_pem = std::fs::read(&args.ca_cert)?;
    let identity = Arc::new(load_or_generate_identity(&secrets_dir)?);
    let node_cert: LoadedCert = cert::load_from_dir(&secrets_dir)?;
    let hostname = args.hostname.unwrap_or_else(hostname_or_default);

    info!(
        node_id = %identity.node_id,
        secrets_dir = %secrets_dir.display(),
        "starting xmatr-node"
    );

    let client = xmatr_node::client::NodeClient::connect(
        &args.control_plane_addr,
        &ca_cert_pem,
        &node_cert,
        identity,
        &hostname,
        DEFAULT_HEARTBEAT_INTERVAL,
    )
    .await?;

    client.run().await
}

/// Load the persisted ed25519 identity, or generate + persist one on first run
/// (skeleton convenience; production provisioning writes the key out-of-band).
fn load_or_generate_identity(dir: &std::path::Path) -> Result<NodeIdentity, Error> {
    let path = dir.join("node-identity.key");
    if path.exists() {
        let der = std::fs::read(&path)?;
        // Harden an existing key in case it was created with looser perms.
        set_mode(&path, 0o600)?;
        return NodeIdentity::from_pkcs8(&der);
    }
    let identity = NodeIdentity::generate()?;
    std::fs::write(&path, identity.to_pkcs8())?;
    set_mode(&path, 0o600)?;
    info!(path = %path.display(), "generated and persisted new node identity");
    Ok(identity)
}

/// Set the permission bits of `path` to `mode` on Unix; no-op elsewhere (Windows
/// ACLs are managed at install time).
#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &std::path::Path, _mode: u32) -> Result<(), Error> {
    Ok(())
}

fn hostname_or_default() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "xmatr-node".to_string())
}
