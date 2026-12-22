//! Portable isolation policy for the Supervisor (19-Windows节点隔离实现规范).
//!
//! Everything in this module is platform-agnostic: it validates and shapes the
//! configuration the Windows executor consumes, so the security rules can be
//! unit-tested on any host. The actual Win32 application (restricted token, Job
//! Object, ACL, WFP) lives in the sibling `windows` modules behind
//! `#[cfg(windows)]` and is NOT exercised on non-Windows hosts.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::error::{Error, Result};

/// Per-task resource limits applied through the Job Object (W-06..W-09) and the
/// Supervisor's watchdog. All values must be positive; a zero means "use the
/// template-declared default" and is rejected by [`TaskLimits::validate`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskLimits {
    /// Max simultaneous child processes in the Job (active process limit).
    pub max_process_count: u32,
    /// Per-process + Job committed memory cap, in MB.
    pub memory_mb: u64,
    /// CPU rate cap as a percentage of one core (1..10000 on Win32
    /// `JobObjectCpuRateControlInformation`).
    pub cpu_rate_percent: u32,
    /// Hard wall-clock cap; the Job is terminated when exceeded (W-07).
    pub max_duration_seconds: u64,
    /// Disk bytes the task temp dir may consume (W-08).
    pub max_disk_mb: u64,
    /// GPU VRAM soft cap (W-09); enforced by the NVML watchdog, not the Job.
    pub max_vram_mb: u64,
}

impl Default for TaskLimits {
    fn default() -> Self {
        Self {
            max_process_count: 32,
            memory_mb: 4096,
            cpu_rate_percent: 8000,
            max_duration_seconds: 1800,
            max_disk_mb: 10_240,
            max_vram_mb: 6144,
        }
    }
}

impl TaskLimits {
    /// Parse limits from a `LEASE_ASSIGN` / template `resource_limits` JSON
    /// object. Unknown keys are ignored; missing keys fall back to
    /// [`TaskLimits::default`].
    pub fn from_json(value: &serde_json::Value) -> Result<Self> {
        let base = TaskLimits::default();
        let obj = value
            .as_object()
            .ok_or_else(|| Error::Policy("resource_limits must be a JSON object".into()))?;
        // A present key must parse to a valid number in range; missing keys fall
        // back to the template default. An invalid (wrong type / negative /
        // out-of-range) value is rejected rather than silently ignored, so a
        // template cannot believe it tightened a limit that actually defaulted
        // (S6).
        let req_u64 = |k: &str| -> Result<Option<u64>> {
            match obj.get(k) {
                None => Ok(None),
                Some(v) => v
                    .as_u64()
                    .map(Some)
                    .ok_or_else(|| Error::Policy(format!("{k} must be a non-negative integer"))),
            }
        };
        let req_u32 = |k: &str| -> Result<Option<u32>> {
            match req_u64(k)? {
                None => Ok(None),
                Some(v) => u32::try_from(v)
                    .map(Some)
                    .map_err(|_| Error::Policy(format!("{k} exceeds u32 range"))),
            }
        };
        Ok(Self {
            max_process_count: req_u32("max_process_count")?.unwrap_or(base.max_process_count),
            memory_mb: req_u64("memory_mb")?.unwrap_or(base.memory_mb),
            cpu_rate_percent: req_u32("cpu_rate_percent")?.unwrap_or(base.cpu_rate_percent),
            max_duration_seconds: req_u64("max_duration_seconds")?
                .unwrap_or(base.max_duration_seconds),
            max_disk_mb: req_u64("max_disk_mb")?.unwrap_or(base.max_disk_mb),
            max_vram_mb: req_u64("max_vram_mb")?.unwrap_or(base.max_vram_mb),
        })
    }

    /// Reject non-positive limits so a misconfigured template cannot disable a
    /// control (e.g. `max_process_count: 0`).
    pub fn validate(&self) -> Result<()> {
        if self.max_process_count == 0 {
            return Err(Error::Policy("max_process_count must be > 0".into()));
        }
        if self.memory_mb == 0 {
            return Err(Error::Policy("memory_mb must be > 0".into()));
        }
        if self.cpu_rate_percent == 0 || self.cpu_rate_percent > 10_000 {
            return Err(Error::Policy(
                "cpu_rate_percent must be in 1..=10000".into(),
            ));
        }
        if self.max_duration_seconds == 0 {
            return Err(Error::Policy("max_duration_seconds must be > 0".into()));
        }
        if self.max_disk_mb == 0 {
            return Err(Error::Policy("max_disk_mb must be > 0".into()));
        }
        if self.max_vram_mb == 0 {
            return Err(Error::Policy("max_vram_mb must be > 0".into()));
        }
        Ok(())
    }
}

/// An explicit `IP:port` endpoint the task may reach outbound (W-05). The
/// control plane resolves template-declared domains to concrete endpoints at
/// `VALIDATED` time; the node never accepts a domain, CIDR, or wildcard here.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

#[derive(Debug, Error)]
pub enum EndpointError {
    #[error("missing port in endpoint: {0}")]
    MissingPort(String),
    #[error("malformed bracketed endpoint: {0}")]
    MalformedBracket(String),
    #[error("CIDR is not allowed in outbound allowlist: {0}")]
    CidrNotAllowed(String),
    #[error("endpoint host must be an explicit IP, not a domain: {0}")]
    NotAnIp(String),
    #[error("wildcard/unspecified address is not allowed: {0}")]
    WildcardAddress(String),
    #[error("IPv6 endpoints are not supported in the P0 WFP allowlist: {0}")]
    Ipv6NotSupported(String),
    #[error("invalid port in endpoint: {0}")]
    InvalidPort(String),
}

/// Reject a `task_id` that could escape its intended scope (path traversal,
/// pipe-name injection, null bytes). Used for both the temp-dir name and the
/// per-task named pipe / WFP filter tag (S4).
pub fn validate_task_id(id: &str) -> Result<()> {
    // Reject leading/trailing whitespace rather than silently trimming: callers
    // use the raw value for temp-dir names and pipe names, so a "trimmed but
    // used raw" mismatch would be a security hole. An all-whitespace id is
    // caught by the empty check below.
    if id != id.trim() {
        return Err(Error::Policy(
            "task_id must not have leading or trailing whitespace".into(),
        ));
    }
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(Error::Policy("task_id must not be empty".into()));
    }
    if trimmed.len() > 64 {
        return Err(Error::Policy(
            "task_id must be at most 64 characters".into(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(Error::Policy("task_id must not contain NUL".into()));
    }
    for bad in ['/', '\\', ':', '*', '?', '"', '<', '>', '|'] {
        if trimmed.contains(bad) {
            return Err(Error::Policy(format!("task_id must not contain '{bad}'")));
        }
    }
    if trimmed == "." || trimmed == ".." {
        return Err(Error::Policy("task_id must not be '.' or '..'".into()));
    }
    Ok(())
}

impl Endpoint {
    /// Parse `host:port` where `host` may be a bracketed IPv6 literal
    /// (`[::1]:8091`) or an IPv4 literal (`192.168.1.10:8091`). Domains, CIDR,
    /// unspecified (`0.0.0.0`, `::`), broadcast, and multicast are rejected so
    /// the WFP allowlist can never be widened by a malformed entry.
    pub fn parse(s: &str) -> std::result::Result<Self, EndpointError> {
        let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
            let end = rest
                .find("]:")
                .ok_or_else(|| EndpointError::MalformedBracket(s.to_string()))?;
            (&rest[..end], &rest[end + 2..])
        } else {
            let idx = s
                .rfind(':')
                .ok_or_else(|| EndpointError::MissingPort(s.to_string()))?;
            (&s[..idx], &s[idx + 1..])
        };
        if host.contains('/') {
            return Err(EndpointError::CidrNotAllowed(s.to_string()));
        }
        let ip: IpAddr = host
            .parse()
            .map_err(|_| EndpointError::NotAnIp(s.to_string()))?;
        match ip {
            IpAddr::V4(v4) if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() => {
                return Err(EndpointError::WildcardAddress(s.to_string()))
            }
            // P0 WFP enforcement is IPv4-only (A2000 LAN). Reject IPv6 here rather
            // than silently emitting a PERMIT filter with no remote-address
            // condition (which would widen the allowlist). See B-WP4-2.
            IpAddr::V6(_) => return Err(EndpointError::Ipv6NotSupported(s.to_string())),
            _ => {}
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| EndpointError::InvalidPort(s.to_string()))?;
        if port == 0 {
            return Err(EndpointError::InvalidPort(s.to_string()));
        }
        Ok(Self { ip, port })
    }

    /// Render back to the canonical form (bracketed for IPv6), matching what
    /// the WFP filter layer writes into audit logs.
    pub fn to_canonical(&self) -> String {
        match self.ip {
            IpAddr::V6(_) => format!("[{}]:{}", self.ip, self.port),
            IpAddr::V4(_) => format!("{}:{}", self.ip, self.port),
        }
    }
}

/// Outbound allowlist for a task: only these explicit `IP:port` destinations
/// may be reached. Everything else is denied by the WFP default-block + an
/// explicit block filter (W-05). The object-storage proxy is NOT in this list —
/// object I/O goes through the Supervisor over the 8091 channel.
#[derive(Debug, Clone, Default)]
pub struct NetworkPolicy {
    pub allowed_endpoints: Vec<Endpoint>,
}

impl NetworkPolicy {
    /// Parse and validate a list of `IP:port` strings. Any malformed entry
    /// aborts the whole policy (fail closed).
    pub fn from_endpoint_strs(strs: &[String]) -> Result<Self> {
        let mut out = Vec::with_capacity(strs.len());
        for s in strs {
            let ep = Endpoint::parse(s).map_err(|e| Error::Policy(e.to_string()))?;
            out.push(ep);
        }
        Ok(Self {
            allowed_endpoints: out,
        })
    }

    pub fn allows(&self, ip: IpAddr, port: u16) -> bool {
        self.allowed_endpoints
            .iter()
            .any(|e| e.ip == ip && e.port == port)
    }
}

/// Environment-variable policy passed to the Runtime: only whitelisted names
/// are inherited; anything matching the denylist is stripped even if a caller
/// tries to inject it (§3: remove cloud credentials, proxy creds, control-plane
/// tokens, user directory paths).
#[derive(Debug, Clone)]
pub struct EnvPolicy {
    pub allow: Vec<String>,
}

/// Name prefixes that are always stripped, regardless of the allowlist. These
/// carry long-lived credentials or user-path hints that must never reach a task.
const ENV_DENYLIST_PREFIXES: &[&str] = &[
    "AWS_",
    "GCP_",
    "GOOGLE_",
    "AZURE_",
    "XMATR_SECRET",
    "XMATR_TOKEN",
    "XMATR_PRIVATE",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
];

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            allow: vec![
                "PATH".into(),
                "SYSTEMROOT".into(),
                "SYSTEMDRIVE".into(),
                "TEMP".into(),
                "TMP".into(),
                "NUMBER_OF_PROCESSORS".into(),
                "OS".into(),
            ],
        }
    }
}

impl EnvPolicy {
    pub fn is_denylisted(&self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        ENV_DENYLIST_PREFIXES.iter().any(|p| {
            let pl = p.to_ascii_lowercase();
            lower == pl || lower.starts_with(&pl)
        })
    }

    /// Return only the entries whose name is allowlisted AND not denylisted.
    /// Order is preserved.
    pub fn sanitize<'a>(&self, env: &'a [(String, String)]) -> Vec<&'a (String, String)> {
        env.iter()
            .filter(|(k, _)| {
                self.allow.iter().any(|a| a.eq_ignore_ascii_case(k)) && !self.is_denylisted(k)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn endpoint_accepts_explicit_ipv4() {
        assert_eq!(
            Endpoint::parse("192.168.1.10:8091").unwrap(),
            Endpoint {
                ip: "192.168.1.10".parse().unwrap(),
                port: 8091
            }
        );
        // Loopback is a valid explicit endpoint (dev / local proxy).
        assert!(Endpoint::parse("127.0.0.1:8091").is_ok());
    }

    #[test]
    fn endpoint_rejects_ipv6_rather_than_silently_skipping() {
        // IPv6 must be rejected at the policy layer so the WFP builder can never
        // emit a PERMIT filter with no remote-address condition (B-WP4-2).
        for v6 in [
            "[2001:db8::1]:443",
            "[::1]:8091",
            "[fe80::1]:80",
            "[::]:8091",
        ] {
            let err = Endpoint::parse(v6).expect_err("IPv6 must be rejected");
            assert!(
                matches!(err, EndpointError::Ipv6NotSupported(_))
                    || matches!(err, EndpointError::WildcardAddress(_)),
                "unexpected error kind for {v6}: {err:?}"
            );
        }
    }

    #[test]
    fn endpoint_rejects_domains_cidr_and_wildcards() {
        for bad in [
            "example.com:8091",    // domain
            "192.168.1.0/24:8091", // CIDR
            "0.0.0.0/0:8091",      // CIDR wildcard
            "0.0.0.0:8091",        // unspecified
            "255.255.255.255:53",  // broadcast
            "224.0.0.1:5353",      // multicast
            "192.168.1.10",        // no port
            ":8091",               // empty host
            "192.168.1.10:0",      // port 0
            "192.168.1.10:99999",  // port out of range
            "[::1:8091",           // malformed bracket
        ] {
            assert!(Endpoint::parse(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn endpoint_to_canonical_roundtrips_v4() {
        assert_eq!(
            Endpoint::parse("10.0.0.5:443").unwrap().to_canonical(),
            "10.0.0.5:443"
        );
    }

    #[test]
    fn network_policy_fail_closed_on_one_bad_entry() {
        let good = vec!["192.168.1.10:8091".to_string()];
        assert!(NetworkPolicy::from_endpoint_strs(&good).is_ok());
        let mixed = vec![
            "192.168.1.10:8091".to_string(),
            "evil.example.com:443".to_string(),
        ];
        assert!(NetworkPolicy::from_endpoint_strs(&mixed).is_err());
    }

    #[test]
    fn network_policy_allows_only_exact_match() {
        let pol = NetworkPolicy::from_endpoint_strs(&[
            "192.168.1.10:8091".to_string(),
            "10.0.0.5:443".to_string(),
        ])
        .unwrap();
        assert!(pol.allows("192.168.1.10".parse().unwrap(), 8091));
        assert!(!pol.allows("192.168.1.10".parse().unwrap(), 8090)); // wrong port
        assert!(!pol.allows("192.168.1.11".parse().unwrap(), 8091)); // wrong host
        assert!(!pol.allows("1.1.1.1".parse().unwrap(), 53)); // not allowlisted
    }

    #[test]
    fn task_limits_from_json_rejects_invalid_values_instead_of_defaulting() {
        // Negative / wrong-typed values must error, not silently fall back to
        // the default (S6).
        assert!(TaskLimits::from_json(&json!({ "memory_mb": -1 })).is_err());
        assert!(TaskLimits::from_json(&json!({ "memory_mb": "8192" })).is_err());
        assert!(TaskLimits::from_json(&json!({ "max_process_count": true })).is_err());
        assert!(TaskLimits::from_json(&json!({ "cpu_rate_percent": 99999999999999u64 })).is_err());
        // A valid present value still overrides, missing keys still default.
        let l = TaskLimits::from_json(&json!({ "max_vram_mb": 128 })).unwrap();
        assert_eq!(l.max_vram_mb, 128);
        assert_eq!(l.memory_mb, TaskLimits::default().memory_mb);
    }

    #[test]
    fn task_id_must_be_a_safe_single_path_component() {
        assert!(validate_task_id("task-001").is_ok());
        for bad in [
            "",
            "  ",
            "../etc",
            "a/b",
            "a\\b",
            "a:b",
            ".",
            "..",
            "a\0b",
            " task-001",
            "task-001 ",
            "  task-001  ",
        ] {
            assert!(
                validate_task_id(bad).is_err(),
                "should reject task_id '{bad}'"
            );
        }
        assert!(validate_task_id(&"x".repeat(65)).is_err());
    }

    #[test]
    fn task_limits_validate_rejects_zero() {
        assert!(TaskLimits::default().validate().is_ok());
        let bad = TaskLimits {
            max_process_count: 0,
            ..TaskLimits::default()
        };
        assert!(bad.validate().is_err());
        let bad2 = TaskLimits {
            cpu_rate_percent: 10_001,
            ..TaskLimits::default()
        };
        assert!(bad2.validate().is_err());
        let bad3 = TaskLimits {
            memory_mb: 0,
            ..TaskLimits::default()
        };
        assert!(bad3.validate().is_err());
    }

    #[test]
    fn task_limits_from_json_overrides_and_defaults() {
        let v = json!({ "memory_mb": 8192, "max_duration_seconds": 600 });
        let l = TaskLimits::from_json(&v).unwrap();
        assert_eq!(l.memory_mb, 8192);
        assert_eq!(l.max_duration_seconds, 600);
        assert_eq!(l.max_process_count, TaskLimits::default().max_process_count);
        assert!(TaskLimits::from_json(&json!([])).is_err());
    }

    #[test]
    fn env_sanitize_strips_credentials_keeps_path() {
        let pol = EnvPolicy::default();
        let env: Vec<(String, String)> = vec![
            ("PATH".into(), "C:\\Windows".into()),
            ("AWS_ACCESS_KEY_ID".into(), "leak".into()),
            ("HOME".into(), "C:\\Users\\worker".into()),
            ("XMATR_TOKEN".into(), "leak".into()),
            ("SYSTEMROOT".into(), "C:\\Windows".into()),
        ];
        let kept: Vec<_> = pol.sanitize(&env).iter().map(|(k, _)| k.clone()).collect();
        assert!(kept.contains(&"PATH".to_string()));
        assert!(kept.contains(&"SYSTEMROOT".to_string()));
        assert!(!kept.contains(&"AWS_ACCESS_KEY_ID".to_string()));
        assert!(!kept.contains(&"HOME".to_string()));
        assert!(!kept.contains(&"XMATR_TOKEN".to_string()));
        // Denylist wins over allowlist.
        assert!(pol.is_denylisted("aws_access_key_id"));
    }
}
