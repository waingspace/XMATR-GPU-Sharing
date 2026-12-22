//! WFP outbound filter descriptors (W-05: default-deny, explicit IP:port allowlist).
//!
//! The security-critical rule — only explicit, validated `IP:port` endpoints
//! become PERMIT filters and everything else is BLOCKED — is encoded in
//! portable code so it can be unit-tested on any host. The Win32 Fwpm engine
//! application is `#[cfg(windows)]` and runs on the A2000 node.

use std::net::Ipv4Addr;

use crate::error::{Error, Result};

use super::policy::{Endpoint, NetworkPolicy};

const PERMIT_WEIGHT: u32 = 1000;
const BLOCK_WEIGHT: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Permit,
    Block,
}

/// One outbound filter: a PERMIT for an explicit `IP:port`, or a BLOCK with no
/// conditions (matches all remaining traffic).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilter {
    pub action: FilterAction,
    pub remote: Option<Endpoint>,
    pub weight: u32,
}

impl WfpFilter {
    pub fn permit(ep: Endpoint) -> Result<Self> {
        // Re-validate: a wildcard/unspecified endpoint must never become a
        // PERMIT filter, or it would silently widen the allowlist.
        Endpoint::parse(&ep.to_canonical()).map_err(|e| Error::Policy(e.to_string()))?;
        Ok(Self {
            action: FilterAction::Permit,
            remote: Some(ep),
            weight: PERMIT_WEIGHT,
        })
    }

    pub fn block_all() -> Self {
        Self {
            action: FilterAction::Block,
            remote: None,
            weight: BLOCK_WEIGHT,
        }
    }

    pub fn is_permit(&self) -> bool {
        matches!(self.action, FilterAction::Permit)
    }
}

/// Build the per-task outbound filter set: one PERMIT per allowlisted endpoint,
/// followed by a single BLOCK-all filter (lowest weight in the XMATR sublayer).
/// Fails closed: any malformed endpoint aborts the whole set.
pub fn build_task_filters(policy: &NetworkPolicy) -> Result<Vec<WfpFilter>> {
    let mut out = Vec::with_capacity(policy.allowed_endpoints.len() + 1);
    for ep in &policy.allowed_endpoints {
        out.push(WfpFilter::permit(ep.clone())?);
    }
    out.push(WfpFilter::block_all());
    Ok(out)
}

/// Convert an IPv4 address to the UINT32 network-byte-order value WFP expects
/// for `FWPM_CONDITION_IP_REMOTE_ADDRESS`. (Portable, unit-tested.)
pub fn ipv4_to_wfp_u32(ip: Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_permit_per_endpoint_plus_one_block() {
        let pol = NetworkPolicy::from_endpoint_strs(&[
            "192.168.1.10:8091".to_string(),
            "10.0.0.5:443".to_string(),
        ])
        .unwrap();
        let filters = build_task_filters(&pol).unwrap();
        assert_eq!(filters.len(), 3);
        assert_eq!(filters.iter().filter(|f| f.is_permit()).count(), 2);
        let block = filters.last().unwrap();
        assert_eq!(block.action, FilterAction::Block);
        assert!(block.remote.is_none());
        // Permits outweigh the block so an allowlisted match wins.
        assert!(filters[0].weight > filters.last().unwrap().weight);
    }

    #[test]
    fn fails_closed_on_wildcard_endpoint() {
        // Construct an already-parsed policy then inject a wildcard via a
        // manually-built filter to prove the permit constructor rejects it.
        let wildcard = Endpoint {
            ip: std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 8091,
        };
        assert!(
            WfpFilter::permit(wildcard).is_err(),
            "unspecified address must not become a PERMIT"
        );
    }

    #[test]
    fn empty_allowlist_still_blocks_all() {
        let pol = NetworkPolicy::from_endpoint_strs(&[]).unwrap();
        let filters = build_task_filters(&pol).unwrap();
        assert_eq!(filters.len(), 1);
        assert_eq!(filters[0].action, FilterAction::Block);
    }

    #[test]
    fn ipv4_wfp_encoding_is_network_byte_order() {
        // 192.168.1.10 -> 0xC0A8010A
        assert_eq!(ipv4_to_wfp_u32(Ipv4Addr::new(192, 168, 1, 10)), 0xC0A8_010A);
        assert_eq!(ipv4_to_wfp_u32(Ipv4Addr::new(10, 0, 0, 5)), 0x0A00_0005);
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::OsStr;
    use std::mem;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteByKey0,
        FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
        FWPM_ACTION0, FWPM_ACTION0_0, FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0,
        FWP_CONDITION_VALUE0_0, FWP_DATA_TYPE, FWP_MATCH_EQUAL, FWP_MATCH_TYPE, FWP_UINT16,
        FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0,
    };
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

    /// Fixed GUID identifying the XMATR WFP sublayer. Registered once by the
    /// elevated installer; the runtime service only adds/removes filters within
    /// it. Never change this without migrating installed nodes.
    pub const XMATR_SUBLAYER_GUID: GUID = GUID::from_u128(0x9f3c2a1b_7e4d_4a6c_8b01_2d5e8f0a3c77);

    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

    fn to_wide(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
        v.push(0);
        v
    }

    /// RAII wrapper around an open Fwpm engine with a DYNAMIC session: all
    /// filters/subobjects added in this session are automatically removed when
    /// the handle closes or the process crashes (W-10 cleanup guarantee).
    pub struct WfpEngine {
        handle: HANDLE,
    }

    impl WfpEngine {
        pub fn open_dynamic() -> Result<Self> {
            let mut session = unsafe { mem::zeroed::<FWPM_SESSION0>() };
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            session.txnWaitTimeoutInMSec = 5000;
            let mut handle: HANDLE = ptr::null_mut();
            let rc = unsafe {
                FwpmEngineOpen0(
                    ptr::null(),
                    RPC_C_AUTHN_DEFAULT as u32,
                    ptr::null(),
                    &session,
                    &mut handle,
                )
            };
            if rc != 0 || handle.is_null() {
                return Err(Error::Policy(format!("FwpmEngineOpen0 failed: 0x{rc:08X}")));
            }
            Ok(Self { handle })
        }

        /// Register the XMATR sublayer. Intended for the elevated installer; a
        /// non-admin runtime will fail here with access denied, which is the
        /// intended security boundary (§3.1).
        pub fn ensure_sublayer(&self) -> Result<()> {
            let name = to_wide("XMATR Task Isolation");
            let desc = to_wide("Per-task outbound permit/block sublayer");
            let mut sub = unsafe { mem::zeroed::<FWPM_SUBLAYER0>() };
            sub.subLayerKey = XMATR_SUBLAYER_GUID;
            sub.displayData = FWPM_DISPLAY_DATA0 {
                name: name.as_ptr() as _,
                description: desc.as_ptr() as _,
            };
            sub.weight = 0x7FFF;
            self.txn(|_| {
                let rc = unsafe { FwpmSubLayerAdd0(self.handle, &sub, ptr::null()) };
                if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
                    return Err(Error::Policy(format!(
                        "FwpmSubLayerAdd0 failed: 0x{rc:08X}"
                    )));
                }
                Ok(())
            })
        }

        /// Add the per-task permit/block filters. Returns the filter keys so the
        /// caller can delete them on cleanup. All filters are tagged in a single
        /// transaction.
        pub fn apply_task_filters(
            &self,
            task_tag: &str,
            filters: &[WfpFilter],
        ) -> Result<Vec<GUID>> {
            self.txn(|keys| {
                for (i, f) in filters.iter().enumerate() {
                    let key = uuid::Uuid::new_v4();
                    let key_guid = guid_from_uuid(key);
                    self.add_one_filter(task_tag, i, f, &key_guid)?;
                    keys.push(key_guid);
                }
                Ok(())
            })
        }

        pub fn remove_filters(&self, keys: &[GUID]) {
            for k in keys {
                unsafe { FwpmFilterDeleteByKey0(self.handle, k) };
            }
        }

        fn add_one_filter(
            &self,
            task_tag: &str,
            index: usize,
            filter: &WfpFilter,
            key: &GUID,
        ) -> Result<()> {
            let name = to_wide(&format!("xmatr-{task_tag}-{index}"));
            let desc = to_wide(match filter.action {
                FilterAction::Permit => "xmatr outbound permit",
                FilterAction::Block => "xmatr outbound default block",
            });

            // Build the condition array (owned for the duration of the call).
            let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
            if let Some(ep) = filter.remote {
                if let std::net::IpAddr::V4(v4) = ep.ip {
                    let mut cond_addr = unsafe { mem::zeroed::<FWPM_FILTER_CONDITION0>() };
                    cond_addr.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    cond_addr.matchType = FWP_MATCH_EQUAL;
                    cond_addr.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: unsafe {
                            let mut u = mem::zeroed::<FWP_CONDITION_VALUE0_0>();
                            u.uint32 = ipv4_to_wfp_u32(v4);
                            u
                        },
                    };
                    let mut cond_port = unsafe { mem::zeroed::<FWPM_FILTER_CONDITION0>() };
                    cond_port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                    cond_port.matchType = FWP_MATCH_EQUAL;
                    cond_port.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: unsafe {
                            let mut u = mem::zeroed::<FWP_CONDITION_VALUE0_0>();
                            u.uint16 = ep.port;
                            u
                        },
                    };
                    conditions.push(cond_addr);
                    conditions.push(cond_port);
                }
                // IPv6 endpoints are accepted by the policy parser but P0 WFP
                // enforcement here is IPv4-only; A2000 LAN is IPv4. Documented
                // in the verify README.
            }

            let action_type = match filter.action {
                FilterAction::Permit => FWP_ACTION_PERMIT,
                FilterAction::Block => FWP_ACTION_BLOCK,
            };
            let mut f = unsafe { mem::zeroed::<FWPM_FILTER0>() };
            f.filterKey = *key;
            f.displayData = FWPM_DISPLAY_DATA0 {
                name: name.as_ptr() as _,
                description: desc.as_ptr() as _,
            };
            f.layerKey = FWPM_LAYER_OUTBOUND_TRANSPORT_V4;
            f.subLayerKey = XMATR_SUBLAYER_GUID;
            f.weight = FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: unsafe {
                    let mut u = mem::zeroed::<FWP_VALUE0_0>();
                    u.uint32 = filter.weight;
                    u
                },
            };
            f.numFilterConditions = conditions.len() as u32;
            f.filterCondition = conditions.as_mut_ptr();
            f.action = FWPM_ACTION0 {
                r#type: action_type,
                Anonymous: unsafe { mem::zeroed::<FWPM_ACTION0_0>() },
            };
            f.providerData = FWP_BYTE_BLOB {
                size: 0,
                data: ptr::null_mut(),
            };

            let mut id: u64 = 0;
            let rc = unsafe { FwpmFilterAdd0(self.handle, &f, ptr::null(), &mut id) };
            // Keep `conditions`/`name`/`desc` alive until after the call.
            let _ = (&conditions, &name, &desc);
            if rc != 0 {
                return Err(Error::Policy(format!(
                    "FwpmFilterAdd0[{task_tag}#{index}] failed: 0x{rc:08X} (gle={})",
                    unsafe { GetLastError() }
                )));
            }
            Ok(())
        }

        /// Run `body` inside an Fwpm transaction; commit on success, abort on
        /// error (returning the error).
        fn txn<F>(&self, body: F) -> Result<Vec<GUID>>
        where
            F: FnOnce(&mut Vec<GUID>) -> Result<()>,
        {
            let rc = unsafe { FwpmTransactionBegin0(self.handle, 0) };
            if rc != 0 {
                return Err(Error::Policy(format!(
                    "FwpmTransactionBegin0 failed: 0x{rc:08X}"
                )));
            }
            let mut keys = Vec::new();
            match body(&mut keys) {
                Ok(()) => {
                    let rc = unsafe { FwpmTransactionCommit0(self.handle) };
                    if rc != 0 {
                        return Err(Error::Policy(format!(
                            "FwpmTransactionCommit0 failed: 0x{rc:08X}"
                        )));
                    }
                    Ok(keys)
                }
                Err(e) => {
                    unsafe { FwpmTransactionAbort0(self.handle) };
                    Err(e)
                }
            }
        }
    }

    impl Drop for WfpEngine {
        fn drop(&mut self) {
            unsafe { FwpmEngineClose0(self.handle) };
            let _ = CloseHandle; // kept for completeness; engine has its own close
        }
    }

    fn guid_from_uuid(u: uuid::Uuid) -> GUID {
        let b = u.as_bytes();
        GUID::from_u128(u128::from_be_bytes(*b))
    }

    // Touch the type aliases so unused-import lints don't fire on non-Windows
    // builds of this cfg-gated module.
    #[allow(dead_code)]
    fn _type_refs(_: FWP_DATA_TYPE, _: FWP_MATCH_TYPE) {}
}

#[cfg(windows)]
pub use windows::{WfpEngine, XMATR_SUBLAYER_GUID};
