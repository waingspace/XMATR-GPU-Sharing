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
    fn no_permit_filter_is_emitted_without_an_ipv4_remote() {
        // A PERMIT must always carry an explicit IPv4 remote address
        // and a non-zero port, so the Win32 layer can never materialize a
        // 0-condition (machine-wide) PERMIT. IPv6 is rejected at parse time,
        // so only IPv4 remotes reach this builder.
        let pol = NetworkPolicy::from_endpoint_strs(&[
            "192.168.1.10:8091".to_string(),
            "10.0.0.5:443".to_string(),
            "127.0.0.1:9000".to_string(),
        ])
        .unwrap();
        let filters = build_task_filters(&pol).unwrap();
        for f in &filters {
            if f.is_permit() {
                let ep = f
                    .remote
                    .as_ref()
                    .expect("PERMIT must have a remote endpoint (no 0-condition PERMIT)");
                assert!(
                    ep.ip.is_ipv4(),
                    "PERMIT remote must be IPv4 (IPv6 rejected at parse): {ep:?}"
                );
                assert_ne!(ep.port, 0, "PERMIT remote port must be non-zero");
            }
        }
        // Exactly one filter carries no remote: the trailing BLOCK-all.
        let no_remote: Vec<_> = filters.iter().filter(|f| f.remote.is_none()).collect();
        assert_eq!(no_remote.len(), 1);
        assert_eq!(no_remote[0].action, FilterAction::Block);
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
    use std::ffi::{c_void, OsStr};
    use std::mem;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_NOT_ALL_ASSIGNED,
        ERROR_SUCCESS, HANDLE, HLOCAL, LUID, PSID,
    };
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineGetSecurityInfo0, FwpmEngineOpen0, FwpmEngineSetSecurityInfo0,
        FwpmFilterAdd0, FwpmFilterDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
        FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0,
        FWPM_ACTION0_0, FWPM_ACTRL_ADD, FWPM_ACTRL_ADD_LINK, FWPM_ACTRL_BEGIN_READ_TXN,
        FWPM_ACTRL_BEGIN_WRITE_TXN, FWPM_ACTRL_CLASSIFY, FWPM_ACTRL_ENUM, FWPM_ACTRL_OPEN,
        FWPM_ACTRL_READ, FWPM_ACTRL_READ_STATS, FWPM_ACTRL_SUBSCRIBE, FWPM_ACTRL_WRITE,
        FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0,
        FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT16,
        FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSidToSidW, SetEntriesInAclW, EXPLICIT_ACCESS_W,
        NO_MULTIPLE_TRUSTEE, SET_ACCESS, TRUSTEE_IS_GROUP, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
        TRUSTEE_TYPE, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        AclSizeInformation, AdjustTokenPrivileges, GetAce, GetAclInformation,
        GetSecurityDescriptorDacl, GetSecurityDescriptorLength, LookupPrivilegeValueW,
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        LUID_AND_ATTRIBUTES, NO_INHERITANCE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME, SID,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::supervisor::acl::sddl_to_security_descriptor;

    /// Fixed GUID identifying the XMATR WFP sublayer. Registered once by the
    /// elevated installer; the runtime service only adds/removes filters within
    /// it. Never change this without migrating installed nodes.
    pub const XMATR_SUBLAYER_GUID: GUID = GUID::from_u128(0x9f3c2a1b_7e4d_4a6c_8b01_2d5e8f0a3c77);

    /// Returned by `FwpmSubLayerDeleteByKey0` when no sublayer with the key
    /// exists — treated as success during delete-first re-install.
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    /// Standard rights (Win32 STANDARD_RIGHTS_ALL): DELETE | READ_CONTROL |
    /// WRITE_DAC | WRITE_OWNER | SYNCHRONIZE. WFP object access checks require
    /// these alongside the `FWPM_ACTRL_*` specific bits — a mask of only
    /// `FWPM_ACTRL_*` (e.g. 0x7FF) deliberately strips READ_CONTROL/WRITE_DAC,
    /// so after `SetEntriesInAclW(SET_ACCESS)` replaces the existing
    /// Administrators ACE, admins lose the ability to read or rewrite the
    /// object's SD (`FwpmEngineGetSecurityInfo0` / `netsh wfp show state` →
    /// 0x00000005). Always OR these in for manageable principals.
    const STD_RIGHTS_ALL: u32 = 0x001F_0000;
    const STD_READ_CONTROL: u32 = 0x0002_0000;

    /// Every WFP object-specific access right plus standard rights, used as the
    /// explicit mask for SYSTEM/Administrators. We use specific `FWPM_ACTRL_*`
    /// bits rather than generic-right masks (`GENERIC_ALL`/`GA`) because WFP's
    /// engine access check does not map generic rights: a `GA` ACE grants
    /// nothing checkable and denies even admins
    /// (`FwpmSubLayerAdd0` / `netsh wfp show state` → 0x00000005).
    /// == STD_RIGHTS_ALL | 0x7FF == 0x001F07FF
    const FWPM_ACTRL_ALL: u32 = STD_RIGHTS_ALL
        | FWPM_ACTRL_ADD
        | FWPM_ACTRL_ADD_LINK
        | FWPM_ACTRL_BEGIN_READ_TXN
        | FWPM_ACTRL_BEGIN_WRITE_TXN
        | FWPM_ACTRL_CLASSIFY
        | FWPM_ACTRL_ENUM
        | FWPM_ACTRL_OPEN
        | FWPM_ACTRL_READ
        | FWPM_ACTRL_READ_STATS
        | FWPM_ACTRL_SUBSCRIBE
        | FWPM_ACTRL_WRITE;

    /// Engine rights the non-admin worker needs: READ_CONTROL (so it can read
    /// the engine SD / run diagnostics) plus open, read/enum, and begin
    /// read/write transactions. Deliberately excludes WRITE_DAC/WRITE_OWNER and
    /// machine-wide ADD/WRITE: the worker may add filters only inside the XMATR
    /// sublayer, whose sublayer SD grants those rights, not in other
    /// sublayers/layers. == STD_READ_CONTROL | 0xEC == 0x000200EC
    const FWPM_ACTRL_ENGINE_WORKER: u32 = STD_READ_CONTROL
        | FWPM_ACTRL_OPEN
        | FWPM_ACTRL_READ
        | FWPM_ACTRL_ENUM
        | FWPM_ACTRL_BEGIN_READ_TXN
        | FWPM_ACTRL_BEGIN_WRITE_TXN;

    /// Sublayer rights the worker needs to add and remove per-task filters inside
    /// the XMATR sublayer. == STD_READ_CONTROL | ADD|READ|ENUM|WRITE
    const FWPM_ACTRL_SUBLAYER_WORKER: u32 =
        STD_READ_CONTROL | FWPM_ACTRL_ADD | FWPM_ACTRL_READ | FWPM_ACTRL_ENUM | FWPM_ACTRL_WRITE;

    /// RAII guard freeing a LocalAlloc'd object (security descriptor from
    /// `FwpmEngineGetSecurityInfo0`, or a merged ACL from `SetEntriesInAclW`).
    struct LocalAllocGuard(HLOCAL);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    /// RAII guard freeing a SID allocated by `ConvertStringSidToSidW`.
    struct SidGuard(windows_sys::Win32::Foundation::PSID);
    impl Drop for SidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as HLOCAL) };
            }
        }
    }

    fn sid_from_string(s: &str) -> Result<SidGuard> {
        let wide = to_wide(s);
        let mut sid: windows_sys::Win32::Foundation::PSID = ptr::null_mut();
        let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) };
        if ok == 0 || sid.is_null() {
            return Err(Error::Policy(format!(
                "ConvertStringSidToSidW failed for '{s}': error {}",
                unsafe { GetLastError() }
            )));
        }
        Ok(SidGuard(sid))
    }

    /// Build one `EXPLICIT_ACCESS_W` entry (access-allowed, no inheritance) for a
    /// trustee identified by SID, granting the specific `FWPM_ACTRL_*` mask.
    fn explicit_access(
        sid: windows_sys::Win32::Foundation::PSID,
        mask: u32,
        kind: TRUSTEE_TYPE,
    ) -> EXPLICIT_ACCESS_W {
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: kind,
                ptstrName: sid as *mut u16,
            },
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
        v.push(0);
        v
    }

    /// Convert a SID to its `S-1-...` string form (BFE/LocalAlloc-allocated;
    /// freed before returning). Returns `None` if conversion fails.
    fn sid_to_string(sid: windows_sys::Win32::Foundation::PSID) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut pstr: windows_sys::core::PWSTR = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut pstr) };
        if ok == 0 || pstr.is_null() {
            return None;
        }
        let _guard = LocalAllocGuard(pstr as HLOCAL);
        let mut len = 0usize;
        unsafe {
            let mut p = pstr;
            while *p != 0 {
                len += 1;
                p = p.add(1);
            }
        }
        let slice = unsafe { std::slice::from_raw_parts(pstr, len) };
        Some(String::from_utf16_lossy(slice))
    }

    /// Walk a DACL and return a human-readable `ALLOW`/`DENY` list of each ACE's
    /// access mask and trustee SID. Best-effort: unparseable ACEs are noted but
    /// never panic. Used to surface the real engine DACL when verification fails.
    fn dump_acl_aces(acl: *const ACL) -> String {
        if acl.is_null() {
            return "<null DACL>".to_string();
        }
        let mut info: ACL_SIZE_INFORMATION = unsafe { mem::zeroed() };
        let ok = unsafe {
            GetAclInformation(
                acl,
                &mut info as *mut _ as *mut c_void,
                mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok == 0 {
            return format!("<GetAclInformation failed: {}>", unsafe { GetLastError() });
        }
        let mut out = format!("{} ACE(s):", info.AceCount);
        for i in 0..info.AceCount {
            let mut ace: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(acl, i, &mut ace) } == 0 {
                continue;
            }
            let header = ace as *const ACE_HEADER;
            let ace_type = unsafe { (*header).AceType };
            match ace_type {
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE => {
                    let allowed = ace as *const ACCESS_ALLOWED_ACE;
                    let mask = unsafe { (*allowed).Mask };
                    // The SID is inline after the ACE header/mask, starting at
                    // SidStart; cast its address to PSID.
                    let sid = unsafe { &(*allowed).SidStart } as *const u32 as PSID;
                    let sid_str = sid_to_string(sid).unwrap_or_else(|| "<?>".to_string());
                    let kind = if ace_type == ACCESS_ALLOWED_ACE_TYPE {
                        "ALLOW"
                    } else {
                        "DENY"
                    };
                    out.push_str(&format!("\n  {kind} mask=0x{mask:08X} sid={sid_str}"));
                }
                other => out.push_str(&format!("\n  (ace_type={other})")),
            }
        }
        out
    }

    /// True if `acl` contains an ACCESS_ALLOWED ACE granting exactly
    /// `expected_mask` to the trustee whose SID string-equals `expected_sid`.
    fn acl_has_allow_ace(acl: *const ACL, expected_sid: &str, expected_mask: u32) -> bool {
        if acl.is_null() {
            return false;
        }
        let mut info: ACL_SIZE_INFORMATION = unsafe { mem::zeroed() };
        let ok = unsafe {
            GetAclInformation(
                acl,
                &mut info as *mut _ as *mut c_void,
                mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok == 0 {
            return false;
        }
        for i in 0..info.AceCount {
            let mut ace: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(acl, i, &mut ace) } == 0 {
                continue;
            }
            let header = ace as *const ACE_HEADER;
            if unsafe { (*header).AceType } != ACCESS_ALLOWED_ACE_TYPE {
                continue;
            }
            let allowed = ace as *const ACCESS_ALLOWED_ACE;
            let mask = unsafe { (*allowed).Mask };
            let sid = unsafe { &(*allowed).SidStart } as *const u32 as PSID;
            if mask == expected_mask && sid_to_string(sid).as_deref() == Some(expected_sid) {
                return true;
            }
        }
        false
    }

    /// Owned result of reading the engine DACL: keeps the BFE-allocated security
    /// descriptor alive so the borrowed `acl` pointer stays valid.
    struct EngineDaclRead {
        _sd: PSECURITY_DESCRIPTOR,
        _guard: LocalAllocGuard,
        acl: *const ACL,
    }
    impl EngineDaclRead {
        fn acl(&self) -> *const ACL {
            self.acl
        }
    }

    /// Read the BFP engine's current DACL via `FwpmEngineGetSecurityInfo0`.
    /// Returns `Ok(Some(read))` on success; `Ok(None)` when the read is denied
    /// with `ERROR_ACCESS_DENIED` (recoverable by enabling backup/restore
    /// privileges); `Err` for any other failure.
    fn read_engine_dacl(handle: HANDLE) -> Result<Option<EngineDaclRead>> {
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = unsafe {
            FwpmEngineGetSecurityInfo0(
                handle,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if rc == ERROR_ACCESS_DENIED {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(Error::Policy(format!(
                "FwpmEngineGetSecurityInfo0 failed: 0x{rc:08X}"
            )));
        }
        let guard = LocalAllocGuard(sd as HLOCAL);
        let mut present = 0i32;
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut defaulted = 0i32;
        let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        let acl: *const ACL = if ok != 0 && present != 0 && !dacl.is_null() {
            dacl as *const ACL
        } else {
            ptr::null()
        };
        Ok(Some(EngineDaclRead {
            _sd: sd,
            _guard: guard,
            acl,
        }))
    }

    /// Enable one privilege on the current process token (idempotent).
    fn enable_one_privilege(token: HANDLE, name: windows_sys::core::PCWSTR) -> Result<()> {
        let mut luid: LUID = unsafe { mem::zeroed() };
        if unsafe { LookupPrivilegeValueW(ptr::null(), name, &mut luid) } == 0 {
            return Err(Error::Policy(format!(
                "LookupPrivilegeValueW failed: error {}",
                unsafe { GetLastError() }
            )));
        }
        let mut tp: TOKEN_PRIVILEGES = unsafe { mem::zeroed() };
        tp.PrivilegeCount = 1;
        tp.Privileges[0] = LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        };
        let ok =
            unsafe { AdjustTokenPrivileges(token, 0, &tp, 0, ptr::null_mut(), ptr::null_mut()) };
        let gle = unsafe { GetLastError() };
        // AdjustTokenPrivileges returns TRUE but sets ERROR_NOT_ALL_ASSIGNED
        // when the token does not actually hold the privilege.
        if ok == 0 || gle == ERROR_NOT_ALL_ASSIGNED {
            return Err(Error::Policy(format!(
                "AdjustTokenPrivileges failed (gle={gle}): install-sublayer must run \
                 elevated as an administrator holding SeRestorePrivilege / SeTakeOwnershipPrivilege"
            )));
        }
        Ok(())
    }

    /// Enable `SeRestorePrivilege` and `SeTakeOwnershipPrivilege` on the current
    /// process token. An elevated administrator holds these (disabled); enabling
    /// them lets `FwpmEngineSetSecurityInfo0` and `FwpmSubLayerDeleteByKey0`
    /// bypass a DACL that a prior broken write left denying Administrators the
    /// WRITE_DAC / DELETE standard rights (self-heal). Idempotent.
    fn enable_recovery_privileges() -> Result<()> {
        let mut token: HANDLE = 0;
        let ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
        };
        if ok == 0 {
            return Err(Error::Policy(format!(
                "OpenProcessToken (recovery) failed: error {}",
                unsafe { GetLastError() }
            )));
        }
        struct TokenHandle(HANDLE);
        impl Drop for TokenHandle {
            fn drop(&mut self) {
                if self.0 != 0 {
                    unsafe { CloseHandle(self.0) };
                }
            }
        }
        let _token = TokenHandle(token);
        enable_one_privilege(token, SE_RESTORE_NAME)?;
        enable_one_privilege(token, SE_TAKE_OWNERSHIP_NAME)?;
        Ok(())
    }

    /// Build a new engine DACL by merging our explicit-mask ACEs into `old_acl`
    /// (pass null to build from scratch). Returns the new ACL pointer and its
    /// owning LocalAlloc guard; the guard must outlive every use of the pointer.
    fn build_engine_acl(
        worker_sid: &str,
        old_acl: *const ACL,
    ) -> Result<(*mut ACL, LocalAllocGuard)> {
        let sys = sid_from_string("S-1-5-18")?; // NT AUTHORITY\SYSTEM
        let ba = sid_from_string("S-1-5-32-544")?; // BUILTIN\Administrators
        let worker = sid_from_string(worker_sid)?;
        let entries = [
            explicit_access(sys.0, FWPM_ACTRL_ALL, TRUSTEE_IS_USER),
            explicit_access(ba.0, FWPM_ACTRL_ALL, TRUSTEE_IS_GROUP),
            explicit_access(worker.0, FWPM_ACTRL_ENGINE_WORKER, TRUSTEE_IS_USER),
        ];
        let mut new_acl: *mut ACL = ptr::null_mut();
        let rc = unsafe {
            SetEntriesInAclW(
                entries.len() as u32,
                entries.as_ptr(),
                old_acl,
                &mut new_acl,
            )
        };
        if rc != ERROR_SUCCESS || new_acl.is_null() {
            return Err(Error::Policy(format!(
                "SetEntriesInAclW (engine DACL) failed: 0x{rc:08X}"
            )));
        }
        Ok((new_acl, LocalAllocGuard(new_acl as HLOCAL)))
    }

    /// Write `acl` as the BFP engine's DACL. Returns the raw Win32 result.
    fn write_engine_dacl(handle: HANDLE, acl: *const ACL) -> u32 {
        unsafe {
            FwpmEngineSetSecurityInfo0(
                handle,
                DACL_SECURITY_INFORMATION,
                ptr::null(),
                ptr::null(),
                acl,
                ptr::null(),
            )
        }
    }

    /// Make `NT AUTHORITY\SYSTEM` the owner of the BFP engine object. Returns
    /// the raw Win32 result. Last-resort recovery: a prior broken write may have
    /// left a DACL that denies everyone (SYSTEM is not the engine owner)
    /// WRITE_DAC, so neither a direct write nor a privileged retry succeeds.
    /// Taking ownership bypasses the DACL; the caller then overwrites the DACL.
    fn write_engine_owner_system(handle: HANDLE) -> Result<u32> {
        let sys = sid_from_string("S-1-5-18")?;
        Ok(unsafe {
            FwpmEngineSetSecurityInfo0(
                handle,
                OWNER_SECURITY_INFORMATION,
                sys.0 as *const SID,
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        })
    }

    /// Re-read the engine DACL and verify the Administrators and worker ACEs are
    /// present with the expected masks. Surfaces the real ACE list on mismatch
    /// and tells the operator how to recover a bricked, persisted engine SD.
    fn verify_engine_dacl(handle: HANDLE, worker_sid: &str) -> Result<()> {
        match read_engine_dacl(handle)? {
            None => Err(Error::Policy(
                "FwpmEngineSetSecurityInfo0 reported success but the engine DACL \
                 is still not readable (verify re-read → 0x5): the write did not \
                 take. Recover by restarting the Base Filtering Engine service \
                 (`Stop-Service bfe -Force; Start-Service bfe`) or rebooting if \
                 the engine SD is persisted, then rerun install-sublayer."
                    .to_string(),
            )),
            Some(verify) => {
                let acl2 = verify.acl();
                let ba_ok = acl_has_allow_ace(acl2, "S-1-5-32-544", FWPM_ACTRL_ALL);
                let worker_ok = acl_has_allow_ace(acl2, worker_sid, FWPM_ACTRL_ENGINE_WORKER);
                if !ba_ok || !worker_ok {
                    return Err(Error::Policy(format!(
                        "engine DACL verification failed (Administrators_full={ba_ok}, \
                         worker_masked={worker_ok}); current engine ACEs:{}",
                        dump_acl_aces(acl2)
                    )));
                }
                Ok(())
            }
        }
    }

    /// Build a self-relative security descriptor byte blob from an SDDL string,
    /// suitable for a `FWPM_CONDITION_ALE_USER_ID` condition value. Returns the
    /// owned buffer (must outlive the `FwpmFilterAdd0` call) and the
    /// `FWP_BYTE_BLOB` that points into it.
    ///
    /// `ConvertStringSecurityDescriptorToSecurityDescriptorW` (inside
    /// `sddl_to_security_descriptor`) already returns a *self-relative* SD.
    /// Calling `MakeSelfRelativeSD` on an already-self-relative SD fails with
    /// `ERROR_BAD_DESCRIPTOR_FORMAT` (1361), so we copy the bytes directly.
    fn self_relative_sd_blob(sddl: &str) -> Result<(Vec<u8>, FWP_BYTE_BLOB)> {
        let sd = sddl_to_security_descriptor(sddl)?;
        let len = unsafe { GetSecurityDescriptorLength(sd.as_ptr()) };
        if len == 0 {
            return Err(Error::Policy(
                "GetSecurityDescriptorLength returned 0 for a converted SD".to_string(),
            ));
        }
        let mut buf = vec![0u8; len as usize];
        unsafe {
            ptr::copy_nonoverlapping(sd.as_ptr() as *const u8, buf.as_mut_ptr(), len as usize);
        }
        let data = buf.as_mut_ptr();
        Ok((buf, FWP_BYTE_BLOB { size: len, data }))
    }

    /// RAII wrapper around an open Fwpm engine. The runtime uses a DYNAMIC
    /// session (filters auto-removed on close/crash → W-10); the elevated
    /// installer uses a PERSISTENT session so the sublayer survives process exit
    /// (persistent sublayer).
    pub struct WfpEngine {
        handle: HANDLE,
    }

    impl WfpEngine {
        /// Open with a DYNAMIC session: every filter added in this session is
        /// removed when the handle closes or the process crashes (W-10). Used by
        /// the runtime for per-task filters.
        pub fn open_dynamic() -> Result<Self> {
            Self::open(Some(FWPM_SESSION_FLAG_DYNAMIC))
        }

        /// Open with a non-dynamic (persistent) session: objects added persist
        /// after the handle closes. Used once, elevated, by `install-sublayer`
        /// to register the XMATR sublayer with a delegated SD (persistent sublayer).
        pub fn open_persistent() -> Result<Self> {
            Self::open(None)
        }

        fn open(flags: Option<u32>) -> Result<Self> {
            let mut session = unsafe { mem::zeroed::<FWPM_SESSION0>() };
            session.flags = flags.unwrap_or(0);
            session.txnWaitTimeoutInMSec = 5000;
            let mut handle: HANDLE = 0;
            let rc = unsafe {
                FwpmEngineOpen0(
                    ptr::null(),
                    RPC_C_AUTHN_DEFAULT as u32,
                    ptr::null(),
                    &session,
                    &mut handle,
                )
            };
            if rc != 0 || handle == 0 {
                return Err(Error::Policy(format!("FwpmEngineOpen0 failed: 0x{rc:08X}")));
            }
            Ok(Self { handle })
        }

        /// Register the XMATR sublayer with a delegated SD granting the runtime
        /// worker account add/remove rights inside the sublayer, so the
        /// non-admin runtime can manage per-task filters without machine-wide
        /// WFP access. Must be called through a PERSISTENT engine so the
        /// sublayer survives the installer exit (persistent sublayer).
        pub fn ensure_sublayer(&self, worker_sid: &str) -> Result<()> {
            // Enable SeRestorePrivilege / SeTakeOwnershipPrivilege up front so the
            // engine DACL write AND the sublayer delete below can bypass a DACL
            // that a prior broken write left denying Administrators WRITE_DAC /
            // DELETE (self-heal a node first installed by an earlier code
            // version). Idempotent; requires an elevated administrator token.
            enable_recovery_privileges()?;
            // Grant engine-level open/transaction rights FIRST, so the
            // non-admin worker can drive the BFP engine at all. Then register
            // the sublayer with its delegated SD scoping filter add/remove to
            // the XMATR sublayer only.
            self.set_engine_security(worker_sid)?;
            let name = to_wide("XMATR Task Isolation");
            let desc = to_wide("Per-task outbound permit/block sublayer");
            let mut sub = unsafe { mem::zeroed::<FWPM_SUBLAYER0>() };
            sub.subLayerKey = XMATR_SUBLAYER_GUID;
            sub.displayData = FWPM_DISPLAY_DATA0 {
                name: name.as_ptr() as _,
                description: desc.as_ptr() as _,
            };
            sub.weight = 0x7FFF;
            // Delegated SD for the XMATR sublayer. Masks are explicit
            // `FWPM_ACTRL_*` bits OR standard rights (not SDDL GA/GENERIC_ALL):
            // WFP object access checks do not map generic rights, so a GA ACE
            // grants nothing checkable; and omitting standard rights (as the
            // 0x7FF-only mask did) strips Administrators' READ_CONTROL/WRITE_DAC,
            // so a later re-install can neither read nor rewrite the sublayer SD.
            // SYSTEM/Administrators get standard rights + all FWPM_ACTRL_*
            // (0x001F07FF) so an elevated installer can re-manage the node; the
            // worker gets READ_CONTROL + ADD|READ|ENUM|WRITE (enough to add and
            // remove per-task filters, not WRITE_DAC). `D:P` breaks inheritance so
            // no other principal inherits rights into this sublayer.
            let sddl = format!(
                "D:P(A;;0x{:08X};;;SY)(A;;0x{:08X};;;BA)(A;;0x{:08X};;;{worker_sid})",
                FWPM_ACTRL_ALL, FWPM_ACTRL_ALL, FWPM_ACTRL_SUBLAYER_WORKER
            );
            let sd_guard = sddl_to_security_descriptor(&sddl)?;
            self.txn(|_| {
                // Delete any pre-existing XMATR sublayer BEFORE adding. A node
                // first installed by an earlier code version may still carry a
                // sublayer whose delegated SD denies even Administrators (old
                // SDDL `D:P(A;;GA;;;SY)(A;;GA;;;<worker>)` omitted BA and used
                // unmapped `GA` masks). On such an object `FwpmSubLayerAdd0`
                // fails the existing-object access check with 0x5 *before* it
                // would return `FWP_E_ALREADY_EXISTS`, so we cannot key the
                // delete off `ALREADY_EXISTS` — delete unconditionally first.
                // `0` (deleted) and `FWP_E_SUBLAYER_NOT_FOUND` (nothing to
                // delete) are both OK; any other code means the old object's SD
                // refused even DELETE and is surfaced here (distinguishes
                // "old sublayer SD denies delete" from "engine DACL broken").
                let del = unsafe { FwpmSubLayerDeleteByKey0(self.handle, &XMATR_SUBLAYER_GUID) };
                if del != 0 && del != FWP_E_SUBLAYER_NOT_FOUND {
                    return Err(Error::Policy(format!(
                        "FwpmSubLayerDeleteByKey0 failed: 0x{del:08X} \
                         (old sublayer SD denies DELETE even with SeRestorePrivilege; \
                         check engine DACL verification above. If 0x5, recover by running \
                         install-sublayer once as SYSTEM — e.g. a scheduled task with /ru SYSTEM \
                         — which bypasses the broken sublayer SD, then rerun normally)"
                    )));
                }
                let rc = unsafe { FwpmSubLayerAdd0(self.handle, &sub, sd_guard.as_ptr()) };
                if rc != 0 {
                    return Err(Error::Policy(format!(
                        "FwpmSubLayerAdd0 failed: 0x{rc:08X} (prior delete-by-key was 0x{del:08X})"
                    )));
                }
                Ok(())
            })
            .map(|_| ())
        }

        /// Grant the worker account the engine-level rights it needs to open the
        /// BFP engine and run read/write transactions, without clobbering the
        /// default engine DACL.
        ///
        /// `FwpmEngineOpen0`/`FwpmTransactionBegin0` are checked against the BFP
        /// engine's own DACL, which by default denies non-admins
        /// (`FwpmTransactionBegin0 failed: 0x00000005`). Earlier we *replaced*
        /// that DACL with SDDL `GA` (GENERIC_ALL) ACEs, but WFP's engine access
        /// check does not map generic rights, so even Administrators were denied
        /// (`FwpmSubLayerAdd0` / `netsh wfp show state` → 0x00000005).
        ///
        /// Correct approach: read the current engine DACL and merge in explicit
        /// `FWPM_ACTRL_*` ACEs for SYSTEM / Administrators (full) and the worker
        /// (minimal) via `SetEntriesInAclW`. This preserves every default ACE BFE
        /// installs (MpsSvc, network config operators, Everyone OPEN|CLASSIFY,
        /// …) so Windows Firewall and `netsh wfp` keep working, and self-heals a
        /// prior broken write because `SetEntriesInAclW` replaces any existing
        /// ACE for the same trustee. Requires an elevated handle.
        pub fn set_engine_security(&self, worker_sid: &str) -> Result<()> {
            // 1. Try to read the current engine DACL so we can merge our ACEs and
            //    preserve BFE's default ACEs (MpsSvc, network config operators,
            //    Everyone OPEN|CLASSIFY, …). A prior broken write may have left a
            //    DACL whose SY/BA mask is only 0x7FF (no READ_CONTROL/WRITE_DAC);
            //    SYSTEM is not the engine owner, so it is denied the read too —
            //    even with SeRestorePrivilege. If we cannot read, fall through to
            //    a direct write (path (a)) rather than failing.
            let read = match read_engine_dacl(self.handle)? {
                Some(r) => Some(r),
                None => {
                    enable_recovery_privileges()?;
                    read_engine_dacl(self.handle)?
                }
            };
            // `read` (and its owned SD) must stay alive while `old_acl` is used.
            let old_acl: *const ACL = match &read {
                Some(r) => r.acl(),
                None => ptr::null(),
            };

            // 2. Build the target DACL: merge if we read the current one
            //    (preserves default ACEs), otherwise build from scratch (we lose
            //    the defaults but recover manageability — acceptable on a node
            //    whose engine SD is already bricked).
            let (new_acl, _new_acl_guard) = build_engine_acl(worker_sid, old_acl)?;

            // 3. (a) Direct write. Only DACL_SECURITY_INFORMATION is accepted
            //    here; PROTECTED_DACL returns 0x8032001E. If denied (0x5), enable
            //    SeRestorePrivilege/SeTakeOwnershipPrivilege and retry once — the
            //    broken 0x7FF mask still carries FWPM_ACTRL_WRITE, so the write
            //    access check may pass even though READ_CONTROL is missing.
            let mut rc = write_engine_dacl(self.handle, new_acl);
            if rc == ERROR_ACCESS_DENIED {
                enable_recovery_privileges()?;
                rc = write_engine_dacl(self.handle, new_acl);
            }

            if rc != ERROR_SUCCESS {
                // (b) The DACL denies WRITE_DAC to everyone. Take ownership of
                //     the engine object (set owner to SYSTEM); being the owner
                //     bypasses the DACL, then the subsequent DACL write succeeds.
                //     This needs SeTakeOwnershipPrivilege + SeRestorePrivilege.
                enable_recovery_privileges()?;
                let owner_rc = write_engine_owner_system(self.handle)?;
                if owner_rc != ERROR_SUCCESS {
                    return Err(Error::Policy(format!(
                        "engine DACL recovery failed: direct write = 0x{rc:08X}; \
                         owner takeover (OWNER_SECURITY_INFORMATION → SYSTEM) = \
                         0x{owner_rc:08X}. WFP would not let us change the engine \
                         owner, so the broken engine SD is likely persisted — \
                         recover by restarting the Base Filtering Engine service \
                         (`Stop-Service bfe -Force; Start-Service bfe`) or \
                         rebooting, then rerun install-sublayer."
                    )));
                }
                rc = write_engine_dacl(self.handle, new_acl);
                if rc != ERROR_SUCCESS {
                    return Err(Error::Policy(format!(
                        "FwpmEngineSetSecurityInfo0 failed after owner takeover: \
                         0x{rc:08X}. Recover by restarting BFE (`Stop-Service bfe \
                         -Force; Start-Service bfe`) or rebooting, then rerun \
                         install-sublayer."
                    )));
                }
            }

            // 4. Verify the write landed (re-read + ACE masks).
            verify_engine_dacl(self.handle, worker_sid)
        }

        /// Add the per-task permit/block filters, each scoped to `task_sid` via
        /// an ALE user-id condition (per-task scoping). Returns the filter keys so the
        /// caller can delete them on cleanup. All filters are added in a single
        /// transaction.
        pub fn apply_task_filters(
            &self,
            task_tag: &str,
            task_sid: &str,
            filters: &[WfpFilter],
        ) -> Result<Vec<GUID>> {
            self.txn(|keys| {
                for (i, f) in filters.iter().enumerate() {
                    let key = uuid::Uuid::new_v4();
                    let key_guid = guid_from_uuid(key);
                    self.add_one_filter(task_tag, task_sid, i, f, &key_guid)?;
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
            task_sid: &str,
            index: usize,
            filter: &WfpFilter,
            key: &GUID,
        ) -> Result<()> {
            let name = to_wide(&format!("xmatr-{task_tag}-{index}"));
            let desc = to_wide(match filter.action {
                FilterAction::Permit => "xmatr outbound permit",
                FilterAction::Block => "xmatr outbound default block",
            });

            // Every filter is scoped to the task token via ALE_USER_ID: a
            // self-relative SD granting only the task SID. WFP performs an access
            // check against the flow's token; a different task's token (different
            // restricting SID) is denied, so XMATR filters never apply
            // machine-wide or to another task.
            let user_sddl = format!("D:(A;;GA;;;{task_sid})");
            let (user_buf, mut user_blob) = self_relative_sd_blob(&user_sddl)?;
            let mut cond_user = unsafe { mem::zeroed::<FWPM_FILTER_CONDITION0>() };
            cond_user.fieldKey = FWPM_CONDITION_ALE_USER_ID;
            cond_user.matchType = FWP_MATCH_EQUAL;
            cond_user.conditionValue = FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { sd: &mut user_blob },
            };

            // Permit filters also carry the explicit remote IPv4 address + port.
            // The block filter has only the user-id condition, so its default-deny
            // is scoped to this task only.
            let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(3);
            conditions.push(cond_user);
            let mut remote_conditions = 0usize;
            if let Some(ep) = &filter.remote {
                if let std::net::IpAddr::V4(v4) = ep.ip {
                    let mut cond_addr = unsafe { mem::zeroed::<FWPM_FILTER_CONDITION0>() };
                    cond_addr.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    cond_addr.matchType = FWP_MATCH_EQUAL;
                    cond_addr.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: ipv4_to_wfp_u32(v4),
                        },
                    };
                    let mut cond_port = unsafe { mem::zeroed::<FWPM_FILTER_CONDITION0>() };
                    cond_port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                    cond_port.matchType = FWP_MATCH_EQUAL;
                    cond_port.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: ep.port },
                    };
                    conditions.push(cond_addr);
                    conditions.push(cond_port);
                    remote_conditions += 2;
                }
                // IPv6 is rejected at Endpoint::parse, so a PERMIT cannot arrive
                // here without IPv4 remote conditions. Defensive guard: never
                // emit a PERMIT with no remote conditions.
            }
            if filter.is_permit() && remote_conditions == 0 {
                return Err(Error::Policy(format!(
                    "refusing 0-condition PERMIT for task {task_tag}#{index}"
                )));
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
            f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            f.subLayerKey = XMATR_SUBLAYER_GUID;
            f.weight = FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 {
                    uint32: filter.weight,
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
            let rc = unsafe { FwpmFilterAdd0(self.handle, &f, ptr::null_mut(), &mut id) };
            // Keep all condition-owned buffers alive until after the call.
            let _ = (&conditions, &name, &desc, &user_buf, &user_blob);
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
        }
    }

    fn guid_from_uuid(u: uuid::Uuid) -> GUID {
        let b = u.as_bytes();
        GUID::from_u128(u128::from_be_bytes(*b))
    }
}

#[cfg(windows)]
pub use windows::{WfpEngine, XMATR_SUBLAYER_GUID};
