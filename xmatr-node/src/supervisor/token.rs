//! Per-task restricted token (W-01 low-priv, W-02 no-elevation).
//!
//! The task SID string is derived deterministically in portable code so the
//! same value is embedded in the temp-dir / pipe ACL (built elsewhere) and in
//! the restricted token. The Win32 token construction is `#[cfg(windows)]`.

#[cfg_attr(not(windows), allow(unused_imports))]
use crate::error::{Error, Result};

/// Deterministic, stable SID string for a task. Used both as the SDDL trustee
/// on the task temp dir / named pipe and as the sole *restricting* SID in the
/// Runtime token, so the second access check can pass only through this SID.
///
/// Format `S-1-5-21-<a>-<b>-<c>`; the three subauthorities come from a
/// versioned FNV-1a of the task id so the value is stable across runs and Rust
/// versions (unlike `std::collections` hashing).
pub fn task_sid_string(task_id: &str) -> String {
    let h = fnv1a_64(b"xmatr-task-sid-v1\x00", task_id.as_bytes());
    let a = (h >> 32) as u32;
    let b = h as u32;
    let c = fnv1a_64(b"xmatr-task-rid-v1\x00", task_id.as_bytes()) as u32;
    format!("S-1-5-21-{a}-{b}-{c}")
}

fn fnv1a_64(prefix: &[u8], data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in prefix.iter().chain(data.iter()) {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::OsStr;
    use std::mem;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSidToSidW,
    };
    use windows_sys::Win32::Security::{
        CopySid, CreateRestrictedToken, GetLengthSid, GetTokenInformation, OpenProcessToken,
        SetTokenInformation, TokenGroups, TokenIntegrityLevel, TokenUser,
        CREATE_RESTRICTED_TOKEN_FLAGS, DISABLE_MAX_PRIVILEGE, SE_GROUP_USE_FOR_DENY_ONLY,
        SID_AND_ATTRIBUTES, TOKEN_ACCESS_MASK, TOKEN_ADJUST_DEFAULT, TOKEN_DUPLICATE, TOKEN_GROUPS,
        TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const SE_GROUP_USE_FOR_DENY_ONLY_ATTR: u32 = SE_GROUP_USE_FOR_DENY_ONLY;
    // S-1-16-8192 = Medium Mandatory Level (W-01: token integrity must be Medium).
    const MEDIUM_INTEGRITY_SID: &str = "S-1-16-8192";

    fn to_wide(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
        v.push(0);
        v
    }

    /// RAII guard freeing a SID allocated by `ConvertStringSidToSidW`.
    struct SidGuard(windows_sys::Win32::Foundation::PSID);
    impl Drop for SidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { windows_sys::Win32::Foundation::LocalFree(self.0 as _) };
            }
        }
    }

    pub fn current_user_sid_string() -> Result<String> {
        let mut proc_token: HANDLE = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut proc_token) };
        if ok == 0 {
            return Err(Error::Policy(format!(
                "OpenProcessToken for worker SID failed: error {}",
                unsafe { GetLastError() }
            )));
        }
        let user = query_token_user(proc_token);
        unsafe { CloseHandle(proc_token) };
        let user = user?;

        let mut text: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(user.as_ptr(), &mut text) };
        if ok == 0 || text.is_null() {
            return Err(Error::Policy(format!(
                "ConvertSidToStringSidW failed: error {}",
                unsafe { GetLastError() }
            )));
        }
        let value = unsafe {
            let mut len = 0usize;
            while *text.add(len) != 0 {
                len += 1;
            }
            String::from_utf16(std::slice::from_raw_parts(text, len))
        };
        unsafe { windows_sys::Win32::Foundation::LocalFree(text as HLOCAL) };
        value.map_err(|error| Error::Policy(format!("worker SID is not UTF-16: {error}")))
    }

    /// RAII handle to the per-task restricted primary token.
    pub struct RestrictedToken {
        handle: HANDLE,
    }

    impl RestrictedToken {
        /// Build a restricted token from the current process (the `xmatr-worker`
        /// service account): disable every privilege and mark every group SID
        /// deny-only. The user SID remains enabled for the normal access check;
        /// only `task_sid` participates in the restricting-SID check.
        pub fn build(task_sid: &str) -> Result<Self> {
            let mut proc_token: HANDLE = ptr::null_mut();
            let access: TOKEN_ACCESS_MASK = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
            let ok = unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut proc_token) };
            if ok == 0 {
                return Err(Error::Policy(format!(
                    "OpenProcessToken failed: error {}",
                    unsafe { GetLastError() }
                )));
            }

            let created = (|| -> Result<HANDLE> {
                // Keep the owned SID buffers alive until CreateRestrictedToken returns.
                let groups = query_token_groups(proc_token)?;
                let mut disable: Vec<SID_AND_ATTRIBUTES> = groups
                    .iter()
                    .map(|group| SID_AND_ATTRIBUTES {
                        Sid: group.as_ptr(),
                        Attributes: SE_GROUP_USE_FOR_DENY_ONLY_ATTR,
                    })
                    .collect();

                // The single restricting SID: the task SID.
                let task_sid_guard = sid_from_string(task_sid)?;
                let restrict = [SID_AND_ATTRIBUTES {
                    Sid: task_sid_guard.0,
                    Attributes: 0,
                }];

                let mut new_token: HANDLE = ptr::null_mut();
                let flags: CREATE_RESTRICTED_TOKEN_FLAGS = DISABLE_MAX_PRIVILEGE;
                let ok = unsafe {
                    CreateRestrictedToken(
                        proc_token,
                        flags,
                        disable.len() as u32,
                        disable.as_mut_ptr(),
                        0,
                        ptr::null(),
                        restrict.len() as u32,
                        restrict.as_ptr(),
                        &mut new_token,
                    )
                };
                if ok == 0 || new_token.is_null() {
                    return Err(Error::Policy(format!(
                        "CreateRestrictedToken failed: error {}",
                        unsafe { GetLastError() }
                    )));
                }
                Ok(new_token)
            })();
            unsafe { CloseHandle(proc_token) };
            let token = RestrictedToken { handle: created? };
            token.set_medium_integrity()?;
            Ok(token)
        }

        pub fn handle(&self) -> HANDLE {
            self.handle
        }

        fn set_medium_integrity(&self) -> Result<()> {
            let guard = sid_from_string(MEDIUM_INTEGRITY_SID)?;
            let mut tia = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: guard.0,
                    Attributes: SE_GROUP_INTEGRITY,
                },
            };
            let ok = unsafe {
                SetTokenInformation(
                    self.handle,
                    TokenIntegrityLevel,
                    &mut tia as *mut _ as *mut _,
                    mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32,
                )
            };
            if ok == 0 {
                return Err(Error::Policy(format!(
                    "SetTokenInformation(Medium integrity) failed: error {}",
                    unsafe { GetLastError() }
                )));
            }
            Ok(())
        }
    }

    impl Drop for RestrictedToken {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.handle) };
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

    struct TokenSid(Vec<u8>);

    impl TokenSid {
        fn as_ptr(&self) -> windows_sys::Win32::Foundation::PSID {
            self.0.as_ptr() as windows_sys::Win32::Foundation::PSID
        }
    }

    unsafe fn clone_sid(sid: windows_sys::Win32::Foundation::PSID) -> Result<TokenSid> {
        let len = GetLengthSid(sid) as usize;
        if len == 0 {
            return Err(Error::Policy("GetLengthSid returned zero".into()));
        }
        let mut owned = vec![0u8; len];
        let ok = CopySid(
            len as u32,
            owned.as_mut_ptr() as windows_sys::Win32::Foundation::PSID,
            sid,
        );
        if ok == 0 {
            return Err(Error::Policy(format!(
                "CopySid failed: error {}",
                GetLastError()
            )));
        }
        Ok(TokenSid(owned))
    }

    fn query_token_user(token: HANDLE) -> Result<TokenSid> {
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
        if needed == 0 {
            return Err(Error::Policy("process token has no user SID".into()));
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut _,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(Error::Policy(format!(
                "GetTokenInformation(TokenUser) failed: error {}",
                unsafe { GetLastError() }
            )));
        }
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        unsafe { clone_sid(user.User.Sid) }
    }

    fn query_token_groups(token: HANDLE) -> Result<Vec<TokenSid>> {
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token, TokenGroups, ptr::null_mut(), 0, &mut needed) };
        if needed == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenGroups,
                buf.as_mut_ptr() as *mut _,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(Error::Policy(format!(
                "GetTokenInformation(TokenGroups) failed: error {}",
                unsafe { GetLastError() }
            )));
        }
        let groups = unsafe { &*(buf.as_ptr() as *const TOKEN_GROUPS) };
        let entries = unsafe {
            std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize)
        };
        entries
            .iter()
            .map(|entry| unsafe { clone_sid(entry.Sid) })
            .collect()
    }

    // Mandatory label struct used for integrity-level assignment. Windows API
    // type `TOKEN_MANDATORY_LABEL`; not exported by windows-sys 0.52 in all
    // feature sets, so defined locally to match the ABI.
    #[repr(C)]
    struct TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES,
    }
    const SE_GROUP_INTEGRITY: u32 = 0x00000020;
    const _TOKEN_INFO_CLASS_CHECK: TOKEN_INFORMATION_CLASS = TokenIntegrityLevel;
}

#[cfg(windows)]
pub use windows::{current_user_sid_string, RestrictedToken};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_sid_is_stable_and_unique() {
        let a = task_sid_string("task-001");
        let a2 = task_sid_string("task-001");
        let b = task_sid_string("task-002");
        assert_eq!(a, a2, "same task id must reproduce the same SID");
        assert_ne!(a, b, "different task ids must differ");
        assert!(a.starts_with("S-1-5-21-"));
        // Must be parseable back as a valid SID string by our ACL validators.
        assert!(a.len() > "S-1-5-21-".len());
    }

    #[test]
    fn task_sid_format_has_three_subauthorities() {
        let s = task_sid_string("abc");
        let parts: Vec<&str> = s.split('-').collect();
        // S-1-5-21-a-b-c => ["S","1","5","21","a","b","c"]
        assert_eq!(parts.len(), 7, "unexpected SID shape: {s}");
    }
}
