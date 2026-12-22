//! Portable SDDL (Security Descriptor Definition Language) builders for the
//! Windows isolation controls (W-03, W-04, named-pipe isolation).
//!
//! These functions only compose the SDDL *string* from resolved SIDs, so the
//! security-critical composition — which trustees get which rights, whether
//! inheritance is broken, that `xmatr-worker` is excluded from the task temp
//! dir — can be unit-tested on any host. The Win32 application of the
//! descriptor to a real object lives behind `#[cfg(windows)]` below and is
//! exercised only on Windows.
//!
//! SDDL reference: `D:` = DACL, `P` = protected (breaks inherited ACEs),
//! `A` = allow, `GA` = generic all, `GR` = generic read, `SY` = SYSTEM SID,
//! a `S-1-...` string = explicit trustee.

use crate::error::{Error, Result};

/// Reject obviously malformed SID strings before they are embedded in an SDDL.
/// A real SID starts with `S-1-`; blank/empty inputs would otherwise silently
/// produce an SDDL that grants access to nobody or parse-fail at apply time.
fn validate_sid(sid: &str) -> Result<()> {
    let trimmed = sid.trim();
    if trimmed.is_empty() {
        return Err(Error::Policy("SID must not be empty".into()));
    }
    if !trimmed.starts_with("S-1-") {
        return Err(Error::Policy(format!(
            "SID must start with 'S-1-', got: {trimmed}"
        )));
    }
    Ok(())
}

/// SDDL for a per-task temp directory (W-03): only the task SID and SYSTEM get
/// generic access; inheritance is BROKEN (`D:P`) so no `xmatr-worker` ACE and
/// no inherited ACE reaches the task. The Runtime token carries the task SID as
/// a restricted SID; `xmatr-worker` is intentionally absent so the node service
/// account cannot read another task's scratch.
pub fn temp_dir_sddl(task_sid: &str) -> Result<String> {
    validate_sid(task_sid)?;
    Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;{task_sid})"))
}

/// SDDL for the node secrets directory (W-04): only SYSTEM (full) and the
/// `xmatr-worker` service account (read) may access it. No task SID appears, so
/// a task process cannot enumerate or read the node certificate private key or
/// control-plane tokens — the directory is invisible to the task token.
pub fn secrets_dir_sddl(worker_sid: &str) -> Result<String> {
    validate_sid(worker_sid)?;
    Ok(format!("D:P(A;;GA;;;SY)(A;;GR;;;{worker_sid})"))
}

/// SDDL for the node-service control named pipe (xmatr-node ↔ Supervisor):
/// only SYSTEM and `xmatr-worker`. A task Runtime (task SID only) cannot open
/// it, so the task cannot drive the Supervisor control channel.
pub fn control_pipe_sddl(worker_sid: &str) -> Result<String> {
    validate_sid(worker_sid)?;
    Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;{worker_sid})"))
}

/// SDDL for a per-task Supervisor ↔ Runtime named pipe: only the task SID and
/// SYSTEM. The task's own Runtime can connect; another task's SID is absent, so
/// task B cannot open task A's pipe (W-04: "Runtime 不能连接其他任务管道").
pub fn task_pipe_sddl(task_sid: &str) -> Result<String> {
    validate_sid(task_sid)?;
    Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;{task_sid})"))
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SetSecurityInfo, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    };

    /// RAII guard freeing a security descriptor allocated by
    /// `ConvertStringSecurityDescriptorToSecurityDescriptorW` (LocalAlloc).
    pub struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as HLOCAL) };
            }
        }
    }
    impl SdGuard {
        pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
            self.0
        }
    }

    pub fn sddl_to_security_descriptor(sddl: &str) -> Result<SdGuard> {
        let mut wide: Vec<u16> = OsStr::new(sddl).encode_wide().collect();
        wide.push(0);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1, // SDDL_REVISION_1
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(Error::Policy(format!(
                "invalid SDDL (Win32 error {}): {sddl}",
                unsafe { GetLastError() }
            )));
        }
        Ok(SdGuard(sd))
    }

    /// Extract the DACL pointer from a self-relative security descriptor.
    unsafe fn descriptor_dacl(sd: PSECURITY_DESCRIPTOR) -> *const std::ffi::c_void {
        let mut present = 0i32;
        let mut dacl: *mut std::ffi::c_void = ptr::null_mut();
        let mut defaulted = 0i32;
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        if ok == 0 || present == 0 || dacl.is_null() {
            ptr::null()
        } else {
            dacl
        }
    }

    const PROTECTED_DACL: u32 = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;

    /// Apply an SDDL string to a filesystem path as a protected DACL (inheritance
    /// broken). Used for the per-task temp dir and the node secrets dir.
    pub fn apply_sddl_to_path(path: &std::path::Path, sddl: &str) -> Result<()> {
        let guard = sddl_to_security_descriptor(sddl)?;
        let dacl = unsafe { descriptor_dacl(guard.0) };
        if dacl.is_null() {
            return Err(Error::Policy(format!("SDDL has no DACL: {sddl}")));
        }
        let mut wide: Vec<u16> = OsStr::new(path).encode_wide().collect();
        wide.push(0);
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wide.as_mut_ptr(),
                SE_FILE_OBJECT,
                PROTECTED_DACL,
                ptr::null(),
                ptr::null(),
                dacl as *const _,
                ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS as u32 {
            return Err(Error::Policy(format!(
                "SetNamedSecurityInfoW on {} failed: error {}",
                path.display(),
                rc
            )));
        }
        Ok(())
    }

    /// Apply an SDDL string to a kernel-object handle (the server end of a named
    /// pipe) as a protected DACL.
    pub fn apply_sddl_to_handle(handle: HANDLE, sddl: &str) -> Result<()> {
        let guard = sddl_to_security_descriptor(sddl)?;
        let dacl = unsafe { descriptor_dacl(guard.0) };
        if dacl.is_null() {
            return Err(Error::Policy(format!("SDDL has no DACL: {sddl}")));
        }
        let rc = unsafe {
            SetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                PROTECTED_DACL,
                ptr::null(),
                ptr::null(),
                dacl as *const _,
                ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS as u32 {
            return Err(Error::Policy(format!(
                "SetSecurityInfo on pipe failed: error {rc}"
            )));
        }
        // CloseHandle belongs to Foundation; reference it so the import is used
        // even if callers close handles elsewhere.
        let _ = CloseHandle;
        Ok(())
    }
}

#[cfg(windows)]
pub use windows::{apply_sddl_to_handle, apply_sddl_to_path, sddl_to_security_descriptor, SdGuard};

#[cfg(test)]
mod tests {
    use super::*;

    const TASK_SID: &str = "S-1-5-21-100-200-300-1001";
    const WORKER_SID: &str = "S-1-5-21-100-200-300-1000";

    #[test]
    fn temp_dir_grants_only_task_and_system_no_worker() {
        let sddl = temp_dir_sddl(TASK_SID).unwrap();
        assert!(sddl.contains("D:P"), "inheritance must be broken");
        assert!(sddl.contains(TASK_SID));
        assert!(sddl.contains(";;;SY)"));
        assert!(
            !sddl.contains(WORKER_SID),
            "xmatr-worker must NOT be in the task temp dir ACL"
        );
    }

    #[test]
    fn secrets_dir_excludes_all_task_sids() {
        let sddl = secrets_dir_sddl(WORKER_SID).unwrap();
        assert!(sddl.contains("D:P"));
        assert!(sddl.contains(WORKER_SID));
        assert!(sddl.contains(";;;SY)"));
        assert!(!sddl.contains(TASK_SID));
        assert!(sddl.contains("(A;;GR;;;"));
    }

    #[test]
    fn task_pipe_isolates_per_task_sid() {
        let pipe_a = task_pipe_sddl("S-1-5-21-1-2-3-111").unwrap();
        let sid_b = "S-1-5-21-1-2-3-222";
        assert!(!pipe_a.contains(sid_b));
    }

    #[test]
    fn control_pipe_grants_worker_and_system() {
        let sddl = control_pipe_sddl(WORKER_SID).unwrap();
        assert!(sddl.contains(WORKER_SID));
        assert!(sddl.contains(";;;SY)"));
        assert!(sddl.contains("D:P"));
    }

    #[test]
    fn rejects_empty_and_malformed_sids() {
        assert!(temp_dir_sddl("").is_err());
        assert!(temp_dir_sddl("   ").is_err());
        assert!(temp_dir_sddl("not-a-sid").is_err());
        assert!(secrets_dir_sddl("Administrators").is_err());
    }
}
