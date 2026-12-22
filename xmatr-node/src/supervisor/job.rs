//! Job Object configuration and lifecycle (W-06 process/memory, W-07 CPU/duration).
//!
//! The limit values are validated in portable code ([`JobConfig`]) so the
//! policy can be unit-tested anywhere; the Win32 `CreateJobObject` /
//! `SetInformationJobObject` application is `#[cfg(windows)]` and only runs on
//! the Windows A2000 node.

use crate::error::{Error, Result};

use super::policy::TaskLimits;

/// Translated, validated Job Object limits ready to apply to a Win32 Job.
/// All byte/time fields are in Win32-native units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobConfig {
    pub max_processes: u32,
    pub memory_limit_bytes: usize,
    /// Wall-clock cap expressed in 100-ns units for `PerJobUserTimeLimit`.
    pub job_time_limit_100ns: i64,
    /// CPU rate cap as a percentage of one core, 1..=10000.
    pub cpu_rate: u32,
}

const MB: u64 = 1024 * 1024;
const HNS_PER_SEC: i64 = 10_000_000; // 100-ns units per second

impl JobConfig {
    pub fn from_limits(limits: &TaskLimits) -> Result<Self> {
        limits.validate()?;
        let memory_limit_bytes = limits
            .memory_mb
            .checked_mul(MB)
            .ok_or_else(|| Error::Policy("memory_mb overflow".into()))?;
        let job_time = limits
            .max_duration_seconds
            .checked_mul(10_000_000)
            .ok_or_else(|| Error::Policy("max_duration_seconds overflow".into()))?;
        Ok(Self {
            max_processes: limits.max_process_count,
            memory_limit_bytes: usize::try_from(memory_limit_bytes)
                .map_err(|_| Error::Policy("memory limit exceeds platform width".into()))?,
            job_time_limit_100ns: i64::try_from(job_time)
                .map_err(|_| Error::Policy("duration limit overflow".into()))?,
            cpu_rate: limits.cpu_rate_percent,
        })
    }

    pub fn hns_per_sec() -> i64 {
        HNS_PER_SEC
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::mem;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectCpuRateControlInformation,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
        JOBOBJECT_BASIC_LIMIT_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
        JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    };

    /// RAII wrapper around a Win32 Job Object handle; closing it (or the
    /// Supervisor exiting) kills every process in the job because
    /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is set (W-10 cleanup).
    pub struct JobObject {
        handle: HANDLE,
    }

    impl JobObject {
        pub fn create(config: &JobConfig) -> Result<Self> {
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if handle.is_null() {
                return Err(Error::Policy(format!(
                    "CreateJobObjectW failed: error {}",
                    unsafe { GetLastError() }
                )));
            }
            let job = JobObject { handle };
            job.apply_extended_limits(config)?;
            job.apply_cpu_rate(config)?;
            Ok(job)
        }

        pub fn handle(&self) -> HANDLE {
            self.handle
        }

        pub fn assign_process(&self, process: HANDLE) -> Result<()> {
            let ok = unsafe { AssignProcessToJobObject(self.handle, process) };
            if ok == 0 {
                return Err(Error::Policy(format!(
                    "AssignProcessToJobObject failed: error {}",
                    unsafe { GetLastError() }
                )));
            }
            Ok(())
        }

        pub fn terminate(&self, exit_code: u32) {
            unsafe { TerminateJobObject(self.handle, exit_code) };
        }

        fn apply_extended_limits(&self, config: &JobConfig) -> Result<()> {
            let flags: u32 = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_JOB_TIME
                | JOB_OBJECT_LIMIT_JOB_MEMORY
                | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            let basic = JOBOBJECT_BASIC_LIMIT_INFORMATION {
                PerProcessUserTimeLimit: 0,
                PerJobUserTimeLimit: config.job_time_limit_100ns,
                LimitFlags: flags,
                MinimumWorkingSetSize: 0,
                MaximumWorkingSetSize: usize::MAX,
                ActiveProcessLimit: config.max_processes,
                Affinity: 0,
                PriorityClass: 0,
                SchedulingClass: 0,
            };
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
                BasicLimitInformation: basic,
                IoInfo: unsafe { mem::zeroed() },
                ProcessMemoryLimit: config.memory_limit_bytes,
                JobMemoryLimit: config.memory_limit_bytes,
                PeakProcessMemoryUsed: 0,
                PeakJobMemoryUsed: 0,
            };
            let ok = unsafe {
                SetInformationJobObject(
                    self.handle,
                    JobObjectExtendedLimitInformation,
                    &mut info as *mut _ as *const _,
                    mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(Error::Policy(format!(
                    "SetInformationJobObject(extended) failed: error {}",
                    unsafe { GetLastError() }
                )));
            }
            Ok(())
        }

        fn apply_cpu_rate(&self, config: &JobConfig) -> Result<()> {
            let mut info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                    | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: unsafe { mem::zeroed() },
            };
            unsafe { info.Anonymous.CpuRate = config.cpu_rate };
            let ok = unsafe {
                SetInformationJobObject(
                    self.handle,
                    JobObjectCpuRateControlInformation,
                    &info as *const _ as *const _,
                    mem::size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(Error::Policy(format!(
                    "SetInformationJobObject(cpu-rate) failed: error {}",
                    unsafe { GetLastError() }
                )));
            }
            Ok(())
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

#[cfg(windows)]
pub use windows::JobObject;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_mb_and_seconds_to_native_units() {
        let limits = TaskLimits {
            memory_mb: 512,
            max_duration_seconds: 120,
            cpu_rate_percent: 5000,
            max_process_count: 16,
            ..TaskLimits::default()
        };
        let cfg = JobConfig::from_limits(&limits).unwrap();
        assert_eq!(cfg.max_processes, 16);
        assert_eq!(cfg.memory_limit_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.job_time_limit_100ns, 120 * JobConfig::hns_per_sec());
        assert_eq!(cfg.cpu_rate, 5000);
    }

    #[test]
    fn rejects_invalid_limits() {
        let bad = TaskLimits {
            max_process_count: 0,
            ..TaskLimits::default()
        };
        assert!(JobConfig::from_limits(&bad).is_err());
    }
}
