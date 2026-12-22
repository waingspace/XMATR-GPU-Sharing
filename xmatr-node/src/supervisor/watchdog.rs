//! Supervisor watchdog enforcing disk (W-08) and GPU VRAM (W-09, soft) limits
//! that the Job Object cannot express directly.
//!
//! The sizing/parsing helpers are portable and unit-tested; the polling thread
//! that shells out to `nvidia-smi` and terminates the Job is `#[cfg(windows)]`.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(windows)]
use std::thread;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Exit codes the watchdog uses when it terminates a violating Job. The verify
/// script distinguishes disk/GPU/duration violations by these codes.
pub const EXIT_DISK_LIMIT: u32 = 101;
pub const EXIT_GPU_LIMIT: u32 = 102;
pub const EXIT_DURATION_LIMIT: u32 = 103;

/// True when the wall-clock elapsed since `started_at` has reached `max_seconds`.
/// Enforced independently of the Job's `PerJobUserTimeLimit` (which only counts
/// user-mode CPU time and would let a sleeping task run forever) — B-WP4-3.
pub fn wall_clock_exceeded(started_at: Instant, max_seconds: u64) -> bool {
    if max_seconds == 0 {
        return true;
    }
    started_at.elapsed() >= Duration::from_secs(max_seconds)
}

/// Recursively sum the byte size of every regular file under `root`. Errors
/// during traversal (e.g. a file deleted mid-walk) are ignored: the next poll
/// re-measures.
pub fn dir_size_bytes(root: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Parse the CSV output of
/// `nvidia-smi --query-compute-apps=pid,used_memory --format=csv,noheader,nounits`
/// and sum the `used_memory` (MiB) for rows whose pid matches `pid`. Returns
/// `None` if the sample contains no row for `pid` (the process is not a
/// compute client yet).
pub fn parse_nvidia_smi_vram_mb(csv: &str, pid: u32) -> Option<u64> {
    let mut total: u64 = 0;
    let mut found = false;
    for line in csv.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split(',');
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let Some(mem_str) = parts.next() else {
            continue;
        };
        let Ok(row_pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        if row_pid != pid {
            continue;
        }
        let Ok(mem) = mem_str.trim().parse::<u64>() else {
            continue;
        };
        total = total.saturating_add(mem);
        found = true;
    }
    found.then_some(total)
}

pub fn vram_exceeds(sample_mb: Option<u64>, limit_mb: u64) -> bool {
    matches!(sample_mb, Some(m) if m > limit_mb)
}

#[derive(Debug, Clone)]
pub struct WatchdogConfig {
    pub interval: Duration,
    pub max_disk_mb: u64,
    pub max_vram_mb: u64,
    /// Wall-clock cap in seconds; enforced by the watchdog independently of the
    /// Job's CPU-time limit (B-WP4-3).
    pub max_duration_seconds: u64,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            max_disk_mb: 10_240,
            max_vram_mb: 6144,
            max_duration_seconds: 3600,
        }
    }
}

impl WatchdogConfig {
    pub fn from_limits(limits: &super::policy::TaskLimits) -> Self {
        Self {
            interval: Duration::from_secs(5),
            max_disk_mb: limits.max_disk_mb,
            max_vram_mb: limits.max_vram_mb,
            max_duration_seconds: limits.max_duration_seconds,
        }
    }
}

/// Background watchdog handle. Drop / `stop` signals the polling thread to exit
/// and joins it, so the Job handle is never used after the owning TaskProcess
/// tears it down.
pub struct Watchdog {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Watchdog {
    #[cfg(windows)]
    pub fn start(
        job_handle: windows_sys::Win32::Foundation::HANDLE,
        temp_dir: std::path::PathBuf,
        pid: u32,
        config: WatchdogConfig,
    ) -> Self {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let started_at = Instant::now();
        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                // Wall-clock deadline (W-07): independent of PerJobUserTimeLimit,
                // which only counts user-mode CPU time and would let a sleeping
                // task run past its cap (B-WP4-3).
                if wall_clock_exceeded(started_at, config.max_duration_seconds) {
                    tracing::warn!(
                        task_pid = pid,
                        limit_secs = config.max_duration_seconds,
                        "wall-clock duration limit exceeded; terminating job"
                    );
                    unsafe { TerminateJobObject(job_handle, EXIT_DURATION_LIMIT) };
                    break;
                }
                // Disk limit (W-08): temp dir size.
                let disk_mb = dir_size_bytes(&temp_dir) / (1024 * 1024);
                if disk_mb > config.max_disk_mb {
                    tracing::warn!(
                        task_pid = pid,
                        disk_mb,
                        limit_mb = config.max_disk_mb,
                        "disk limit exceeded; terminating job"
                    );
                    unsafe { TerminateJobObject(job_handle, EXIT_DISK_LIMIT) };
                    break;
                }
                // GPU VRAM soft limit (W-09): best-effort nvidia-smi sampling.
                if let Ok(out) = std::process::Command::new("nvidia-smi")
                    .args([
                        "--query-compute-apps=pid,used_memory",
                        "--format=csv,noheader,nounits",
                    ])
                    .output()
                {
                    if out.status.success() {
                        let csv = String::from_utf8_lossy(&out.stdout);
                        if vram_exceeds(parse_nvidia_smi_vram_mb(&csv, pid), config.max_vram_mb) {
                            tracing::warn!(
                                task_pid = pid,
                                limit_mb = config.max_vram_mb,
                                "GPU VRAM soft limit exceeded; terminating job"
                            );
                            unsafe { TerminateJobObject(job_handle, EXIT_GPU_LIMIT) };
                            break;
                        }
                    }
                }
                thread::sleep(config.interval);
            }
        });
        Watchdog {
            stop,
            handle: Some(handle),
        }
    }

    #[cfg(not(windows))]
    pub fn start(
        _job_handle: (),
        _temp_dir: std::path::PathBuf,
        _pid: u32,
        _config: WatchdogConfig,
    ) -> Self {
        Watchdog {
            stop: Arc::new(AtomicBool::new(false)),
            handle: None,
        }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_size_sums_regular_files_recursively() {
        let tmp = std::env::temp_dir().join(format!("xmatr-wd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("sub")).unwrap();
        std::fs::write(tmp.join("a.txt"), vec![0u8; 1000]).unwrap();
        std::fs::write(tmp.join("sub/b.bin"), vec![0u8; 2048]).unwrap();
        let size = dir_size_bytes(&tmp);
        assert_eq!(size, 3048);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_nvidia_smi_csv_for_pid() {
        let csv = "1234, 512\n5678, 1024\n1234, 256\n";
        assert_eq!(parse_nvidia_smi_vram_mb(csv, 1234), Some(768));
        assert_eq!(parse_nvidia_smi_vram_mb(csv, 5678), Some(1024));
        assert_eq!(parse_nvidia_smi_vram_mb(csv, 9999), None);
        assert_eq!(parse_nvidia_smi_vram_mb("", 1234), None);
    }

    #[test]
    fn vram_exceeds_only_when_above_limit() {
        assert!(!vram_exceeds(None, 1000));
        assert!(!vram_exceeds(Some(1000), 1000));
        assert!(vram_exceeds(Some(1001), 1000));
    }

    #[test]
    fn wall_clock_exceeded_tracks_elapsed_not_cpu_time() {
        let start = Instant::now();
        // max=0 means "already exceeded".
        assert!(wall_clock_exceeded(start, 0));
        // A freshly elapsed instant with a generous cap is not exceeded.
        assert!(!wall_clock_exceeded(start, 3600));
        // Simulate an instant in the past beyond the cap.
        let past = Instant::now() - Duration::from_secs(10);
        assert!(wall_clock_exceeded(past, 5));
    }

    #[test]
    fn watchdog_config_carries_duration_limit_from_task_limits() {
        let limits = super::super::policy::TaskLimits {
            max_duration_seconds: 120,
            ..super::super::policy::TaskLimits::default()
        };
        let cfg = WatchdogConfig::from_limits(&limits);
        assert_eq!(cfg.max_duration_seconds, 120);
    }
}
