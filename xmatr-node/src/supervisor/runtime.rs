//! Task Runtime launch: applies every P0 isolation control then spawns the
//! task process under the restricted token inside the Job Object (W-01..W-10).
//!
//! The launch configuration is validated in portable code; the Win32 execution
//! is `#[cfg(windows)]`. On non-Windows hosts `launch` returns a clear error so
//! the CLI can report "requires Windows" instead of silently no-op'ing.

use std::path::PathBuf;

use crate::error::{Error, Result};

#[cfg(windows)]
use super::acl::{apply_sddl_to_path, sddl_to_security_descriptor};
#[cfg_attr(not(windows), allow(unused_imports))]
use super::acl::{task_pipe_sddl, temp_dir_sddl};
#[cfg_attr(not(windows), allow(unused_imports))]
use super::job::JobConfig;
#[cfg(windows)]
use super::job::JobObject;
#[cfg_attr(not(windows), allow(unused_imports))]
use super::policy::EnvPolicy;
use super::policy::{validate_task_id, NetworkPolicy, TaskLimits};
#[cfg_attr(not(windows), allow(unused_imports))]
use super::token::task_sid_string;
#[cfg(windows)]
use super::token::{current_user_sid_string, RestrictedToken};
#[cfg(windows)]
use super::watchdog::{Watchdog, WatchdogConfig};
use super::wfp::build_task_filters;
#[cfg(windows)]
use super::wfp::WfpEngine;

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
#[cfg(windows)]
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};

/// Configuration for launching one task Runtime under isolation.
#[derive(Debug, Clone)]
pub struct TaskLaunch {
    pub task_id: String,
    /// Command + arguments (argv[0] is the executable).
    pub command: Vec<String>,
    pub working_dir: PathBuf,
    pub limits: TaskLimits,
    pub network: NetworkPolicy,
    /// Inherited environment before sanitization.
    pub env: Vec<(String, String)>,
}

impl TaskLaunch {
    pub fn validate(&self) -> Result<()> {
        // task_id must be a safe single path component (S4): it is used verbatim
        // for the temp-dir name, the named-pipe name, and the WFP filter tag.
        validate_task_id(&self.task_id)?;
        if self.command.is_empty() || self.command[0].trim().is_empty() {
            return Err(Error::Policy("command must not be empty".into()));
        }
        self.limits.validate()?;
        // Network policy carries already-validated endpoints, but re-check that
        // the filter set builds (fail-closed) before launching.
        let _ = build_task_filters(&self.network)?;
        Ok(())
    }
}

/// The platform-specific outcome of a launch: a guard that owns every handle
/// and cleans up on drop (W-10). On Windows this holds the process, job, token,
/// WFP engine + filter keys, and the named pipe.
pub struct TaskProcess {
    #[allow(dead_code)]
    inner: TaskProcessInner,
}

#[cfg(windows)]
struct TaskProcessInner {
    process_handle: windows_sys::Win32::Foundation::HANDLE,
    thread_handle: windows_sys::Win32::Foundation::HANDLE,
    pid: u32,
    job: Option<JobObject>,
    #[allow(dead_code)]
    token: RestrictedToken,
    #[allow(dead_code)]
    engine: WfpEngine,
    filter_keys: Vec<windows_sys::core::GUID>,
    pipe_handle: windows_sys::Win32::Foundation::HANDLE,
    temp_dir: PathBuf,
    watchdog: Watchdog,
}

#[cfg(not(windows))]
struct TaskProcessInner;

impl TaskProcess {
    pub fn pid(&self) -> Option<u32> {
        #[cfg(windows)]
        {
            Some(self.inner.pid)
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Block until the task process exits, returning its exit code.
    pub fn wait(&mut self) -> Result<u32> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{GetLastError, WAIT_OBJECT_0};
            use windows_sys::Win32::System::Threading::{
                GetExitCodeProcess, WaitForSingleObject, INFINITE,
            };
            let wait = unsafe { WaitForSingleObject(self.inner.process_handle, INFINITE) };
            if wait != WAIT_OBJECT_0 {
                self.inner.watchdog.stop();
                return Err(Error::Policy(format!(
                    "WaitForSingleObject failed: gle={}",
                    unsafe { GetLastError() }
                )));
            }
            let mut code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(self.inner.process_handle, &mut code) };
            self.inner.watchdog.stop();
            if ok == 0 {
                return Err(Error::Policy(format!(
                    "GetExitCodeProcess failed: gle={}",
                    unsafe { GetLastError() }
                )));
            }
            Ok(code)
        }
        #[cfg(not(windows))]
        {
            Err(Error::Policy(
                "supervisor isolation requires Windows".into(),
            ))
        }
    }
}

#[cfg(windows)]
impl Drop for TaskProcess {
    fn drop(&mut self) {
        // Stop the watchdog FIRST: its polling thread holds the job handle and
        // may call TerminateJobObject. stop() is idempotent.
        self.inner.watchdog.stop();
        self.inner.engine.remove_filters(&self.inner.filter_keys);
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.inner.pipe_handle);
        }
        // Closing the last job handle kills the whole tree. Do it before
        // removing scratch because a surviving child keeps its cwd there.
        drop(self.inner.job.take());
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.inner.process_handle);
            windows_sys::Win32::Foundation::CloseHandle(self.inner.thread_handle);
        }
        // Job teardown is asynchronous; allow children to release their cwd.
        let mut last_error = None;
        for attempt in 0..5 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            match std::fs::remove_dir_all(&self.inner.temp_dir) {
                Ok(()) => return,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
                Err(error) => last_error = Some(error),
            }
        }
        if let Some(error) = last_error {
            tracing::warn!(
                path = %self.inner.temp_dir.display(),
                %error,
                "failed to remove task temp dir after 5 attempts"
            );
        }
    }
}

/// Launch the task under full isolation. On Windows this is the real path; on
/// any other platform it returns an error (the CLI surfaces it clearly).
pub fn launch(cfg: &TaskLaunch) -> Result<TaskProcess> {
    cfg.validate()?;
    launch_inner(cfg)
}

#[cfg(not(windows))]
fn launch_inner(_cfg: &TaskLaunch) -> Result<TaskProcess> {
    Err(Error::Policy(
        "supervisor runtime isolation is only implemented for Windows (cfg(windows)); \
         run this on the Windows A2000 node"
            .into(),
    ))
}

#[cfg(windows)]
fn launch_inner(cfg: &TaskLaunch) -> Result<TaskProcess> {
    use std::ptr;

    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CreateProcessWithTokenW, ResumeThread, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW,
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, LOGON_WITH_PROFILE, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    let task_sid = task_sid_string(&cfg.task_id);
    let worker_sid = current_user_sid_string()?;
    let limits_cfg = JobConfig::from_limits(&cfg.limits)?;

    // 1. Temp dir + ACL (trusted worker + own task SID + SYSTEM). W-03.
    let temp_dir = cfg.working_dir.join(&cfg.task_id);
    std::fs::create_dir_all(&temp_dir)?;
    apply_sddl_to_path(&temp_dir, &temp_dir_sddl(&task_sid, &worker_sid)?)?;
    // W-10: if any later step fails (WFP/token/CreateProcess), remove the temp
    // dir on the way out instead of leaking it. Disarmed once launch succeeds;
    // the running TaskProcess owns teardown from then on.
    let mut scratch_cleanup = TempDirCleanup::new(temp_dir.clone());

    // 2. Job Object (process/memory/CPU/duration limits + kill-on-close). W-06/W-07.
    let job = JobObject::create(&limits_cfg)?;

    // 3. Restricted token: privileges and group grants disabled; the worker
    //    user stays enabled for the normal check, with only the task SID in the
    //    restricting list for cross-task isolation. W-01/W-02.
    let token = RestrictedToken::build(&task_sid)?;

    // 4. WFP: default-deny outbound with explicit IP:port permits. W-05.
    let engine = WfpEngine::open_dynamic()?;
    let filters = build_task_filters(&cfg.network)?;
    let filter_keys = engine.apply_task_filters(&cfg.task_id, &task_sid, &filters)?;

    // 5. Per-task named pipe (Supervisor ↔ Runtime), ACL = trusted worker +
    //    own task SID + SYSTEM. W-04.
    let pipe_name = format!(r"\\.\pipe\xmatr-task-{}", cfg.task_id);
    let pipe_handle = create_task_pipe(&pipe_name, &task_sid, &worker_sid)?;

    // 6. Sanitized environment plus the own-task pipe endpoint. W-04.
    let env_block = build_env_block(&cfg.env, &pipe_name);

    // 7. Spawn under the restricted token, suspended, then assign to the job and
    //    resume so the process never runs outside the job.
    let mut cmd_wide = to_wide(&join_command_line(&cfg.command));
    let cwd_wide = to_wide_os(&temp_dir);
    let mut si = unsafe { std::mem::zeroed::<STARTUPINFOW>() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi = unsafe { std::mem::zeroed::<PROCESS_INFORMATION>() };

    let creation_flags: u32 =
        CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
    // CreateProcessWithTokenW (not CreateProcessAsUserW): the latter requires
    // SeIncreaseQuotaPrivilege / SeAssignPrimaryTokenPrivilege, which a plain
    // non-admin worker does not hold (gle=1314 ERROR_PRIVILEGE_NOT_HELD).
    // CreateProcessWithTokenW creates the process as the token's user via the
    // secondary logon service and does NOT need those privileges, so the worker
    // can spawn under its own restricted token without extra node privileges.
    let ok = unsafe {
        CreateProcessWithTokenW(
            token.handle(),
            LOGON_WITH_PROFILE,
            ptr::null(),
            cmd_wide.as_mut_ptr(),
            creation_flags,
            env_block.as_ptr() as *const _,
            cwd_wide.as_ptr(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        let gle = unsafe { GetLastError() };
        return Err(Error::Policy(format!(
            "CreateProcessWithTokenW failed: gle={gle} (task {})",
            cfg.task_id
        )));
    }

    job.assign_process(pi.hProcess).inspect_err(|_| {
        unsafe { CloseHandle(pi.hProcess) };
        unsafe { CloseHandle(pi.hThread) };
    })?;
    unsafe { ResumeThread(pi.hThread) };

    tracing::info!(
        task_id = %cfg.task_id,
        pid = pi.dwProcessId,
        "launched task runtime under isolation"
    );

    let job_handle = job.handle();
    let watchdog = Watchdog::start(
        job_handle,
        temp_dir.clone(),
        pi.dwProcessId,
        WatchdogConfig::from_limits(&cfg.limits),
    );

    // Launch succeeded: the TaskProcess now owns teardown of the temp dir.
    scratch_cleanup.disarm();

    Ok(TaskProcess {
        inner: TaskProcessInner {
            process_handle: pi.hProcess,
            thread_handle: pi.hThread,
            pid: pi.dwProcessId,
            job: Some(job),
            token,
            engine,
            filter_keys,
            pipe_handle,
            temp_dir,
            watchdog,
        },
    })
}

/// Best-effort removal of the per-task temp dir when a launch fails partway.
/// Armed on construction; `disarm()` once the running TaskProcess takes over.
#[cfg(windows)]
struct TempDirCleanup {
    dir: PathBuf,
    armed: bool,
}

#[cfg(windows)]
impl TempDirCleanup {
    fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

#[cfg(windows)]
impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        if self.armed {
            if let Err(error) = std::fs::remove_dir_all(&self.dir) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(
                        path = %self.dir.display(),
                        %error,
                        "failed to clean up task temp dir after launch failure"
                    );
                }
            }
        }
    }
}

#[cfg(windows)]
fn create_task_pipe(name: &str, task_sid: &str, worker_sid: &str) -> Result<HANDLE> {
    let wide = to_wide(name);
    let sd = sddl_to_security_descriptor(&task_pipe_sddl(task_sid, worker_sid)?)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            65536,
            65536,
            0,
            &sa,
        )
    };
    if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(Error::Policy(format!(
            "CreateNamedPipeW failed: gle={}",
            unsafe { GetLastError() }
        )));
    }
    Ok(handle)
}

#[cfg(any(windows, test))]
const TASK_PIPE_ENV: &str = "XMATR_TASK_PIPE";

#[cfg(any(windows, test))]
fn task_environment(env: &[(String, String)], pipe_name: &str) -> Vec<(String, String)> {
    let policy = EnvPolicy::default();
    let mut sanitized: Vec<(String, String)> = policy.sanitize(env).into_iter().cloned().collect();
    sanitized.push((TASK_PIPE_ENV.into(), pipe_name.into()));
    sanitized
}

/// Build the Unicode environment block for CreateProcessWithTokenW:
/// `NAME=VALUE\0` pairs followed by an extra `\0`, UTF-16, sanitized through
/// the env policy.
#[cfg(windows)]
fn build_env_block(env: &[(String, String)], pipe_name: &str) -> Vec<u16> {
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in task_environment(env, pipe_name) {
        let pair = format!("{k}={v}");
        block.extend(pair.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
    v.push(0);
    v
}

#[cfg(windows)]
fn to_wide_os(p: &std::path::Path) -> Vec<u16> {
    let mut v: Vec<u16> = OsStr::new(p).encode_wide().collect();
    v.push(0);
    v
}

#[cfg_attr(not(windows), allow(dead_code))]
fn quote_windows_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || c == '"');
    if !needs_quotes {
        return arg.to_owned();
    }

    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                // CommandLineToArgvW treats 2n+1 slashes before a quote as n
                // literal slashes plus an escaped quote.
                quoted.extend(std::iter::repeat('\\').take(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.extend(std::iter::repeat('\\').take(backslashes));
                backslashes = 0;
                quoted.push(ch);
            }
        }
    }
    quoted.extend(std::iter::repeat('\\').take(backslashes * 2));
    quoted.push('"');
    quoted
}

#[cfg_attr(not(windows), allow(dead_code))]
fn join_command_line(args: &[String]) -> String {
    args.iter()
        .map(|arg| quote_windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_validates_task_id_and_command() {
        let mut cfg = valid_launch();
        cfg.task_id = "  ".into();
        assert!(launch(&cfg).is_err() || cfg.validate().is_err());

        let mut cfg2 = valid_launch();
        cfg2.command.clear();
        assert!(cfg2.validate().is_err());
    }

    #[test]
    fn command_line_quoting() {
        let args = vec![
            "python".to_string(),
            "run task.py".to_string(),
            "--x".to_string(),
        ];
        let line = join_command_line(&args);
        assert!(line.starts_with("python "));
        assert!(line.contains("\"run task.py\""));
        assert!(line.ends_with(" --x"));
    }

    #[test]
    fn command_line_preserves_non_quote_backslashes() {
        let script = r"$pipeName = $env:XMATR_TASK_PIPE -replace '^\\\.\\pipe\\', ''";
        let line = join_command_line(&["powershell".into(), "-Command".into(), script.into()]);
        assert_eq!(line, format!("powershell -Command \"{script}\""));

        let path = r"C:\Windows\System32\whoami.exe";
        assert_eq!(join_command_line(&[path.into()]), path);
    }

    #[test]
    fn command_line_escapes_only_backslashes_adjacent_to_quotes() {
        assert_eq!(join_command_line(&[String::new()]), "\"\"");
        assert_eq!(
            join_command_line(&[r"C:\Program Files\XMATR\".into()]),
            r#""C:\Program Files\XMATR\\""#
        );
        assert_eq!(join_command_line(&[r#"a"b c"#.into()]), r#""a\"b c""#);
        assert_eq!(join_command_line(&[r#"a\"b c"#.into()]), r#""a\\\"b c""#);
    }

    #[test]
    fn own_task_pipe_is_injected_after_env_sanitization() {
        let env = vec![
            ("PATH".into(), "C:\\Windows\\System32".into()),
            (TASK_PIPE_ENV.into(), r"\\.\pipe\attacker-controlled".into()),
            ("XMATR_TOKEN".into(), "must-not-leak".into()),
        ];
        let pipe = r"\\.\pipe\xmatr-task-t-1";
        let actual = task_environment(&env, pipe);
        let pipe_values: Vec<_> = actual
            .iter()
            .filter(|(key, _)| key == TASK_PIPE_ENV)
            .collect();
        assert_eq!(pipe_values.len(), 1);
        assert_eq!(pipe_values[0].1, pipe);
        assert!(actual.iter().any(|(key, _)| key == "PATH"));
        assert!(!actual.iter().any(|(key, _)| key == "XMATR_TOKEN"));
    }

    fn valid_launch() -> TaskLaunch {
        TaskLaunch {
            task_id: "t-1".into(),
            command: vec!["python".into(), "probe.py".into()],
            working_dir: std::env::temp_dir(),
            limits: TaskLimits::default(),
            network: NetworkPolicy::default(),
            env: vec![],
        }
    }
}
