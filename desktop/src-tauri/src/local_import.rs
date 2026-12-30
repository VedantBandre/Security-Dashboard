use crate::evidence::{self, Evidence, Kind};
use crate::{capture, connections};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufWriter, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_ROWS: usize = 100_000;
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
const WORKER_TIMEOUT: Duration = Duration::from_secs(12);
const WORKER_FAILURE: &str = "The secure import worker could not finish. Check that this Fedora system supports Landlock and seccomp.";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub source: String,
    pub record_id: String,
    pub host: String,
    pub actor: String,
    pub service: String,
    pub src_ip: String,
    pub observed_at: String,
    pub observed_unix_nanos: i64,
    pub success: bool,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedImport {
    pub events: Vec<Event>,
    pub skipped: usize,
    pub rejected: usize,
}

#[derive(Debug, Deserialize, Serialize)]
enum InputProblem {
    Unreadable,
    TooLarge,
    TooManyRows,
    InvalidEvidence(Kind),
    Capture(capture::Problem),
}

impl InputProblem {
    fn message(self) -> String {
        match self {
            Self::Capture(problem) => problem.message(),
            Self::Unreadable => "The selected file could not be read.",
            Self::TooLarge => "The selected file exceeds the 32 MiB import limit.",
            Self::InvalidEvidence(kind) => kind.invalid(),
            Self::TooManyRows => "The selected file exceeds the 100,000-line import limit.",
        }
        .into()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputRecord {
    v: u32,
    id: String,
    source: String,
    host: String,
    #[serde(rename = "type")]
    kind: String,
    observed_at: String,
    actor: String,
    service: String,
    src_ip: String,
    outcome: String,
}

pub(crate) fn valid_identifier(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'@')
        })
}

pub(crate) fn valid_actor(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.trim() == value
        && !value.chars().any(|character| {
            character.is_control()
                || matches!(character, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn valid_identity(source: &str, id: &str, host: &str, actor: &str, service: &str) -> bool {
    valid_identifier(source, 64)
        && valid_identifier(id, 128)
        && valid_identifier(host, 128)
        && valid_actor(actor)
        && valid_identifier(service, 64)
}

fn normalized_time(value: &str) -> Option<(String, i64)> {
    if value.len() > 40 {
        return None;
    }
    let timestamp = OffsetDateTime::parse(value, &Rfc3339)
        .ok()?
        .to_offset(UtcOffset::UTC);
    let unix_nanos = timestamp.unix_timestamp_nanos().try_into().ok()?;
    Some((timestamp.format(&Rfc3339).ok()?, unix_nanos))
}

impl InputRecord {
    fn into_event(self) -> Option<Event> {
        if !valid_identity(
            &self.source,
            &self.id,
            &self.host,
            &self.actor,
            &self.service,
        ) {
            return None;
        }
        let (observed_at, observed_unix_nanos) = normalized_time(&self.observed_at)?;
        let src_ip = self.src_ip.parse::<IpAddr>().ok()?.to_string();
        let success = match self.outcome.as_str() {
            "success" => true,
            "failure" => false,
            _ => return None,
        };
        Some(Event {
            source: self.source,
            record_id: self.id,
            host: self.host,
            actor: self.actor,
            service: self.service,
            src_ip,
            observed_at,
            observed_unix_nanos,
            success,
        })
    }
}

impl ParsedImport {
    fn push_line(&mut self, line: &[u8], overlong: bool) {
        if overlong {
            self.rejected += 1;
        } else if line.iter().all(u8::is_ascii_whitespace) {
            self.skipped += 1;
        } else if let Ok(record) = serde_json::from_slice::<InputRecord>(line) {
            if record.v != 1 || record.kind != "auth" {
                self.skipped += 1;
            } else if let Some(event) = record.into_event() {
                self.events.push(event);
            } else {
                self.rejected += 1;
            }
        } else {
            self.rejected += 1;
        }
    }

    fn is_valid(&self) -> bool {
        self.events
            .len()
            .checked_add(self.skipped)
            .and_then(|rows| rows.checked_add(self.rejected))
            .is_some_and(|rows| rows <= MAX_ROWS)
            && self.events.iter().all(|event| {
                valid_identity(
                    &event.source,
                    &event.record_id,
                    &event.host,
                    &event.actor,
                    &event.service,
                ) && event
                    .src_ip
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.to_string() == event.src_ip)
                    && normalized_time(&event.observed_at).is_some_and(|(time, nanos)| {
                        time == event.observed_at && nanos == event.observed_unix_nanos
                    })
            })
    }
}

fn parse_input(input: impl BufRead) -> Result<ParsedImport, InputProblem> {
    parse_lines(input, ParsedImport::push_line)
}

fn parse_lines<T: Default>(
    mut input: impl BufRead,
    push_line: fn(&mut T, &[u8], bool),
) -> Result<T, InputProblem> {
    let mut import = T::default();
    let mut emit = |line: &[u8], overlong: bool| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        push_line(&mut import, line, overlong || line.len() > MAX_LINE_BYTES);
    };
    let mut line = Vec::with_capacity(MAX_LINE_BYTES + 1);
    let mut overlong = false;
    let mut bytes = 0;
    let mut rows = 0;
    loop {
        let available = input.fill_buf().map_err(|_| InputProblem::Unreadable)?;
        if available.is_empty() {
            break;
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let data = newline.unwrap_or(available.len());
        let consumed = data + usize::from(newline.is_some());
        bytes += consumed;
        if bytes > MAX_BYTES {
            return Err(InputProblem::TooLarge);
        }
        if rows == MAX_ROWS {
            return Err(InputProblem::TooManyRows);
        }
        if !overlong {
            if line.len() + data <= MAX_LINE_BYTES + 1 {
                line.extend_from_slice(&available[..data]);
            } else {
                overlong = true;
            }
        }
        input.consume(consumed);
        if newline.is_some() {
            emit(&line, overlong);
            rows += 1;
            line.clear();
            overlong = false;
        }
    }
    if !line.is_empty() || overlong {
        emit(&line, overlong);
    }
    Ok(import)
}

fn open_selected(path: &Path, max_bytes: usize) -> Result<File, String> {
    let not_regular =
        || "Choose a regular file. Symbolic links and special files are unsupported.".to_string();
    let unreadable = || InputProblem::Unreadable.message();
    let selection = fs::symlink_metadata(path).map_err(|_| unreadable())?;
    if !selection.is_file() {
        return Err(not_regular());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| unreadable())?;
    let metadata = file.metadata().map_err(|_| unreadable())?;
    if !metadata.is_file() {
        return Err(not_regular());
    }
    if (metadata.dev(), metadata.ino()) != (selection.dev(), selection.ino()) {
        return Err("The selected file changed while opening. Choose it again.".into());
    }
    if metadata.len() > max_bytes as u64 {
        return Err(match max_bytes {
            MAX_BYTES => InputProblem::TooLarge.message(),
            capture::MAX_BYTES => capture::Problem::TooLarge.message().into(),
            _ => format!(
                "The selected file exceeds the {} KiB limit.",
                max_bytes / 1024
            ),
        });
    }
    Ok(file)
}

pub fn parse_capture(path: &Path, cancel: &AtomicBool) -> Result<capture::Preview, String> {
    let output = worker_output(
        path,
        "--capture-worker",
        capture::MAX_BYTES,
        MAX_OUTPUT_BYTES,
        Some(cancel),
    )?;
    check_cancelled(Some(cancel))?;
    let response: Result<capture::Parsed, InputProblem> =
        serde_json::from_slice(&output).map_err(|_| WORKER_FAILURE)?;
    let preview = response
        .map_err(InputProblem::message)?
        .verify()
        .ok_or(WORKER_FAILURE)?;
    check_cancelled(Some(cancel))?;
    Ok(preview)
}

fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<(), String> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err("Capture preview cancelled.".into());
    }
    Ok(())
}

pub fn parse_selected(path: &Path) -> Result<ParsedImport, String> {
    parse_worker_lines(path, "--local-import-worker", ParsedImport::is_valid)
}

pub fn parse_connections(path: &Path) -> Result<connections::Parsed, String> {
    parse_worker_lines(
        path,
        "--connection-worker",
        |parsed: &connections::Parsed| parsed.is_valid(MAX_ROWS),
    )
}

fn parse_worker_lines<T: serde::de::DeserializeOwned>(
    path: &Path,
    argument: &str,
    validate: fn(&T) -> bool,
) -> Result<T, String> {
    let output = worker_output(path, argument, MAX_BYTES, MAX_OUTPUT_BYTES, None)?;
    let response: Result<T, InputProblem> =
        serde_json::from_slice(&output).map_err(|_| WORKER_FAILURE)?;
    let import = response.map_err(InputProblem::message)?;
    if !validate(&import) {
        return Err(WORKER_FAILURE.into());
    }
    Ok(import)
}

pub fn parse_evidence(path: &Path, kind: Kind) -> Result<Evidence, String> {
    let argument = match kind {
        Kind::Report => "--report-worker",
        Kind::Policy => "--policy-worker",
    };
    // Allow room for the JSON envelope and escaping of scanner messages.
    let output = worker_output(
        path,
        argument,
        kind.byte_limit(),
        4 * kind.byte_limit(),
        None,
    )?;
    let response: Result<Evidence, InputProblem> =
        serde_json::from_slice(&output).map_err(|_| WORKER_FAILURE)?;
    let evidence = response.map_err(InputProblem::message)?;
    if !evidence.is_canonical(kind) {
        return Err(WORKER_FAILURE.into());
    }
    Ok(evidence)
}

fn worker_output(
    path: &Path,
    argument: &str,
    max_bytes: usize,
    max_output: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, String> {
    check_cancelled(cancel)?;
    let file = open_selected(path, max_bytes)?;
    let executable = std::env::current_exe().map_err(|_| WORKER_FAILURE)?;
    let mut command = Command::new(executable);
    command
        .arg(argument)
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // The syscall runs after stdio redirection. Marking additional descriptors
    // close-on-exec preserves Rust's own exec-failure pipe until the exec call.
    unsafe {
        command.pre_exec(|| {
            const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    check_cancelled(cancel)?;
    let mut child = command.spawn().map_err(|_| WORKER_FAILURE)?;
    match read_worker(&mut child, max_output, cancel) {
        Ok(output) => Ok(output),
        Err(error) => {
            let _ = child.kill();
            // The import deadline must not depend on reaping a blocked process.
            let _ = thread::Builder::new().spawn(move || {
                let _ = child.wait();
            });
            Err(error)
        }
    }
}

fn read_worker(
    child: &mut Child,
    max_output: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + WORKER_TIMEOUT;
    let mut stdout = child.stdout.take().ok_or(WORKER_FAILURE)?;
    let fd = stdout.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(WORKER_FAILURE.into());
    }
    let mut output = Vec::new();
    let mut chunk = [0; 16 * 1024];
    let mut eof = false;
    while Instant::now() < deadline {
        check_cancelled(cancel)?;
        if eof {
            if let Some(status) = child.try_wait().map_err(|_| WORKER_FAILURE)? {
                return if status.success() {
                    Ok(output)
                } else {
                    Err(WORKER_FAILURE.into())
                };
            }
        } else {
            match stdout.read(&mut chunk) {
                Ok(0) => eof = true,
                Ok(length) if output.len() + length <= max_output => {
                    output.extend_from_slice(&chunk[..length]);
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                _ => return Err(WORKER_FAILURE.into()),
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    Err("The selected file took too long to check. Try a smaller export.".into())
}

pub fn run_capture_worker() -> Result<(), String> {
    run_restricted(|| capture::parse(io::stdin().lock()).map_err(InputProblem::Capture))
}

pub fn run_worker() -> Result<(), String> {
    run_restricted(|| parse_input(io::stdin().lock()))
}

pub fn run_connection_worker() -> Result<(), String> {
    run_restricted(|| parse_lines(io::stdin().lock(), connections::Parsed::push_line))
}

pub fn run_evidence_worker(kind: Kind) -> Result<(), String> {
    if kind == Kind::Report {
        evidence::prepare_report_patterns();
    }
    run_restricted(|| {
        let mut bytes = Vec::new();
        // Recheck the size at read time in case the selected file grew.
        io::stdin()
            .lock()
            .take(kind.byte_limit() as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| InputProblem::Unreadable)?;
        evidence::parse(&bytes, kind).map_err(|_| InputProblem::InvalidEvidence(kind))
    })
}

fn run_restricted<T: Serialize>(
    parse: impl FnOnce() -> Result<T, InputProblem>,
) -> Result<(), String> {
    restrict_filesystem().map_err(|_| WORKER_FAILURE)?;
    worker_limits().map_err(|_| WORKER_FAILURE)?;
    restrict_syscalls().map_err(|_| WORKER_FAILURE)?;
    let result = parse();
    let mut output = BufWriter::new(io::stdout().lock());
    serde_json::to_writer(&mut output, &result).map_err(|_| WORKER_FAILURE)?;
    output.flush().map_err(|_| WORKER_FAILURE.into())
}

fn worker_limits() -> io::Result<()> {
    for (resource, maximum) in [
        (libc::RLIMIT_CPU, 8),
        (libc::RLIMIT_AS, 768 * 1024 * 1024),
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_FSIZE, 0),
        (libc::RLIMIT_NOFILE, 3),
    ] {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(resource, &mut limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
        limit.rlim_max = limit.rlim_max.min(maximum);
        limit.rlim_cur = limit.rlim_cur.min(limit.rlim_max);
        if unsafe { libc::setrlimit(resource, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn restrict_filesystem() -> io::Result<()> {
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    #[repr(C)]
    struct Ruleset {
        filesystem: u64,
        network: u64,
        scope: u64,
    }
    // ABI 6 includes file-access bits 0–15, TCP bind/connect and scope
    // restrictions for abstract UNIX sockets and signaling other processes.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<Ruleset>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 6 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let ruleset = Ruleset {
        filesystem: (1 << 16) - 1,
        network: 0b11,
        scope: 0b11,
    };
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &ruleset,
            std::mem::size_of::<Ruleset>(),
            0u32,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor as libc::c_int) };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                descriptor.as_raw_fd(),
                0u32,
            )
        } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn restrict_syscalls() -> io::Result<()> {
    const ARCH_X86_64: u32 = 0xc000_003e;
    const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    const EQUAL: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    const TEST: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
    const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
    const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;

    const fn op(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    let mut filter = vec![
        op(LOAD, 4, 0, 0), // seccomp_data.arch
        op(EQUAL, ARCH_X86_64, 1, 0),
        op(RETURN, libc::SECCOMP_RET_KILL_PROCESS, 0, 0),
        op(LOAD, 0, 0, 0), // seccomp_data.nr
    ];
    // Only the input handle can be read and only the output pipe written.
    for (syscall, descriptor) in [(libc::SYS_read, 0), (libc::SYS_write, 1)] {
        filter.extend([
            op(EQUAL, syscall as u32, 0, 4),
            op(LOAD, 16, 0, 0), // low word of seccomp_data.args[0]
            op(EQUAL, descriptor, 0, 1),
            op(RETURN, ALLOW, 0, 0),
            op(RETURN, DENY, 0, 0),
        ]);
    }

    filter.extend([
        op(EQUAL, libc::SYS_mmap as u32, 0, 6),
        op(LOAD, 32, 0, 0), // low word of seccomp_data.args[2]: protection
        op(TEST, libc::PROT_EXEC as u32, 3, 0),
        op(LOAD, 40, 0, 0), // low word of seccomp_data.args[3]: flags
        op(TEST, libc::MAP_ANONYMOUS as u32, 0, 1),
        op(RETURN, ALLOW, 0, 0),
        op(RETURN, DENY, 0, 0),
        op(EQUAL, libc::SYS_mprotect as u32, 0, 4),
        op(LOAD, 32, 0, 0),
        op(TEST, libc::PROT_EXEC as u32, 1, 0),
        op(RETURN, ALLOW, 0, 0),
        op(RETURN, DENY, 0, 0),
    ]);

    // Only runtime bookkeeping and memory management remain available. No
    // process creation, IPC, networking, descriptor creation or filesystem access.
    for syscall in [
        libc::SYS_brk,
        libc::SYS_clock_gettime,
        libc::SYS_close,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_futex,
        libc::SYS_madvise,
        libc::SYS_mremap,
        libc::SYS_munmap,
        libc::SYS_restart_syscall,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_sched_yield,
    ] {
        filter.extend([op(EQUAL, syscall as u32, 0, 1), op(RETURN, ALLOW, 0, 0)]);
    }
    filter.push(op(RETURN, DENY, 0, 0));
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn parse_example(input: &[u8]) -> ParsedImport {
    parse_input(input).unwrap()
}

#[cfg(test)]
pub(crate) fn parse_connection_example(input: &[u8]) -> connections::Parsed {
    parse_lines(input, connections::Parsed::push_line).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const VALID: &str = r#"{"v":1,"id":"lab-001","source":"training-auth","host":"lab-01","type":"auth","observed_at":"2026-12-10T11:00:00+01:00","actor":"demo-user","service":"samba","src_ip":"2001:0db8::1","outcome":"failure"}"#;

    #[test]
    fn normalizes_supported_rows_and_classifies_other_lines() {
        let unsupported = VALID.replace(r#""v":1"#, r#""v":2"#);
        let invalid = VALID.replace("2001:0db8::1", "invalid IP");
        let input = format!("\n{unsupported}\n{invalid}\n{VALID}\r\n{VALID}");
        let parsed = parse_example(input.as_bytes());
        assert_eq!(
            (parsed.events.len(), parsed.skipped, parsed.rejected),
            (2, 2, 1)
        );
        assert_eq!(parsed.events[0].observed_at, "2026-12-10T10:00:00Z");
        assert_eq!(parsed.events[0].src_ip, "2001:db8::1");
        assert!(!parsed.events[0].success);
        assert!(parsed.is_valid());
    }

    #[test]
    fn ignores_overlong_lines_and_enforces_total_input_limits() {
        let mut input = vec![b'x'; MAX_LINE_BYTES + 2];
        input.extend_from_slice(format!("\n{VALID}\n").as_bytes());
        let parsed = parse_input(Cursor::new(input)).unwrap();
        assert_eq!((parsed.events.len(), parsed.rejected), (1, 1));
        assert!(matches!(
            parse_input(Cursor::new(vec![b'\n'; MAX_ROWS + 1])),
            Err(InputProblem::TooManyRows)
        ));
        assert!(matches!(
            parse_input(Cursor::new(vec![b'x'; MAX_BYTES + 1])),
            Err(InputProblem::TooLarge)
        ));
    }

    #[test]
    fn rejects_invalid_schema_ids_and_timestamps_without_returning_raw_content() {
        let rows = [
            VALID.replace("lab-001", "../bad"),
            VALID.replace("training-auth", "journal/unit.service"),
            VALID.replace("demo-user", r#"demo\u202euser"#),
            VALID.replace("+01:00", ""),
            VALID.replace("2026-12-10", "2380-12-10"),
            VALID.replace(r#""v":1"#, r#""v":1,"password":"test-value""#),
        ];
        let parsed = parse_input(Cursor::new(rows.join("\n"))).unwrap();
        assert!(parsed.events.is_empty());
        assert_eq!(parsed.rejected, rows.len());
        assert!(!serde_json::to_string(&parsed)
            .unwrap()
            .contains("test-value"));
    }

    #[test]
    fn validates_worker_output_again() {
        let mut parsed = parse_input(Cursor::new(VALID)).unwrap();
        parsed.events[0].source = "journal/unit.service".into();
        assert!(!parsed.is_valid());
        parsed.events[0].source = "training-auth".into();
        parsed.events[0].observed_unix_nanos = i64::MAX;
        assert!(!parsed.is_valid());
        parsed.rejected = usize::MAX;
        assert!(!parsed.is_valid());
    }

    #[test]
    fn capture_cancellation_stops_before_open_and_interrupts_a_waiting_worker() {
        let cancel = AtomicBool::new(true);
        assert!(
            matches!(parse_capture(Path::new("not-opened"), &cancel),Err(message) if message.contains("cancelled"))
        );
        // A pipe with no input is a deterministic stand-in for a slow worker.
        let mut child = Command::new("/usr/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        cancel.store(false, Ordering::Release);
        let result = thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(10));
                cancel.store(true, Ordering::Release);
            });
            read_worker(&mut child, 256, Some(&cancel))
        });
        let _ = child.kill();
        child.wait().unwrap();
        assert!(matches!(result,Err(message) if message.contains("cancelled")));
    }

    #[test]
    #[ignore = "requires the Fedora worker kernel features; run separately"]
    fn isolated_worker_denies_unrelated_access() {
        // Apply the two thread-local filters on a fresh thread. This keeps the
        // test runner unconfined and avoids any process-wide resource changes.
        thread::spawn(|| {
            let mut unrelated = File::open("/dev/null").unwrap();
            restrict_filesystem().unwrap();
            assert_eq!(
                File::open("/dev/null").unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            restrict_syscalls().unwrap();
            assert_eq!(
                File::open("/dev/null").unwrap_err().raw_os_error(),
                Some(libc::EPERM)
            );
            assert_eq!(
                unrelated.read(&mut [0]).unwrap_err().raw_os_error(),
                Some(libc::EPERM)
            );
            // SAFETY: socket takes three integers. No bind or connect occurs.
            let denied = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            assert_eq!(denied, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        })
        .join()
        .unwrap();
    }
}
