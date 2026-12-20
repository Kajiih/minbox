//! Hardened argv subprocess runner (zero shell, optional stdin pipe, bounded output, timeout, cooperative cancel).

use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::domain::{CancelToken, TransportError};

const MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const ERROR_SNIPPET_CHARS: usize = 400;
const NOT_FOUND_PHRASE: &str = "not found";

/// Captured output from a completed subprocess execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Process exit status code (`-1` if terminated by signal).
    pub exit_code: i32,
    /// Captured stdout bytes (capped at `32 MiB`).
    pub stdout: Vec<u8>,
    /// Captured stderr text (capped at `32 MiB`).
    pub stderr: String,
}

/// Runs `program` with direct `args` (never via a shell) and null stdin, honoring `timeout` and `cancel`.
///
/// # Errors
///
/// Returns [`TransportError::Uncertain`] on spawn failure, timeout, cancellation, or oversized output.
pub fn run_argv(
    program: &str,
    args: &[String],
    timeout: Duration,
    cancel: &CancelToken,
) -> Result<CommandOutput, TransportError> {
    run_argv_with_stdin(program, args, None, timeout, cancel)
}

/// Runs `program` with direct `args` (never via a shell) and optional `stdin_payload`, honoring
/// `timeout` and cooperative `cancel`.
///
/// # Errors
///
/// Returns [`TransportError::Uncertain`] on spawn failure, timeout, cancellation, or oversized output.
pub fn run_argv_with_stdin(
    program: &str,
    args: &[String],
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
    cancel: &CancelToken,
) -> Result<CommandOutput, TransportError> {
    if cancel.is_cancelled() {
        return Err(TransportError::Uncertain(
            "subprocess cancelled before spawn".to_owned(),
        ));
    }

    let stdin_stdio = if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    };

    let mut child = Command::new(program)
        .args(args)
        .stdin(stdin_stdio)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            TransportError::Uncertain(format!("failed to spawn `{program}`: {error}"))
        })?;

    let stdin_handle = stdin_payload.map(|bytes| {
        let payload = bytes.to_vec();
        let pipe = child.stdin.take();
        thread::spawn(move || {
            if let Some(mut writer) = pipe {
                let _ = writer.write_all(&payload);
            }
        })
    });

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = thread::spawn(move || read_capped_stream(stdout_pipe));
    let stderr_handle = thread::spawn(move || read_capped_stream(stderr_pipe));

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(exit_status)) => break exit_status,
            Ok(None) => {
                if cancel.is_cancelled() {
                    let _ = child.kill();
                    let _ = child.wait();
                    join_io_threads(stdin_handle, stdout_handle, stderr_handle);
                    return Err(TransportError::Uncertain(format!(
                        "subprocess `{program}` cancelled by signal"
                    )));
                }
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    join_io_threads(stdin_handle, stdout_handle, stderr_handle);
                    return Err(TransportError::Uncertain(format!(
                        "subprocess `{program}` timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                join_io_threads(stdin_handle, stdout_handle, stderr_handle);
                return Err(TransportError::Uncertain(format!(
                    "failed waiting on `{program}`: {error}"
                )));
            }
        }
    };

    if let Some(handle) = stdin_handle {
        let _ = handle.join();
    }
    let stdout = stdout_handle
        .join()
        .map_err(|_| TransportError::Uncertain("stdout reader thread panicked".to_owned()))?
        .map_err(TransportError::Uncertain)?;
    let stderr_bytes = stderr_handle
        .join()
        .map_err(|_| TransportError::Uncertain("stderr reader thread panicked".to_owned()))?
        .map_err(TransportError::Uncertain)?;

    Ok(CommandOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

/// Classifies a non-zero subprocess failure into the 5-variant [`TransportError`] taxonomy.
#[must_use]
pub fn classify_cli_failure(context: &str, output: &CommandOutput) -> TransportError {
    let stderr = output.stderr.trim();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stdout_trimmed = stdout.trim();
    let raw_detail = match (stderr.is_empty(), stdout_trimmed.is_empty()) {
        (true, _) => stdout_trimmed.to_owned(),
        (false, true) => stderr.to_owned(),
        (false, false) => format!("{stderr} | {stdout_trimmed}"),
    };
    classify_error_text(context, &raw_detail, output.exit_code)
}

/// Classifies raw error text (from stderr or JSONL `_error` fields) into the 5-variant
/// [`TransportError`] taxonomy using token-boundary HTTP status checks.
#[must_use]
pub fn classify_error_text(context: &str, raw_detail: &str, exit_code: i32) -> TransportError {
    let snippet: String = raw_detail
        .trim()
        .chars()
        .take(ERROR_SNIPPET_CHARS)
        .collect();
    let lower = raw_detail.to_ascii_lowercase();

    if lower.contains("starthistoryid") {
        return TransportError::CursorExpired;
    }
    if has_status_token(&lower, "429")
        || lower.contains("ratelimitexceeded")
        || lower.contains("userratelimitexceeded")
        || lower.contains("dailylimitexceeded")
        || lower.contains("quotaexceeded")
        || lower.contains("resource_exhausted")
        || lower.contains("resourceexhausted")
        || lower.contains("too many requests")
        || lower.contains("toomanyrequests")
    {
        return TransportError::RateLimited {
            retry_after: None,
            detail: format!("{context}: {snippet}"),
        };
    }
    if has_status_token(&lower, "401")
        || has_status_token(&lower, "403")
        || lower.contains("unauthenticated")
        || lower.contains("invalid_grant")
        || lower.contains("login required")
        || lower.contains("token expired")
        || lower.contains("permissiondenied")
        || lower.contains("permission_denied")
        || lower.contains("insufficientpermissions")
        || lower.contains("insufficient_permissions")
        || lower.contains("forbidden")
    {
        return TransportError::AuthRequired(format!("{context}: {snippet}"));
    }
    let looks_transient = has_status_token(&lower, "500")
        || has_status_token(&lower, "502")
        || has_status_token(&lower, "503")
        || has_status_token(&lower, "504")
        || lower.contains("backenderror")
        || lower.contains("unavailable")
        || lower.contains("deadline")
        || lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("connection reset")
        || has_status_token(&lower, "eof");
    if !looks_transient
        && (has_status_token(&lower, "400")
            || has_status_token(&lower, "404")
            || lower.contains("invalidargument")
            || lower.contains("invalid_argument")
            || lower.contains("badrequest")
            || lower.contains("notfound")
            || lower.contains("not_found")
            || lower.contains("failedprecondition")
            || lower.contains("failed_precondition")
            || lower.contains(NOT_FOUND_PHRASE))
    {
        return TransportError::RejectedPermanent(format!("{context}: {snippet}"));
    }

    TransportError::Uncertain(format!("{context} (exit {exit_code}): {snippet}"))
}

fn join_io_threads(
    stdin_handle: Option<thread::JoinHandle<()>>,
    stdout_handle: thread::JoinHandle<Result<Vec<u8>, String>>,
    stderr_handle: thread::JoinHandle<Result<Vec<u8>, String>>,
) {
    if let Some(handle) = stdin_handle {
        let _ = handle.join();
    }
    let _ = stdout_handle.join();
    let _ = stderr_handle.join();
}

fn has_status_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut search_from = 0usize;
    while let Some(offset) = haystack[search_from..].find(token) {
        let start = search_from + offset;
        let end = start + token.len();
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        search_from = start + 1;
    }
    false
}

fn read_capped_stream(stream: Option<impl std::io::Read>) -> Result<Vec<u8>, String> {
    let Some(mut reader) = stream else {
        return Ok(Vec::new());
    };
    let mut bytes = Vec::new();
    let limit = (MAX_OUTPUT_BYTES as u64).saturating_add(1);
    reader
        .by_ref()
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("failed reading subprocess output: {error}"))?;
    if bytes.len() > MAX_OUTPUT_BYTES {
        return Err(format!(
            "subprocess output exceeded {MAX_OUTPUT_BYTES}-byte cap"
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_403_and_ignores_digits_inside_message_ids() {
        let forbidden = classify_error_text("gmail", "googleapi: Error 403: forbidden", 1);
        let id_noise = classify_error_text("gmail", "transient error on msg401abc", 1);
        let quota = classify_error_text("gmail", "403 rateLimitExceeded", 1);

        assert!(matches!(forbidden, TransportError::AuthRequired(_)));
        assert!(matches!(id_noise, TransportError::Uncertain(_)));
        assert!(matches!(quota, TransportError::RateLimited { .. }));
    }

    #[test]
    fn run_argv_with_stdin_pipes_bytes_and_enforces_timeout() {
        let cancel = CancelToken::new();
        let echoed = run_argv_with_stdin(
            "/bin/cat",
            &[],
            Some(b"hello-minbox"),
            Duration::from_secs(2),
            &cancel,
        )
        .unwrap();
        let timed_out = run_argv(
            "/bin/sleep",
            &["5".to_owned()],
            Duration::from_millis(80),
            &cancel,
        );

        assert_eq!(echoed.exit_code, 0);
        assert_eq!(echoed.stdout, b"hello-minbox");
        assert!(matches!(timed_out, Err(TransportError::Uncertain(_))));
    }
}
