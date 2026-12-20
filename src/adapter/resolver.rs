//! Persistent NDJSON-over-stdio [`ExternalStateResolver`] adapter (`protocol_version: 1`).

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::codec::{
    MAX_NDJSON_LINE_BYTES, decode_hello_response, decode_resolve_batch_response,
    encode_hello_request, encode_resolve_batch_request, encode_shutdown_request,
};
use crate::domain::{
    CancelToken, ExternalItemState, ExternalStateResolver, ResolverSpec, TransportError,
};

const POLL_INTERVAL: Duration = Duration::from_millis(25);
const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_millis(250);
const MAX_STDERR_BYTES: usize = 8 * 1024;

/// Persistent external state resolver speaking versioned NDJSON over stdin/stdout without a shell.
pub struct NdjsonResolver {
    name: String,
    timeout: Duration,
    child: Child,
    stdin_tx: Option<Sender<String>>,
    lines: Receiver<Result<String, String>>,
    stderr_tail: Arc<Mutex<Vec<u8>>>,
    poisoned: bool,
}

impl NdjsonResolver {
    /// Spawns the resolver binary declared in `spec`, negotiates `protocol_version: 1`, and
    /// returns a ready persistent [`NdjsonResolver`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Uncertain`] if `argv` is empty, spawn fails, the handshake times
    /// out, or the child returns an incompatible protocol version.
    pub fn spawn(spec: &ResolverSpec, cancel: &CancelToken) -> Result<Self, TransportError> {
        if cancel.is_cancelled() {
            return Err(TransportError::Uncertain(format!(
                "resolver `{}` spawn cancelled by signal",
                spec.name
            )));
        }
        let Some((program, rest)) = spec.argv.split_first() else {
            return Err(TransportError::RejectedPermanent(format!(
                "resolver `{}` has empty argv",
                spec.name
            )));
        };

        let mut child = Command::new(program)
            .args(rest)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                TransportError::Uncertain(format!(
                    "failed to spawn resolver `{}` (`{program}`): {error}",
                    spec.name
                ))
            })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            TransportError::Uncertain(format!("resolver `{}` missing stdin pipe", spec.name))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            TransportError::Uncertain(format!("resolver `{}` missing stdout pipe", spec.name))
        })?;
        let stderr = child.stderr.take();

        let (stdin_tx, stdin_rx) = mpsc::channel::<String>();
        thread::spawn(move || write_stdin_frames(stdin, &stdin_rx));

        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || read_bounded_lines(stdout, &sender));

        let stderr_tail = Arc::new(Mutex::new(Vec::new()));
        if let Some(stderr_pipe) = stderr {
            let tail_sink = Arc::clone(&stderr_tail);
            thread::spawn(move || capture_bounded_stderr(stderr_pipe, &tail_sink));
        }

        let mut resolver = Self {
            name: spec.name.clone(),
            timeout: spec.timeout,
            child,
            stdin_tx: Some(stdin_tx),
            lines: receiver,
            stderr_tail,
            poisoned: false,
        };
        resolver.perform_hello(cancel)?;
        Ok(resolver)
    }

    fn perform_hello(&mut self, cancel: &CancelToken) -> Result<(), TransportError> {
        let frame = encode_hello_request().map_err(|error| {
            self.poisoned = true;
            TransportError::Uncertain(format!("resolver `{}` hello encode: {error}", self.name))
        })?;
        self.write_line(&frame)?;
        let reply = self.read_line_with_timeout(cancel)?;
        let _version = decode_hello_response(&reply).map_err(|error| {
            self.poisoned = true;
            TransportError::Uncertain(
                self.with_stderr(&format!("resolver `{}` hello failed: {error}", self.name)),
            )
        })?;
        Ok(())
    }

    fn write_line(&mut self, line: &str) -> Result<(), TransportError> {
        let Some(sender) = self.stdin_tx.as_ref() else {
            self.poisoned = true;
            return Err(TransportError::Uncertain(format!(
                "resolver `{}` stdin already closed",
                self.name
            )));
        };
        sender.send(line.to_owned()).map_err(|error| {
            self.poisoned = true;
            TransportError::Uncertain(self.with_stderr(&format!(
                "failed writing frame to resolver `{}`: {error}",
                self.name
            )))
        })
    }

    fn read_line_with_timeout(&mut self, cancel: &CancelToken) -> Result<String, TransportError> {
        let started = Instant::now();
        loop {
            if cancel.is_cancelled() {
                self.poisoned = true;
                return Err(TransportError::Uncertain(format!(
                    "resolver `{}` cancelled by signal",
                    self.name
                )));
            }
            let Some(remaining) = self.timeout.checked_sub(started.elapsed()) else {
                self.poisoned = true;
                return Err(TransportError::Uncertain(self.with_stderr(&format!(
                    "resolver `{}` timed out after {}s",
                    self.name,
                    self.timeout.as_secs()
                ))));
            };
            let slice = remaining.min(POLL_INTERVAL);
            match self.lines.recv_timeout(slice) {
                Ok(Ok(line)) => return Ok(line),
                Ok(Err(detail)) => {
                    self.poisoned = true;
                    return Err(TransportError::Uncertain(self.with_stderr(&format!(
                        "resolver `{}` read error: {detail}",
                        self.name
                    ))));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    self.poisoned = true;
                    return Err(TransportError::Uncertain(self.with_stderr(&format!(
                        "resolver `{}` closed stdout unexpectedly",
                        self.name
                    ))));
                }
            }
        }
    }

    fn with_stderr(&self, message: &str) -> String {
        let mut tail = self.read_stderr_tail();
        if tail.is_empty() {
            thread::sleep(Duration::from_millis(15));
            tail = self.read_stderr_tail();
        }
        if tail.is_empty() {
            message.to_owned()
        } else {
            format!("{message} (stderr: {tail})")
        }
    }

    fn read_stderr_tail(&self) -> String {
        self.stderr_tail
            .lock()
            .ok()
            .map_or_default(|guard| String::from_utf8_lossy(&guard).trim().to_owned())
    }
}

impl ExternalStateResolver for NdjsonResolver {
    fn resolve_batch(
        &mut self,
        item_ids: &[String],
        cancel: &CancelToken,
    ) -> Result<BTreeMap<String, ExternalItemState>, TransportError> {
        if self.poisoned {
            return Err(TransportError::Uncertain(format!(
                "resolver `{}` session poisoned after prior timeout or I/O failure",
                self.name
            )));
        }
        if item_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let frame = encode_resolve_batch_request(item_ids).map_err(|error| {
            self.poisoned = true;
            TransportError::Uncertain(format!("resolver `{}` encode: {error}", self.name))
        })?;
        self.write_line(&frame)?;
        let reply = self.read_line_with_timeout(cancel)?;
        decode_resolve_batch_response(&reply).map_err(|error| {
            self.poisoned = true;
            TransportError::Uncertain(
                self.with_stderr(&format!("resolver `{}` decode: {error}", self.name)),
            )
        })
    }
}

impl Drop for NdjsonResolver {
    fn drop(&mut self) {
        if !self.poisoned
            && let Ok(shutdown) = encode_shutdown_request()
        {
            let _ = self.write_line(&shutdown);
        }
        drop(self.stdin_tx.take());
        if self.poisoned {
            let _ = self.child.kill();
            let _ = self.child.wait();
            return;
        }
        let deadline = Instant::now() + SHUTDOWN_GRACE_PERIOD;
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(POLL_INTERVAL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn write_stdin_frames(mut stdin: impl Write, receiver: &Receiver<String>) {
    while let Ok(frame) = receiver.recv() {
        if stdin
            .write_all(frame.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush())
            .is_err()
        {
            break;
        }
    }
}

fn capture_bounded_stderr(mut stderr: impl Read, sink: &Mutex<Vec<u8>>) {
    let mut chunk = [0u8; 512];
    let mut total = 0usize;
    while total < MAX_STDERR_BYTES {
        let remaining = MAX_STDERR_BYTES - total;
        let to_read = chunk.len().min(remaining);
        let Ok(read_bytes) = stderr.read(&mut chunk[..to_read]) else {
            break;
        };
        if read_bytes == 0 {
            break;
        }
        total += read_bytes;
        if let Ok(mut guard) = sink.lock() {
            guard.extend_from_slice(&chunk[..read_bytes]);
        }
    }
}

fn read_bounded_lines(stdout: impl Read, sender: &Sender<Result<String, String>>) {
    let mut reader = BufReader::new(stdout);
    let max_bytes = (MAX_NDJSON_LINE_BYTES as u64).saturating_add(1);
    loop {
        let mut buffer = Vec::new();
        let read_result = reader
            .by_ref()
            .take(max_bytes)
            .read_until(b'\n', &mut buffer);
        match read_result {
            Ok(0) => break,
            Ok(_) => {
                if buffer.len() > MAX_NDJSON_LINE_BYTES {
                    let _ = sender.send(Err(format!(
                        "NDJSON line exceeded {MAX_NDJSON_LINE_BYTES}-byte cap"
                    )));
                    break;
                }
                let text = String::from_utf8(buffer)
                    .map_err(|error| format!("non-UTF-8 NDJSON frame: {error}"));
                if sender.send(text).is_err() {
                    break;
                }
            }
            Err(error) => {
                let _ = sender.send(Err(error.to_string()));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::domain::CompiledPattern;

    use super::*;

    fn test_spec(script: &str, timeout: Duration) -> ResolverSpec {
        ResolverSpec {
            name: "test-tracker".to_owned(),
            argv: vec!["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()],
            query: "from:tracker@example.com".to_owned(),
            id_pattern: CompiledPattern::new(r"\[#(\d+)\]").unwrap(),
            comment_header_pattern: None,
            footer_markers: vec![],
            muted_senders: vec![],
            muted_subaddress_tokens: vec![],
            self_senders: vec![],
            security_senders: vec![],
            security_alert_labels: vec![],
            timeout,
        }
    }

    #[test]
    fn resolver_handles_handshake_and_resolve_batch() {
        let script = concat!(
            "while IFS= read -r line; do ",
            "case \"$line\" in ",
            "*hello*) printf '%s\\n' '{\"protocol_version\":1,\"resolver\":\"test-tracker\"}' ;; ",
            "*resolve_batch*) printf '%s\\n' '{\"protocol_version\":1,\"items\":{\"42\":{\"state\":\"closed_fixed\"}}}' ;; ",
            "*shutdown*) exit 0 ;; ",
            "esac; done"
        );
        let cancel = CancelToken::new();
        let mut resolver =
            NdjsonResolver::spawn(&test_spec(script, Duration::from_secs(2)), &cancel).unwrap();

        let states = resolver.resolve_batch(&["42".to_owned()], &cancel).unwrap();
        assert_eq!(states.get("42"), Some(&ExternalItemState::ClosedFixed));
    }

    #[test]
    fn resolver_surfaces_stderr_on_decode_error_and_times_out_cleanly() {
        let bad_script = concat!(
            "IFS= read -r _; ",
            "printf '%s\\n' '{\"protocol_version\":1,\"resolver\":\"test-tracker\"}'; ",
            "IFS= read -r _; ",
            "printf 'boom-diagnostic\\n' >&2; ",
            "printf 'not-json\\n'"
        );
        let cancel = CancelToken::new();
        let mut bad =
            NdjsonResolver::spawn(&test_spec(bad_script, Duration::from_secs(2)), &cancel).unwrap();
        let decode_error = bad
            .resolve_batch(&["1".to_owned()], &cancel)
            .unwrap_err()
            .to_string();

        let slow_script = "sleep 5";
        let timeout_error =
            NdjsonResolver::spawn(&test_spec(slow_script, Duration::from_millis(80)), &cancel)
                .err()
                .map_or_default(|error| error.to_string());

        assert!(decode_error.contains("boom-diagnostic"));
        assert!(timeout_error.contains("timed out"));
    }
}
