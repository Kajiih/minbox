//! JSON encoding and decoding for atomic `RunHeartbeat` files (keeping `Store` serde-free).

use serde::{Deserialize, Serialize};

use crate::domain::{EpochSecs, RunHeartbeat};

/// Encodes `heartbeat` as pretty JSON bytes suitable for atomic `0o600` confinement writes.
///
/// # Errors
///
/// Returns `serde_json::Error` if serialization fails.
pub fn encode_heartbeat(heartbeat: &RunHeartbeat) -> Result<Vec<u8>, serde_json::Error> {
    let raw = RawHeartbeat {
        profile_name: heartbeat.profile_name.clone(),
        last_run_id: heartbeat.last_run_id.clone(),
        command: heartbeat.command.clone(),
        finished_at_epoch: heartbeat.finished_at.as_i64(),
        ok: heartbeat.ok,
        applied_count: heartbeat.applied_count,
        pending_count: heartbeat.pending_count,
    };
    let mut bytes = serde_json::to_vec_pretty(&raw)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Decodes a [`RunHeartbeat`] from UTF-8 JSON bytes read from disk.
///
/// # Errors
///
/// Returns `serde_json::Error` if the heartbeat JSON is malformed.
pub fn decode_heartbeat(bytes: &[u8]) -> Result<RunHeartbeat, serde_json::Error> {
    let raw: RawHeartbeat = serde_json::from_slice(bytes)?;
    Ok(RunHeartbeat {
        profile_name: raw.profile_name,
        last_run_id: raw.last_run_id,
        command: raw.command,
        finished_at: EpochSecs::from_secs(raw.finished_at_epoch),
        ok: raw.ok,
        applied_count: raw.applied_count,
        pending_count: raw.pending_count,
    })
}

#[derive(Serialize, Deserialize)]
struct RawHeartbeat {
    profile_name: String,
    last_run_id: String,
    command: String,
    finished_at_epoch: i64,
    ok: bool,
    applied_count: usize,
    pending_count: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_heartbeat_json_bytes() {
        let heartbeat = RunHeartbeat {
            profile_name: "corp".to_owned(),
            last_run_id: "20261219T180000Z-1".to_owned(),
            command: "sync".to_owned(),
            finished_at: EpochSecs::from_secs(1_766_167_200),
            ok: true,
            applied_count: 3,
            pending_count: 0,
        };
        let encoded = encode_heartbeat(&heartbeat).unwrap();
        let decoded = decode_heartbeat(&encoded).unwrap();
        assert_eq!(decoded, heartbeat);
    }
}
