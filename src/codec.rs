//! Boundary parsing, TOML overlay loading, ICS/MIME decoding, redaction, heartbeat, and NDJSON framing.

omnicoach_arch::architecture_component!(Codec);

mod config;
mod heartbeat;
mod ics;
mod mime;
mod ndjson;
mod redact;

pub use self::config::load_profile_config;
pub use self::heartbeat::{decode_heartbeat, encode_heartbeat};
pub use self::ics::{IcsParseOutcome, parse_ics_event};
pub use self::mime::{
    decode_base64url, parse_history_page, parse_live_filter, parse_live_label, parse_message_full,
    parse_message_meta,
};
pub use self::ndjson::{
    MAX_NDJSON_LINE_BYTES, decode_hello_response, decode_resolve_batch_response,
    encode_hello_request, encode_resolve_batch_request, encode_shutdown_request,
};
