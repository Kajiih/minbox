//! Gmail REST JSON decoding (metadata, full MIME body, base64url, labels, canonical filters).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use jiff::Timestamp;
use jiff::fmt::rfc2822;
use serde_json::Value;

use crate::domain::{
    AccountId, AccountLabelId, CalendarNotificationToken, CompiledAction, CompiledCriteria,
    CompiledFilter, EmailAddress, EpochSecs, HistoryDelta, HistoryPage, LabelColor,
    LabelListVisibility, LabelName, LiveFilter, LiveLabel, MessageBody, MessageFull, MessageId,
    MessageListVisibility, MessageMeta, SizeComparison, ThreadId,
};

use super::ics::{IcsParseOutcome, parse_ics_event};
use super::redact::redact_text;

/// Decodes a Gmail base64url or standard base64 payload (padded or unpadded) into raw bytes.
///
/// # Errors
///
/// Returns `base64::DecodeError` if the input is not valid base64url or standard base64.
pub fn decode_base64url(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let compact: String = raw
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    URL_SAFE_NO_PAD
        .decode(&compact)
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| STANDARD.decode(&compact))
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
}

/// Parses a Gmail REST label JSON object into a [`LiveLabel`].
#[must_use]
pub fn parse_live_label(raw: &Value) -> Option<LiveLabel> {
    let id = AccountLabelId::parse(raw.get("id")?.as_str()?).ok()?;
    let name = LabelName::parse(raw.get("name")?.as_str()?).ok()?;
    let is_user = raw.get("type").and_then(Value::as_str).map_or_else(
        || !name.is_system(),
        |kind| kind.eq_ignore_ascii_case("user"),
    );
    let color = raw.get("color").and_then(|node| {
        let background = node.get("backgroundColor")?.as_str()?;
        let text = node.get("textColor")?.as_str()?;
        LabelColor::new(background, text).ok()
    });
    let label_list_visibility = raw
        .get("labelListVisibility")
        .and_then(Value::as_str)
        .and_then(LabelListVisibility::parse_gmail);
    let message_list_visibility = raw
        .get("messageListVisibility")
        .and_then(Value::as_str)
        .and_then(MessageListVisibility::parse_gmail);

    Some(LiveLabel {
        id,
        name,
        is_user,
        color,
        label_list_visibility,
        message_list_visibility,
    })
}

/// Parses and canonicalizes a live Gmail filter JSON object into a [`LiveFilter`], resolving
/// `AccountLabelId -> LabelName` and normalizing omitted defaults.
#[must_use]
pub fn parse_live_filter(raw: &Value, labels: &[LiveLabel]) -> Option<LiveFilter> {
    let filter_id = raw.get("id")?.as_str()?.trim();
    if filter_id.is_empty() {
        return None;
    }
    let id_to_name = build_label_id_map(labels);
    let raw_criteria = raw.get("criteria");
    let raw_action = raw.get("action");

    let criteria = parse_canonical_criteria(raw_criteria);
    let action = parse_canonical_action(raw_action, &id_to_name);

    Some(LiveFilter {
        id: filter_id.to_owned(),
        filter: CompiledFilter {
            criteria,
            action,
            source_rule_ids: Vec::new(),
        },
    })
}

/// Parses a Gmail REST message JSON payload (`format=metadata` or `format=full`) into [`MessageMeta`].
#[must_use]
pub fn parse_message_meta(
    account: &AccountId,
    raw: &Value,
    labels: &[LiveLabel],
) -> Option<MessageMeta> {
    let id = MessageId::parse(raw.get("id")?.as_str()?).ok()?;
    let thread_raw = raw
        .get("threadId")
        .and_then(Value::as_str)
        .unwrap_or_else(|| id.as_str());
    let thread_id = ThreadId::parse(thread_raw).ok()?;
    let history_id = raw.get("historyId").and_then(json_value_as_u64);

    let headers = extract_headers_map(raw);
    let internal_date = parse_internal_date(raw, &headers);
    let from = headers
        .get("from")
        .and_then(|value| extract_first_email(value));
    let to = headers
        .get("to")
        .map_or_default(|value| extract_all_emails(value));
    let delivered_to = headers
        .get("delivered-to")
        .and_then(|value| extract_first_email(value));
    let list_id = headers
        .get("list-id")
        .and_then(|value| normalize_list_id(value));
    let has_list_unsubscribe = headers.contains_key("list-unsubscribe");
    let calendar_token = headers
        .get("x-google-calendar-notification")
        .and_then(|value| CalendarNotificationToken::parse(value.trim()));
    let subject = redact_text(headers.get("subject").map_or("", String::as_str).trim());
    let snippet = redact_text(raw.get("snippet").and_then(Value::as_str).unwrap_or(""));

    let id_to_name = build_label_id_map(labels);
    let label_names = resolve_label_names(raw.get("labelIds"), &id_to_name);

    Some(MessageMeta {
        account: account.clone(),
        id,
        thread_id,
        history_id,
        internal_date,
        from,
        to,
        delivered_to,
        list_id,
        has_list_unsubscribe,
        calendar_token,
        subject,
        snippet,
        label_names,
    })
}

/// Parses a Gmail REST `format=full` JSON payload into [`MessageFull`] (metadata + redacted plain
/// text + inline `.ics` or attachment handle).
#[must_use]
pub fn parse_message_full(
    account: &AccountId,
    raw: &Value,
    labels: &[LiveLabel],
) -> Option<MessageFull> {
    let meta = parse_message_meta(account, raw, labels)?;
    let mut collector = BodyCollector::default();
    if let Some(payload) = raw.get("payload") {
        collector.visit_part(payload);
    }
    let body = collector.into_body();
    Some(MessageFull { meta, body })
}

/// Parses a Gmail REST `history.list` JSON response (object wrapper or bare array of history
/// records as emitted by `gmail readonly history --json`) into a [`HistoryPage`].
#[must_use]
pub fn parse_history_page(raw: &Value) -> HistoryPage {
    let mut latest_history_id = raw.get("historyId").and_then(json_value_as_u64);
    let mut deltas = Vec::new();

    let records = raw
        .as_array()
        .or_else(|| raw.get("history").and_then(Value::as_array));

    if let Some(records) = records {
        for record in records {
            if let Some(record_hid) = record.get("id").and_then(json_value_as_u64) {
                latest_history_id =
                    Some(latest_history_id.map_or(record_hid, |current| current.max(record_hid)));
            }
            collect_history_record(record, &mut deltas);
        }
    } else if let Some(messages) = raw.get("messages").and_then(Value::as_array) {
        for item in messages {
            let raw_id = item
                .as_str()
                .or_else(|| item.get("id").and_then(Value::as_str));
            if let Some(message_id) = raw_id.and_then(|value| MessageId::parse(value).ok()) {
                deltas.push(HistoryDelta {
                    message_id,
                    labels_added: Vec::new(),
                    labels_removed: Vec::new(),
                    permanently_deleted: false,
                });
            }
        }
    }

    HistoryPage {
        latest_history_id,
        deltas,
    }
}

/// Extracts the first bare email address from an RFC 5322 header value (`"Name" <a@b.com>` or `a@b.com`).
#[must_use]
pub fn extract_first_email(raw: &str) -> Option<EmailAddress> {
    extract_all_emails(raw).into_iter().next()
}

/// Extracts all valid email addresses found in a comma-separated RFC 5322 address header,
/// honoring commas inside quoted display names.
#[must_use]
pub fn extract_all_emails(raw: &str) -> Vec<EmailAddress> {
    let mut addresses = Vec::new();
    for segment in split_unquoted_commas(raw) {
        let candidate = if let Some((_, inside)) = segment.rsplit_once('<') {
            inside.split('>').next().unwrap_or("")
        } else {
            segment
        };
        let cleaned = candidate.trim().trim_matches('"');
        if let Ok(address) = EmailAddress::parse(cleaned)
            && !addresses.contains(&address)
        {
            addresses.push(address);
        }
    }
    addresses
}

fn split_unquoted_commas(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (index, byte) in raw.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                parts.push(&raw[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&raw[start..]);
    parts
}

#[derive(Default)]
struct BodyCollector {
    plain_chunks: Vec<String>,
    inline_ics_texts: Vec<String>,
    inline_ics_decode_failed: bool,
    ics_attachment_ids: Vec<String>,
}

impl BodyCollector {
    fn visit_part(&mut self, part: &Value) {
        let mime_type = part
            .get("mimeType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let filename = part
            .get("filename")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_calendar = mime_type == "text/calendar"
            || mime_type == "application/ics"
            || std::path::Path::new(&filename)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("ics"));

        if let Some(body) = part.get("body") {
            if let Some(data) = body.get("data").and_then(Value::as_str) {
                match decode_base64url(data) {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        if is_calendar {
                            self.inline_ics_texts.push(text);
                        } else if filename.is_empty()
                            && (mime_type == "text/plain" || mime_type.is_empty())
                        {
                            self.plain_chunks.push(text);
                        }
                    }
                    Err(_) if is_calendar => {
                        self.inline_ics_decode_failed = true;
                    }
                    Err(_) => {}
                }
            } else if is_calendar
                && let Some(att_id) = body.get("attachmentId").and_then(Value::as_str)
            {
                let owned = att_id.to_owned();
                if !self.ics_attachment_ids.contains(&owned) {
                    self.ics_attachment_ids.push(owned);
                }
            }
        }

        if let Some(parts) = part.get("parts").and_then(Value::as_array) {
            for child in parts {
                self.visit_part(child);
            }
        }
    }

    fn into_body(self) -> MessageBody {
        let plain_text = redact_text(&self.plain_chunks.join("\n"));
        let mut ics = None;
        let mut ics_parse_failed_closed = self.inline_ics_decode_failed;

        if !ics_parse_failed_closed {
            for raw_ics in &self.inline_ics_texts {
                match parse_ics_event(raw_ics) {
                    IcsParseOutcome::Event(event) => {
                        if let Some(existing) = &ics {
                            if existing != &event {
                                ics = None;
                                ics_parse_failed_closed = true;
                                break;
                            }
                        } else {
                            ics = Some(event);
                        }
                    }
                    IcsParseOutcome::FailedClosed => {
                        ics = None;
                        ics_parse_failed_closed = true;
                        break;
                    }
                    IcsParseOutcome::NoEvent => {}
                }
            }
        }

        let ics_attachment_ids = if ics.is_some() || ics_parse_failed_closed {
            Vec::new()
        } else {
            self.ics_attachment_ids
        };

        MessageBody {
            plain_text,
            ics,
            ics_attachment_ids,
            ics_parse_failed_closed,
        }
    }
}

fn collect_history_record(record: &Value, deltas: &mut Vec<HistoryDelta>) {
    if let Some(added) = record.get("messagesAdded").and_then(Value::as_array) {
        for entry in added {
            if let Some(id) = nested_message_id(entry) {
                deltas.push(HistoryDelta {
                    message_id: id,
                    labels_added: Vec::new(),
                    labels_removed: Vec::new(),
                    permanently_deleted: false,
                });
            }
        }
    }
    if let Some(deleted) = record.get("messagesDeleted").and_then(Value::as_array) {
        for entry in deleted {
            if let Some(id) = nested_message_id(entry) {
                deltas.push(HistoryDelta {
                    message_id: id,
                    labels_added: Vec::new(),
                    labels_removed: Vec::new(),
                    permanently_deleted: true,
                });
            }
        }
    }
    if let Some(label_adds) = record.get("labelsAdded").and_then(Value::as_array) {
        for entry in label_adds {
            if let Some(id) = nested_message_id(entry) {
                deltas.push(HistoryDelta {
                    message_id: id,
                    labels_added: parse_account_label_ids(entry.get("labelIds")),
                    labels_removed: Vec::new(),
                    permanently_deleted: false,
                });
            }
        }
    }
    if let Some(label_removes) = record.get("labelsRemoved").and_then(Value::as_array) {
        for entry in label_removes {
            if let Some(id) = nested_message_id(entry) {
                deltas.push(HistoryDelta {
                    message_id: id,
                    labels_added: Vec::new(),
                    labels_removed: parse_account_label_ids(entry.get("labelIds")),
                    permanently_deleted: false,
                });
            }
        }
    }
}

fn nested_message_id(entry: &Value) -> Option<MessageId> {
    let raw = entry
        .get("message")
        .and_then(|message| message.get("id"))
        .and_then(Value::as_str)?;
    MessageId::parse(raw).ok()
}

fn parse_account_label_ids(value: Option<&Value>) -> Vec<AccountLabelId> {
    value.and_then(Value::as_array).map_or_default(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|raw| AccountLabelId::parse(raw).ok())
            .collect()
    })
}

fn parse_canonical_criteria(raw: Option<&Value>) -> CompiledCriteria {
    let Some(node) = raw else {
        return CompiledCriteria::default();
    };
    let size = node
        .get("size")
        .and_then(json_value_as_u64)
        .filter(|&val| val > 0);
    let size_comparison = size.and_then(|_| {
        node.get("sizeComparison")
            .and_then(Value::as_str)
            .and_then(|comp| match comp.to_ascii_lowercase().as_str() {
                "larger" => Some(SizeComparison::Larger),
                "smaller" => Some(SizeComparison::Smaller),
                _ => None,
            })
    });
    CompiledCriteria {
        from: non_empty_trimmed(node.get("from")),
        to: non_empty_trimmed(node.get("to")),
        subject: non_empty_trimmed(node.get("subject")),
        query: non_empty_trimmed(node.get("query")),
        negated_query: non_empty_trimmed(node.get("negatedQuery")),
        has_attachment: node
            .get("hasAttachment")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        exclude_chats: node
            .get("excludeChats")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        size,
        size_comparison,
    }
}

fn parse_canonical_action(
    raw: Option<&Value>,
    id_to_name: &BTreeMap<String, LabelName>,
) -> CompiledAction {
    let Some(node) = raw else {
        return CompiledAction::default();
    };
    let add_labels = resolve_label_names(node.get("addLabelIds"), id_to_name);
    let remove_labels = resolve_label_names(node.get("removeLabelIds"), id_to_name);
    let forward = non_empty_trimmed(node.get("forward"))
        .and_then(|raw_addr| EmailAddress::parse(&raw_addr).ok());
    CompiledAction {
        add_labels,
        remove_labels,
        forward,
    }
}

fn non_empty_trimmed(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn build_label_id_map(labels: &[LiveLabel]) -> BTreeMap<String, LabelName> {
    labels
        .iter()
        .map(|label| (label.id.as_str().to_owned(), label.name.clone()))
        .collect()
}

fn resolve_label_names(
    raw_ids: Option<&Value>,
    id_to_name: &BTreeMap<String, LabelName>,
) -> BTreeSet<LabelName> {
    let mut resolved = BTreeSet::new();
    let Some(items) = raw_ids.and_then(Value::as_array) else {
        return resolved;
    };
    for item in items {
        let Some(raw_id) = item.as_str() else {
            continue;
        };
        if let Some(name) = id_to_name.get(raw_id) {
            resolved.insert(name.clone());
        } else if let Ok(system_name) = LabelName::parse(raw_id)
            && system_name.is_system()
        {
            resolved.insert(system_name);
        }
    }
    resolved
}

fn extract_headers_map(raw: &Value) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(headers) = raw
        .get("payload")
        .and_then(|payload| payload.get("headers"))
        .and_then(Value::as_array)
    else {
        return map;
    };
    for header in headers {
        if let (Some(name), Some(value)) = (
            header.get("name").and_then(Value::as_str),
            header.get("value").and_then(Value::as_str),
        ) {
            map.entry(name.to_ascii_lowercase())
                .or_insert_with(|| value.to_owned());
        }
    }
    map
}

fn parse_internal_date(raw: &Value, headers: &BTreeMap<String, String>) -> EpochSecs {
    if let Some(millis) = raw.get("internalDate").and_then(json_value_as_i64)
        && millis > 0
    {
        return EpochSecs::from_secs(millis / 1_000);
    }
    if let Some(date_header) = headers.get("date") {
        if let Ok(zoned) = rfc2822::parse(date_header) {
            return EpochSecs::from_secs(zoned.timestamp().as_second());
        }
        if let Ok(timestamp) = date_header.trim().parse::<Timestamp>() {
            return EpochSecs::from_secs(timestamp.as_second());
        }
    }
    EpochSecs::from_secs(0)
}

fn json_value_as_u64(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

fn json_value_as_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

/// Extracts the canonical RFC 2919 `<list-id>` token from a `List-Id` header value, stripping any
/// display-name quotes or angle brackets so downstream Gmail `list:` queries stay valid.
fn normalize_list_id(raw: &str) -> Option<String> {
    let extracted = if let Some((_, inside)) = raw.rsplit_once('<') {
        inside.split('>').next().unwrap_or("")
    } else {
        raw
    };
    let cleaned = extracted.trim().trim_matches('"').trim();
    if cleaned.is_empty() || cleaned.contains('"') || cleaned.contains('|') {
        None
    } else {
        Some(cleaned.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parses_live_filter_canonicalizing_label_ids_to_names() {
        let labels = vec![LiveLabel {
            id: AccountLabelId::parse("Label_42").unwrap(),
            name: LabelName::parse("kind/newsletter").unwrap(),
            is_user: true,
            color: None,
            label_list_visibility: None,
            message_list_visibility: None,
        }];
        let raw = json!({
            "id": "flt_1",
            "criteria": {
                "from": "news@example.com",
                "hasAttachment": false,
                "size": 0
            },
            "action": {
                "addLabelIds": ["Label_42"],
                "removeLabelIds": ["INBOX"]
            }
        });

        let parsed = parse_live_filter(&raw, &labels).unwrap();
        assert_eq!(parsed.id, "flt_1");
        assert_eq!(
            parsed.filter.criteria.from.as_deref(),
            Some("news@example.com")
        );
        assert!(
            parsed
                .filter
                .action
                .add_labels
                .contains(&LabelName::parse("kind/newsletter").unwrap())
        );
        assert!(
            parsed
                .filter
                .action
                .remove_labels
                .contains(&LabelName::parse("INBOX").unwrap())
        );
    }

    #[test]
    fn parses_full_message_with_base64url_body_and_calendar_token() {
        let account = AccountId::parse("main").unwrap();
        let body_b64 = URL_SAFE_NO_PAD.encode("Meeting update https://a.test/?token=secret123");
        let raw = json!({
            "id": "msg_1",
            "threadId": "thr_1",
            "historyId": "999",
            "internalDate": "1700000000000",
            "labelIds": ["INBOX", "UNREAD"],
            "snippet": "Meeting update",
            "payload": {
                "mimeType": "text/plain",
                "headers": [
                    { "name": "From", "value": "Calendar <calendar-notification@google.com>" },
                    { "name": "Subject", "value": "Updated invitation: Weekly" },
                    { "name": "X-Google-Calendar-Notification", "value": "timeOrRecurrenceUpdated" }
                ],
                "body": { "data": body_b64 }
            }
        });

        let full = parse_message_full(&account, &raw, &[]).unwrap();
        assert_eq!(full.meta.internal_date, EpochSecs::from_secs(1_700_000_000));
        assert_eq!(
            full.meta.calendar_token,
            Some(CalendarNotificationToken::TimeOrRecurrenceUpdated)
        );
        assert_eq!(
            full.body.plain_text,
            "Meeting update https://a.test/?token=[REDACTED]"
        );
    }

    #[test]
    fn parses_bare_history_array_and_normalizes_list_id_and_display_name_angles() {
        let bare = json!([
            { "id": "5001", "messagesAdded": [{ "message": { "id": "m1" } }] },
            { "id": "5009", "messagesDeleted": [{ "message": { "id": "m2" } }] }
        ]);
        let page = parse_history_page(&bare);
        let emails = extract_all_emails("\"Team <Alpha>\" <alpha@example.com>");
        let list_id = normalize_list_id("\"Eng News\" <eng.example.com>");

        assert_eq!(page.latest_history_id, Some(5_009));
        assert_eq!(page.deltas.len(), 2);
        assert_eq!(emails.len(), 1);
        assert_eq!(list_id.as_deref(), Some("eng.example.com"));
    }
}
