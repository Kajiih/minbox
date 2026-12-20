//! Workspace `gmail` CLI transport (`InternalExempt`) with stdin JSONL streaming and full label/filter CRUD.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use crate::codec::{
    decode_base64url, parse_history_page, parse_live_filter, parse_live_label, parse_message_full,
    parse_message_meta,
};
use crate::domain::{
    AccountId, AccountLabelId, AiEligibility, BatchOutcome, CancelToken, CompiledFilter,
    FilterCrud, GmailRead, GmailWrite, HistoryPage, LabelAdmin, LabelSpec, LiveFilter, LiveLabel,
    MessageFull, MessageId, MessageMeta, SearchPage, SizeComparison, TransportCapabilities,
    TransportError,
};

use super::proc::{classify_cli_failure, classify_error_text, run_argv, run_argv_with_stdin};

const SHORT_TIMEOUT: Duration = Duration::from_secs(60);
const STREAM_TIMEOUT: Duration = Duration::from_secs(180);
const BATCH_MODIFY_CHUNK_SIZE: usize = 100;
const GMAIL_SEARCH_STREAM_CAP: usize = 500;
const STREAM_CONTEXT: &str = "gmail stream";
const TRANSIENT_500_BACKOFFS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];

/// Workspace `gmail` CLI transport supporting pooled stdin JSONL streaming and full
/// label/filter CRUD.
#[derive(Debug, Clone)]
pub struct GmailCliTransport {
    binary: String,
    concurrency: usize,
}

impl GmailCliTransport {
    /// Creates a [`GmailCliTransport`] targeting `binary` with stream worker concurrency `concurrency`.
    #[must_use]
    pub fn new(binary: &Path, concurrency: usize) -> Self {
        Self {
            binary: binary.to_string_lossy().into_owned(),
            concurrency: concurrency.max(1),
        }
    }

    fn run_json(
        &self,
        args: &[String],
        timeout: Duration,
        cancel: &CancelToken,
    ) -> Result<Value, TransportError> {
        let text = self.run_text(args, timeout, cancel)?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(Value::Object(serde_json::Map::new()));
        }
        serde_json::from_str(trimmed).map_err(|error| {
            TransportError::Uncertain(format!("gmail CLI returned malformed JSON: {error}"))
        })
    }

    fn run_text(
        &self,
        args: &[String],
        timeout: Duration,
        cancel: &CancelToken,
    ) -> Result<String, TransportError> {
        let output = run_argv(&self.binary, args, timeout, cancel)?;
        if output.exit_code != 0 {
            return Err(classify_cli_failure("gmail", &output));
        }
        String::from_utf8(output.stdout).map_err(|error| {
            TransportError::Uncertain(format!("gmail CLI emitted non-UTF-8 stdout: {error}"))
        })
    }

    fn run_stream(
        &self,
        subcommand: &str,
        items: &[Value],
        allow_missing_items: bool,
        cancel: &CancelToken,
    ) -> Result<Vec<Value>, TransportError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut body = String::new();
        for item in items {
            let line = serde_json::to_string(item).map_err(|error| {
                TransportError::Uncertain(format!("failed to encode stream JSONL: {error}"))
            })?;
            body.push_str(&line);
            body.push('\n');
        }

        let workers = self.concurrency.min(items.len()).max(1);
        let args = vec![
            "readonly".to_owned(),
            "stream".to_owned(),
            subcommand.to_owned(),
            "-i".to_owned(),
            "-".to_owned(),
            "-c".to_owned(),
            workers.to_string(),
        ];
        let output = run_argv_with_stdin(
            &self.binary,
            &args,
            Some(body.as_bytes()),
            STREAM_TIMEOUT,
            cancel,
        )?;
        let stdout_text = String::from_utf8(output.stdout).map_err(|error| {
            TransportError::Uncertain(format!("gmail stream emitted non-UTF-8 stdout: {error}"))
        })?;
        let rows = parse_stream_jsonl(&stdout_text, output.exit_code, allow_missing_items)?;
        if output.exit_code != 0 {
            return Err(classify_error_text(
                STREAM_CONTEXT,
                &output.stderr,
                output.exit_code,
            ));
        }
        Ok(rows)
    }
}

impl GmailRead for GmailCliTransport {
    fn ai_eligibility(&self) -> AiEligibility {
        AiEligibility::InternalExempt
    }

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            supports_label_color: true,
            supports_label_visibility: true,
            supports_label_rename: true,
            supports_label_delete: true,
            supports_filter_crud: true,
            supports_history_label_deltas: true,
            supports_structured_filter_criteria: true,
        }
    }

    fn search_ids(
        &self,
        _account: &AccountId,
        query: &str,
        max_results: usize,
        cancel: &CancelToken,
    ) -> Result<SearchPage, TransportError> {
        let effective_max = max_results.min(GMAIL_SEARCH_STREAM_CAP);
        let include_spam_trash = query.to_ascii_lowercase().contains("in:anywhere");
        let items = vec![json!({
            "_id": "slice",
            "query": query,
            "max_results": effective_max,
            "include_spam_trash": include_spam_trash,
        })];
        let rows = self.run_stream("search", &items, false, cancel)?;
        let Some(row) = rows.first() else {
            return Ok(SearchPage::default());
        };
        let mut message_ids = Vec::new();
        if let Some(messages) = row.get("messages").and_then(Value::as_array) {
            for entry in messages {
                if let Some(id) = entry
                    .get("id")
                    .and_then(Value::as_str)
                    .and_then(|raw| MessageId::parse(raw).ok())
                    && !message_ids.contains(&id)
                {
                    message_ids.push(id);
                }
            }
        }
        let truncated = row
            .get("nextPageToken")
            .and_then(Value::as_str)
            .is_some_and(|token| !token.is_empty())
            || message_ids.len() >= effective_max;
        Ok(SearchPage {
            message_ids,
            truncated,
        })
    }

    fn fetch_metadata(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<Vec<MessageMeta>, TransportError> {
        let items: Vec<Value> = message_ids
            .iter()
            .map(|id| {
                json!({
                    "_id": id.as_str(),
                    "message_id": id.as_str(),
                    "format": "metadata",
                })
            })
            .collect();
        let rows = self.run_stream("get", &items, true, cancel)?;
        Ok(rows
            .iter()
            .filter_map(|row| parse_message_meta(account, row, labels))
            .collect())
    }

    fn fetch_full(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<Vec<MessageFull>, TransportError> {
        let items: Vec<Value> = message_ids
            .iter()
            .map(|id| {
                json!({
                    "_id": id.as_str(),
                    "message_id": id.as_str(),
                    "format": "full",
                })
            })
            .collect();
        let rows = self.run_stream("get", &items, true, cancel)?;
        Ok(rows
            .iter()
            .filter_map(|row| parse_message_full(account, row, labels))
            .collect())
    }

    fn fetch_attachment(
        &self,
        _account: &AccountId,
        message_id: &MessageId,
        attachment_id: &str,
        cancel: &CancelToken,
    ) -> Result<Vec<u8>, TransportError> {
        let items = vec![json!({
            "_id": message_id.as_str(),
            "message_id": message_id.as_str(),
            "attachment_id": attachment_id,
        })];
        let rows = self.run_stream("get-attachment", &items, false, cancel)?;
        let row = rows.first().ok_or_else(|| {
            TransportError::Uncertain(
                "gmail stream get-attachment returned empty output".to_owned(),
            )
        })?;
        extract_attachment_bytes(row)
    }

    fn fetch_history(
        &self,
        _account: &AccountId,
        start_history_id: u64,
        cancel: &CancelToken,
    ) -> Result<HistoryPage, TransportError> {
        let args = vec![
            "readonly".to_owned(),
            "history".to_owned(),
            start_history_id.to_string(),
            "--json".to_owned(),
        ];
        let payload = match self.run_json(&args, SHORT_TIMEOUT, cancel) {
            Ok(value) => value,
            Err(TransportError::RejectedPermanent(_)) => return Err(TransportError::CursorExpired),
            Err(other) => return Err(other),
        };
        Ok(parse_history_page(&payload))
    }
}

impl GmailWrite for GmailCliTransport {
    fn batch_modify(
        &self,
        _account: &AccountId,
        message_ids: &[MessageId],
        add_ids: &[AccountLabelId],
        remove_ids: &[AccountLabelId],
        cancel: &CancelToken,
    ) -> Result<BatchOutcome, TransportError> {
        let mut outcome = BatchOutcome::default();
        if message_ids.is_empty() || (add_ids.is_empty() && remove_ids.is_empty()) {
            return Ok(outcome);
        }
        let add_joined = join_label_ids(add_ids);
        let remove_joined = join_label_ids(remove_ids);

        for chunk in message_ids.chunks(BATCH_MODIFY_CHUNK_SIZE) {
            let ids_joined = chunk
                .iter()
                .map(MessageId::as_str)
                .collect::<Vec<_>>()
                .join(",");
            let mut args = vec!["mutate".to_owned(), "batch-modify".to_owned(), ids_joined];
            if !add_joined.is_empty() {
                args.push("--add-labels".to_owned());
                args.push(add_joined.clone());
            }
            if !remove_joined.is_empty() {
                args.push("--remove-labels".to_owned());
                args.push(remove_joined.clone());
            }

            let output = run_argv(&self.binary, &args, SHORT_TIMEOUT, cancel)?;
            if output.exit_code == 0 {
                outcome.committed.extend(chunk.iter().cloned());
            } else {
                match classify_cli_failure("gmail batch-modify", &output) {
                    TransportError::RejectedPermanent(detail) => {
                        for id in chunk {
                            outcome.rejected.push((id.clone(), detail.clone()));
                        }
                    }
                    TransportError::Uncertain(_) => {
                        outcome.uncertain.extend(chunk.iter().cloned());
                    }
                    fatal => return Err(fatal),
                }
            }
        }
        Ok(outcome)
    }
}

impl LabelAdmin for GmailCliTransport {
    fn list_labels(
        &self,
        _account: &AccountId,
        cancel: &CancelToken,
    ) -> Result<Vec<LiveLabel>, TransportError> {
        let args = vec![
            "readonly".to_owned(),
            "labels".to_owned(),
            "--json".to_owned(),
        ];
        let payload = self.run_json(&args, SHORT_TIMEOUT, cancel)?;
        let items = payload
            .as_array()
            .or_else(|| payload.get("labels").and_then(Value::as_array));
        let mut labels: Vec<LiveLabel> =
            items.map_or_default(|array| array.iter().filter_map(parse_live_label).collect());

        // `Users.Labels.List` omits label `color`; hydrate user labels in one pooled stream so
        // color and visibility diffs converge cleanly.
        let detail_requests: Vec<Value> = labels
            .iter()
            .filter(|label| label.is_user)
            .map(|label| {
                json!({
                    "_id": label.id.as_str(),
                    "label_id": label.id.as_str(),
                })
            })
            .collect();
        if !detail_requests.is_empty() {
            let detailed_rows = self.run_stream("get-label", &detail_requests, false, cancel)?;
            let mut hydrated: BTreeMap<AccountLabelId, LiveLabel> = BTreeMap::new();
            for row in &detailed_rows {
                let candidate = row.get("label").unwrap_or(row);
                if let Some(parsed) = parse_live_label(candidate) {
                    hydrated.insert(parsed.id.clone(), parsed);
                }
            }
            for label in &mut labels {
                if let Some(full) = hydrated.remove(&label.id) {
                    *label = full;
                }
            }
        }
        Ok(labels)
    }

    fn create_label(
        &self,
        _account: &AccountId,
        spec: &LabelSpec,
        cancel: &CancelToken,
    ) -> Result<LiveLabel, TransportError> {
        let mut args = vec![
            "mutate".to_owned(),
            "create-label".to_owned(),
            spec.name.as_str().to_owned(),
        ];
        append_label_metadata_flags(&mut args, spec);
        let text = self.run_text(&args, SHORT_TIMEOUT, cancel)?;
        let label_id = parse_created_label_id(&text, spec.name.as_str()).ok_or_else(|| {
            TransportError::Uncertain(format!(
                "gmail create-label `{}` emitted unexpected output: {}",
                spec.name,
                text.trim()
            ))
        })?;
        Ok(LiveLabel {
            id: label_id,
            name: spec.name.clone(),
            is_user: true,
            color: spec.color.clone(),
            label_list_visibility: spec.label_list_visibility,
            message_list_visibility: spec.message_list_visibility,
        })
    }

    fn update_label(
        &self,
        _account: &AccountId,
        label_id: &AccountLabelId,
        spec: &LabelSpec,
        cancel: &CancelToken,
    ) -> Result<LiveLabel, TransportError> {
        let mut args = vec![
            "mutate".to_owned(),
            "update-label".to_owned(),
            label_id.as_str().to_owned(),
            "--name".to_owned(),
            spec.name.as_str().to_owned(),
        ];
        append_label_metadata_flags(&mut args, spec);
        let _ = self.run_text(&args, SHORT_TIMEOUT, cancel)?;
        Ok(LiveLabel {
            id: label_id.clone(),
            name: spec.name.clone(),
            is_user: true,
            color: spec.color.clone(),
            label_list_visibility: spec.label_list_visibility,
            message_list_visibility: spec.message_list_visibility,
        })
    }

    fn delete_label(
        &self,
        _account: &AccountId,
        label_id: &AccountLabelId,
        cancel: &CancelToken,
    ) -> Result<(), TransportError> {
        let args = vec![
            "mutate".to_owned(),
            "delete-label".to_owned(),
            label_id.as_str().to_owned(),
        ];
        let _ = self.run_text(&args, SHORT_TIMEOUT, cancel)?;
        Ok(())
    }
}

impl FilterCrud for GmailCliTransport {
    fn list_filters(
        &self,
        _account: &AccountId,
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<Vec<LiveFilter>, TransportError> {
        let args = vec![
            "readonly".to_owned(),
            "list-filters".to_owned(),
            "--json".to_owned(),
        ];
        let payload = self.run_json(&args, SHORT_TIMEOUT, cancel)?;
        let items = payload
            .as_array()
            .or_else(|| payload.get("filters").and_then(Value::as_array));
        Ok(items.map_or_default(|array| {
            array
                .iter()
                .filter_map(|raw| parse_live_filter(raw, labels))
                .collect()
        }))
    }

    fn create_filter(
        &self,
        _account: &AccountId,
        filter: &CompiledFilter,
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<String, TransportError> {
        let name_to_id: BTreeMap<&str, &str> = labels
            .iter()
            .map(|label| (label.name.as_str(), label.id.as_str()))
            .collect();
        let mut args = vec!["mutate".to_owned(), "filter-create".to_owned()];
        append_filter_criteria_flags(&mut args, filter);
        append_filter_action_flags(&mut args, filter, &name_to_id);
        let text = self.run_text(&args, SHORT_TIMEOUT, cancel)?;
        parse_created_filter_id(&text).ok_or_else(|| {
            TransportError::Uncertain(format!(
                "gmail filter-create emitted unexpected output: {}",
                text.trim()
            ))
        })
    }

    fn delete_filter(
        &self,
        _account: &AccountId,
        filter_id: &str,
        cancel: &CancelToken,
    ) -> Result<(), TransportError> {
        let args = vec![
            "mutate".to_owned(),
            "filter-delete".to_owned(),
            filter_id.to_owned(),
        ];
        // Gmail `settings.filters.delete` occasionally returns transient HTTP 500 during
        // bulk deletes; retrying by explicit filter ID is bounded and idempotent.
        let mut backoff_iter = TRANSIENT_500_BACKOFFS.into_iter();
        loop {
            match self.run_text(&args, SHORT_TIMEOUT, cancel) {
                Ok(_) => return Ok(()),
                Err(error) if is_transient_server_500(&error) => {
                    let Some(delay) = backoff_iter.next() else {
                        return Err(error);
                    };
                    check_not_cancelled(cancel)?;
                    std::thread::sleep(delay);
                    check_not_cancelled(cancel)?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

fn parse_stream_jsonl(
    stdout: &str,
    exit_code: i32,
    allow_missing_items: bool,
) -> Result<Vec<Value>, TransportError> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = serde_json::from_str(trimmed).map_err(|error| {
            TransportError::Uncertain(format!("malformed gmail stream JSONL line: {error}"))
        })?;
        let is_not_ok = parsed.get("_ok").and_then(Value::as_bool) == Some(false);
        let error_text = parsed
            .get("_error")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty());
        if let Some(detail) = error_text {
            let classified = classify_error_text(STREAM_CONTEXT, detail, exit_code);
            if allow_missing_items && matches!(classified, TransportError::RejectedPermanent(_)) {
                continue;
            }
            return Err(classified);
        }
        if is_not_ok {
            return Err(TransportError::Uncertain(
                "gmail stream row reported _ok=false without _error detail".to_owned(),
            ));
        }
        rows.push(parsed);
    }
    Ok(rows)
}

fn extract_attachment_bytes(row: &Value) -> Result<Vec<u8>, TransportError> {
    let encoded = row
        .get("attachment")
        .and_then(|node| node.get("data"))
        .and_then(Value::as_str)
        .or_else(|| row.get("data").and_then(Value::as_str))
        .ok_or_else(|| {
            TransportError::Uncertain("gmail stream get-attachment missing `data`".to_owned())
        })?;
    decode_base64url(encoded).map_err(|error| {
        TransportError::Uncertain(format!("gmail attachment invalid base64url: {error}"))
    })
}

/// Parses `Created label "<name>" (ID: <id>)` (handling multi-line parent+leaf creation output).
fn parse_created_label_id(stdout: &str, target_name: &str) -> Option<AccountLabelId> {
    let quoted_target = format!("\"{target_name}\"");
    let mut fallback_id = None;
    for line in stdout.lines() {
        if let Some((_, tail)) = line.rsplit_once("(ID:")
            && let Some((raw_id, _)) = tail.split_once(')')
            && let Ok(parsed) = AccountLabelId::parse(raw_id.trim())
        {
            if line.contains(&quoted_target) {
                return Some(parsed);
            }
            fallback_id = Some(parsed);
        }
    }
    fallback_id
}

/// Parses `Filter created: <id>` (or JSON `{"id": "..."}` if future CLI adds `--json` support).
fn parse_created_filter_id(stdout: &str) -> Option<String> {
    let trimmed = stdout.trim();
    if let Ok(json_value) = serde_json::from_str::<Value>(trimmed)
        && let Some(id) = json_value.get("id").and_then(Value::as_str)
        && !id.trim().is_empty()
    {
        return Some(id.trim().to_owned());
    }
    for line in trimmed.lines() {
        if let Some(rest) = line.trim().strip_prefix("Filter created:") {
            let id = rest.trim();
            if !id.is_empty() {
                return Some(id.to_owned());
            }
        }
    }
    None
}

fn join_label_ids(ids: &[AccountLabelId]) -> String {
    ids.iter()
        .map(AccountLabelId::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

fn append_label_metadata_flags(args: &mut Vec<String>, spec: &LabelSpec) {
    if let Some(color) = &spec.color {
        args.push("--bg-color".to_owned());
        args.push(color.background().to_owned());
        args.push("--text-color".to_owned());
        args.push(color.text().to_owned());
    }
    if let Some(visibility) = spec.label_list_visibility {
        args.push("--label-list-visibility".to_owned());
        args.push(visibility.as_gmail_str().to_owned());
    }
    if let Some(visibility) = spec.message_list_visibility {
        args.push("--message-list-visibility".to_owned());
        args.push(visibility.as_gmail_str().to_owned());
    }
}

fn append_filter_criteria_flags(args: &mut Vec<String>, filter: &CompiledFilter) {
    let criteria = &filter.criteria;
    if let Some(from) = &criteria.from {
        args.push("--from".to_owned());
        args.push(from.clone());
    }
    if let Some(to) = &criteria.to {
        args.push("--to".to_owned());
        args.push(to.clone());
    }
    if let Some(subject) = &criteria.subject {
        args.push("--subject".to_owned());
        args.push(subject.clone());
    }
    if let Some(query) = &criteria.query {
        args.push("--query".to_owned());
        args.push(query.clone());
    }
    if let Some(negated) = &criteria.negated_query {
        args.push("--negated-query".to_owned());
        args.push(negated.clone());
    }
    if criteria.has_attachment {
        args.push("--has-attachment".to_owned());
    }
    if criteria.exclude_chats {
        args.push("--exclude-chats".to_owned());
    }
    if let (Some(bytes), Some(comparison)) = (criteria.size, criteria.size_comparison) {
        args.push("--size".to_owned());
        args.push(bytes.to_string());
        args.push("--size-comparison".to_owned());
        let comparison_flag = match comparison {
            SizeComparison::Larger => "larger",
            SizeComparison::Smaller => "smaller",
        };
        args.push(comparison_flag.to_owned());
    }
}

fn append_filter_action_flags(
    args: &mut Vec<String>,
    filter: &CompiledFilter,
    name_to_id: &BTreeMap<&str, &str>,
) {
    if !filter.action.add_labels.is_empty() {
        let resolved: Vec<&str> = filter
            .action
            .add_labels
            .iter()
            .map(|label| {
                name_to_id
                    .get(label.as_str())
                    .copied()
                    .unwrap_or_else(|| label.as_str())
            })
            .collect();
        args.push("--add-labels".to_owned());
        args.push(resolved.join(","));
    }
    if !filter.action.remove_labels.is_empty() {
        let resolved: Vec<&str> = filter
            .action
            .remove_labels
            .iter()
            .map(|label| {
                name_to_id
                    .get(label.as_str())
                    .copied()
                    .unwrap_or_else(|| label.as_str())
            })
            .collect();
        args.push("--remove-labels".to_owned());
        args.push(resolved.join(","));
    }
    if let Some(forward) = &filter.action.forward {
        args.push("--forward".to_owned());
        args.push(forward.as_str().to_owned());
    }
}

fn check_not_cancelled(cancel: &CancelToken) -> Result<(), TransportError> {
    if cancel.is_cancelled() {
        return Err(TransportError::Uncertain("operation cancelled".to_owned()));
    }
    Ok(())
}

fn is_transient_server_500(error: &TransportError) -> bool {
    matches!(
        error,
        TransportError::Uncertain(detail)
            if detail.contains("Error 500") || detail.contains("Internal error encountered")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_text_mutate_outputs_for_labels_and_filters() {
        let multi_line = concat!(
            "Created label \"topic\" (ID: Label_10)\n",
            "Created label \"topic/evals\" (ID: Label_11)\n",
        );
        let parsed_label = parse_created_label_id(multi_line, "topic/evals").unwrap();
        let parsed_filter = parse_created_filter_id("Filter created: ANe1Bmj999\n").unwrap();

        assert_eq!(parsed_label.as_str(), "Label_11");
        assert_eq!(parsed_filter, "ANe1Bmj999");
    }

    #[test]
    fn stream_jsonl_surfaces_per_row_auth_errors_and_decodes_nested_attachments() {
        let error_line =
            r#"{"_id":"slice","_ok":false,"_error":"googleapi: Error 401: unauthenticated"}"#;
        let error_result = parse_stream_jsonl(error_line, 0, true);
        let attachment_row = json!({
            "_id": "m1",
            "_ok": true,
            "attachment": { "data": "QkVHSU46VkNBTEVOREFS" }
        });
        let decoded = extract_attachment_bytes(&attachment_row).unwrap();

        assert!(matches!(error_result, Err(TransportError::AuthRequired(_))));
        assert_eq!(decoded, b"BEGIN:VCALENDAR");
    }

    #[test]
    fn classifies_transient_gmail_http_500_for_idempotent_delete_retry() {
        let server_500 = TransportError::Uncertain(
            "gmail (exit 1): deleting filter: googleapi: Error 500: Internal error encountered."
                .to_owned(),
        );
        let auth_error = TransportError::AuthRequired("401".to_owned());
        let bad_request = TransportError::RejectedPermanent("Error 400: invalid".to_owned());

        assert!(is_transient_server_500(&server_500));
        assert!(!is_transient_server_500(&auth_error));
        assert!(!is_transient_server_500(&bad_request));
    }
}
