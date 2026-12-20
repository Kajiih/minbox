//! Standalone `gogcli` (`gog`) transport (`NonAiOnly`) with baked non-destructive command disables.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::Value;

use crate::codec::{
    decode_base64url, parse_history_page, parse_live_filter, parse_live_label, parse_message_full,
    parse_message_meta,
};
use crate::domain::{
    AccountConfig, AccountId, AccountLabelId, AiEligibility, BatchOutcome, CancelToken,
    CompiledFilter, EmailAddress, FilterCrud, GmailRead, GmailWrite, HistoryPage, LabelAdmin,
    LabelSpec, LiveFilter, LiveLabel, MessageFull, MessageId, MessageMeta, SearchPage,
    TransportCapabilities, TransportError,
};

use super::proc::{classify_cli_failure, run_argv};

const DEFAULT_GOG_BIN: &str = "gog";
const GOG_TIMEOUT: Duration = Duration::from_secs(60);
const GOG_BATCH_CHUNK_SIZE: usize = 500;
static ATTACHMENT_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
const BAKED_DISABLED_COMMANDS: [&str; 7] = [
    "gmail.trash",
    "gmail.batch.delete",
    "gmail.send",
    "gmail.reply",
    "gmail.reply-all",
    "gmail.forward",
    "gmail.autoreply",
];

/// Personal-account `gog` CLI adapter enforcing `--gmail-no-send`, `--no-input`, and disabled
/// destructive subcommands on every invocation.
#[derive(Debug, Clone)]
pub struct GogTransport {
    binary: String,
    disabled_commands_arg: String,
    account_emails: BTreeMap<AccountId, EmailAddress>,
}

impl GogTransport {
    /// Constructs a [`GogTransport`] merging baked non-destructive disables with optional extras
    /// and mapping each [`AccountId`] slug to its authenticated Gmail [`EmailAddress`].
    #[must_use]
    pub fn new(
        binary: Option<PathBuf>,
        extra_disabled: Vec<String>,
        accounts: &[AccountConfig],
    ) -> Self {
        let mut disabled: Vec<String> = BAKED_DISABLED_COMMANDS
            .iter()
            .map(|item| (*item).to_owned())
            .collect();
        for extra in extra_disabled {
            if !disabled.contains(&extra) {
                disabled.push(extra);
            }
        }
        let account_emails = accounts
            .iter()
            .map(|account| (account.id.clone(), account.email.clone()))
            .collect();
        Self {
            binary: binary
                .and_then(|path| path.into_os_string().into_string().ok())
                .unwrap_or_else(|| DEFAULT_GOG_BIN.to_owned()),
            disabled_commands_arg: format!("--disable-commands={}", disabled.join(",")),
            account_emails,
        }
    }

    fn run_json(
        &self,
        account: &AccountId,
        subcommand_args: &[String],
        cancel: &CancelToken,
    ) -> Result<Value, TransportError> {
        let email = self.account_emails.get(account).ok_or_else(|| {
            TransportError::RejectedPermanent(format!(
                "gog transport has no email mapping for account `{account}`"
            ))
        })?;
        let mut argv = vec![
            "--gmail-no-send".to_owned(),
            self.disabled_commands_arg.clone(),
            "--no-input".to_owned(),
            "-a".to_owned(),
            email.as_str().to_owned(),
        ];
        argv.extend(subcommand_args.iter().cloned());

        let output = run_argv(&self.binary, &argv, GOG_TIMEOUT, cancel)?;
        if output.exit_code != 0 {
            return Err(classify_cli_failure("gog", &output));
        }
        let text = String::from_utf8(output.stdout).map_err(|error| {
            TransportError::Uncertain(format!("gog emitted non-UTF-8 stdout: {error}"))
        })?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(Value::Object(serde_json::Map::new()));
        }
        serde_json::from_str(trimmed).map_err(|error| {
            TransportError::Uncertain(format!("gog returned malformed JSON: {error}"))
        })
    }
}

impl GmailRead for GogTransport {
    fn ai_eligibility(&self) -> AiEligibility {
        AiEligibility::NonAiOnly
    }

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            supports_label_color: false,
            supports_label_visibility: false,
            supports_label_rename: false,
            supports_label_delete: false,
            supports_filter_crud: true,
            supports_history_label_deltas: false,
            supports_structured_filter_criteria: false,
        }
    }

    fn search_ids(
        &self,
        account: &AccountId,
        query: &str,
        max_results: usize,
        cancel: &CancelToken,
    ) -> Result<SearchPage, TransportError> {
        let args = vec![
            "gmail".to_owned(),
            "messages".to_owned(),
            "search".to_owned(),
            "--ids-only".to_owned(),
            "--max".to_owned(),
            max_results.to_string(),
            "--json".to_owned(),
            "--".to_owned(),
            query.to_owned(),
        ];
        let payload = self.run_json(account, &args, cancel)?;
        let raw_items = payload
            .get("messages")
            .and_then(Value::as_array)
            .or_else(|| payload.as_array());
        let mut message_ids = Vec::new();
        if let Some(items) = raw_items {
            for item in items {
                let raw_id = item
                    .as_str()
                    .or_else(|| item.get("id").and_then(Value::as_str));
                if let Some(id) = raw_id.and_then(|value| MessageId::parse(value).ok())
                    && !message_ids.contains(&id)
                {
                    message_ids.push(id);
                }
            }
        }
        let truncated = payload
            .get("nextPageToken")
            .and_then(Value::as_str)
            .is_some_and(|token| !token.is_empty())
            || message_ids.len() >= max_results;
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
        let mut fetched = Vec::with_capacity(message_ids.len());
        for message_id in message_ids {
            let args = vec![
                "gmail".to_owned(),
                "raw".to_owned(),
                message_id.as_str().to_owned(),
                "--format".to_owned(),
                "metadata".to_owned(),
            ];
            match self.run_json(account, &args, cancel) {
                Ok(payload) => {
                    if let Some(meta) = parse_message_meta(account, &payload, labels) {
                        fetched.push(meta);
                    }
                }
                Err(TransportError::RejectedPermanent(_)) => {}
                Err(other) => return Err(other),
            }
        }
        Ok(fetched)
    }

    fn fetch_full(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<Vec<MessageFull>, TransportError> {
        let mut fetched = Vec::with_capacity(message_ids.len());
        for message_id in message_ids {
            let args = vec![
                "gmail".to_owned(),
                "raw".to_owned(),
                message_id.as_str().to_owned(),
                "--format".to_owned(),
                "full".to_owned(),
            ];
            match self.run_json(account, &args, cancel) {
                Ok(payload) => {
                    if let Some(full) = parse_message_full(account, &payload, labels) {
                        fetched.push(full);
                    }
                }
                Err(TransportError::RejectedPermanent(_)) => {}
                Err(other) => return Err(other),
            }
        }
        Ok(fetched)
    }

    fn fetch_attachment(
        &self,
        account: &AccountId,
        message_id: &MessageId,
        attachment_id: &str,
        cancel: &CancelToken,
    ) -> Result<Vec<u8>, TransportError> {
        let temp_dir = PrivateTempDir::create()?;
        let temp_path = temp_dir.path.join("attachment.bin");
        let args = vec![
            "gmail".to_owned(),
            "attachment".to_owned(),
            message_id.as_str().to_owned(),
            attachment_id.to_owned(),
            "--inline".to_owned(),
            "--out".to_owned(),
            temp_path.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ];
        let payload = self.run_json(account, &args, cancel)?;
        let disk_bytes = fs::read(&temp_path).ok();
        decode_gog_attachment(&payload, disk_bytes)
    }

    fn fetch_history(
        &self,
        account: &AccountId,
        start_history_id: u64,
        cancel: &CancelToken,
    ) -> Result<HistoryPage, TransportError> {
        let args = vec![
            "gmail".to_owned(),
            "history".to_owned(),
            "--since".to_owned(),
            start_history_id.to_string(),
            "--all".to_owned(),
            "--json".to_owned(),
        ];
        let payload = match self.run_json(account, &args, cancel) {
            Ok(value) => value,
            Err(TransportError::RejectedPermanent(_)) => return Err(TransportError::CursorExpired),
            Err(other) => return Err(other),
        };
        Ok(parse_history_page(&payload))
    }
}

impl GmailWrite for GogTransport {
    fn batch_modify(
        &self,
        account: &AccountId,
        message_ids: &[MessageId],
        add_ids: &[AccountLabelId],
        remove_ids: &[AccountLabelId],
        cancel: &CancelToken,
    ) -> Result<BatchOutcome, TransportError> {
        let mut outcome = BatchOutcome::default();
        if message_ids.is_empty() || (add_ids.is_empty() && remove_ids.is_empty()) {
            return Ok(outcome);
        }
        for chunk in message_ids.chunks(GOG_BATCH_CHUNK_SIZE) {
            let mut args = vec!["gmail".to_owned(), "batch".to_owned(), "modify".to_owned()];
            args.extend(chunk.iter().map(|id| id.as_str().to_owned()));
            args.push("--json".to_owned());
            for label_id in add_ids {
                args.push("--add-label".to_owned());
                args.push(label_id.as_str().to_owned());
            }
            for label_id in remove_ids {
                args.push("--remove-label".to_owned());
                args.push(label_id.as_str().to_owned());
            }
            match self.run_json(account, &args, cancel) {
                Ok(_) => outcome.committed.extend(chunk.iter().cloned()),
                Err(TransportError::RejectedPermanent(detail)) => {
                    for message_id in chunk {
                        outcome.rejected.push((message_id.clone(), detail.clone()));
                    }
                }
                Err(TransportError::Uncertain(detail)) => {
                    if cancel.is_cancelled() {
                        return Err(TransportError::Uncertain(detail));
                    }
                    outcome.uncertain.extend(chunk.iter().cloned());
                }
                Err(fatal) => return Err(fatal),
            }
        }
        Ok(outcome)
    }
}

impl LabelAdmin for GogTransport {
    fn list_labels(
        &self,
        account: &AccountId,
        cancel: &CancelToken,
    ) -> Result<Vec<LiveLabel>, TransportError> {
        let args = vec![
            "gmail".to_owned(),
            "labels".to_owned(),
            "list".to_owned(),
            "--json".to_owned(),
        ];
        let payload = self.run_json(account, &args, cancel)?;
        let items = payload
            .get("labels")
            .and_then(Value::as_array)
            .or_else(|| payload.as_array());
        Ok(items.map_or_default(|array| array.iter().filter_map(parse_live_label).collect()))
    }

    fn create_label(
        &self,
        account: &AccountId,
        spec: &LabelSpec,
        cancel: &CancelToken,
    ) -> Result<LiveLabel, TransportError> {
        let args = vec![
            "gmail".to_owned(),
            "labels".to_owned(),
            "create".to_owned(),
            "--json".to_owned(),
            "--".to_owned(),
            spec.name.as_str().to_owned(),
        ];
        let payload = self.run_json(account, &args, cancel)?;
        let node = payload.get("label").unwrap_or(&payload);
        parse_live_label(node).ok_or_else(|| {
            TransportError::Uncertain(format!(
                "gog created label `{}` with unexpected payload",
                spec.name
            ))
        })
    }

    fn update_label(
        &self,
        _account: &AccountId,
        _label_id: &AccountLabelId,
        spec: &LabelSpec,
        _cancel: &CancelToken,
    ) -> Result<LiveLabel, TransportError> {
        Err(TransportError::RejectedPermanent(format!(
            "gog transport does not support updating/renaming label `{}`",
            spec.name
        )))
    }

    fn delete_label(
        &self,
        _account: &AccountId,
        label_id: &AccountLabelId,
        _cancel: &CancelToken,
    ) -> Result<(), TransportError> {
        Err(TransportError::RejectedPermanent(format!(
            "gog transport does not support deleting label `{label_id}`"
        )))
    }
}

impl FilterCrud for GogTransport {
    fn list_filters(
        &self,
        account: &AccountId,
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<Vec<LiveFilter>, TransportError> {
        let args = vec![
            "gmail".to_owned(),
            "settings".to_owned(),
            "filters".to_owned(),
            "list".to_owned(),
            "--json".to_owned(),
        ];
        let payload = self.run_json(account, &args, cancel)?;
        let items = payload
            .get("filters")
            .and_then(Value::as_array)
            .or_else(|| payload.as_array());
        Ok(items.map_or_default(|array| {
            array
                .iter()
                .filter_map(|raw| parse_live_filter(raw, labels))
                .collect()
        }))
    }

    fn create_filter(
        &self,
        account: &AccountId,
        filter: &CompiledFilter,
        labels: &[LiveLabel],
        cancel: &CancelToken,
    ) -> Result<String, TransportError> {
        let args = build_gog_create_filter_args(filter, labels);
        let payload = self.run_json(account, &args, cancel)?;
        let node = payload.get("filter").unwrap_or(&payload);
        node.get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                TransportError::Uncertain("gog filter create response missing `id`".to_owned())
            })
    }

    fn delete_filter(
        &self,
        account: &AccountId,
        filter_id: &str,
        cancel: &CancelToken,
    ) -> Result<(), TransportError> {
        let args = vec![
            "gmail".to_owned(),
            "settings".to_owned(),
            "filters".to_owned(),
            "delete".to_owned(),
            filter_id.to_owned(),
            "--force".to_owned(),
            "--json".to_owned(),
        ];
        let _ = self.run_json(account, &args, cancel)?;
        Ok(())
    }
}

struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    fn create() -> Result<Self, TransportError> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = ATTACHMENT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.subsec_nanos());
            let candidate = base.join(format!("minbox-gog-{pid}-{nanos:09x}-{seq}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(TransportError::Uncertain(format!(
                        "cannot create private attachment temp dir `{}`: {error}",
                        candidate.display()
                    )));
                }
            }
        }
        Err(TransportError::Uncertain(
            "exhausted retries creating private attachment temp dir".to_owned(),
        ))
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn decode_gog_attachment(
    payload: &Value,
    disk_bytes: Option<Vec<u8>>,
) -> Result<Vec<u8>, TransportError> {
    if let Some(encoded) = payload
        .get("contentBase64")
        .or_else(|| payload.get("data"))
        .and_then(Value::as_str)
    {
        return decode_base64url(encoded).map_err(|error| {
            TransportError::Uncertain(format!("gog attachment invalid base64 payload: {error}"))
        });
    }
    disk_bytes.ok_or_else(|| {
        TransportError::Uncertain(
            "gog attachment response omitted `contentBase64` and temp output file".to_owned(),
        )
    })
}

fn build_gog_create_filter_args(filter: &CompiledFilter, labels: &[LiveLabel]) -> Vec<String> {
    let name_to_id: BTreeMap<&str, &str> = labels
        .iter()
        .map(|label| (label.name.as_str(), label.id.as_str()))
        .collect();
    let folded = filter.criteria.fold_unsupported_structured_fields();
    let mut args = vec![
        "gmail".to_owned(),
        "settings".to_owned(),
        "filters".to_owned(),
        "create".to_owned(),
        "--json".to_owned(),
    ];
    if let Some(from) = folded.from {
        args.push(format!("--from={from}"));
    }
    if let Some(to) = folded.to {
        args.push(format!("--to={to}"));
    }
    if let Some(subject) = folded.subject {
        args.push(format!("--subject={subject}"));
    }
    if let Some(query) = folded.query {
        args.push(format!("--query={query}"));
    }
    if folded.has_attachment {
        args.push("--has-attachment".to_owned());
    }

    if !filter.action.add_labels.is_empty() {
        let joined = filter
            .action
            .add_labels
            .iter()
            .map(|label| {
                name_to_id
                    .get(label.as_str())
                    .copied()
                    .unwrap_or_else(|| label.as_str())
            })
            .collect::<Vec<_>>()
            .join(",");
        args.push(format!("--add-label={joined}"));
    }

    let mut remove_csv = Vec::new();
    for label in &filter.action.remove_labels {
        if label.as_str() == "INBOX" {
            args.push("--archive".to_owned());
        } else {
            remove_csv.push(label.as_str());
        }
    }
    if !remove_csv.is_empty() {
        args.push(format!("--remove-label={}", remove_csv.join(",")));
    }

    if let Some(forward) = &filter.action.forward {
        args.push(format!("--forward={}", forward.as_str()));
        args.push("--force".to_owned());
    }

    args
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use crate::domain::{CompiledAction, CompiledCriteria, EmailAddress, LabelName};

    use super::*;

    #[test]
    fn create_filter_args_use_csv_labels_native_criteria_and_forward_force() {
        let filter = CompiledFilter {
            criteria: CompiledCriteria {
                from: Some("news@example.com".to_owned()),
                exclude_chats: true,
                ..CompiledCriteria::default()
            },
            action: CompiledAction {
                add_labels: BTreeSet::from([
                    LabelName::parse("STARRED").unwrap(),
                    LabelName::parse("kind/newsletter").unwrap(),
                ]),
                remove_labels: BTreeSet::from([
                    LabelName::parse("INBOX").unwrap(),
                    LabelName::parse("UNREAD").unwrap(),
                ]),
                forward: Some(EmailAddress::parse("archive@example.com").unwrap()),
            },
            source_rule_ids: vec!["r1".to_owned()],
        };
        let labels = vec![LiveLabel {
            id: AccountLabelId::parse("Label_9").unwrap(),
            name: LabelName::parse("kind/newsletter").unwrap(),
            is_user: true,
            color: None,
            label_list_visibility: None,
            message_list_visibility: None,
        }];

        let args = build_gog_create_filter_args(&filter, &labels);
        assert_eq!(
            args,
            vec![
                "gmail",
                "settings",
                "filters",
                "create",
                "--json",
                "--from=news@example.com",
                "--query=-is:chat",
                "--add-label=STARRED,Label_9",
                "--archive",
                "--remove-label=UNREAD",
                "--forward=archive@example.com",
                "--force",
            ]
        );
    }

    #[test]
    fn decodes_inline_content_base64_and_falls_back_to_disk_bytes() {
        let inline = decode_gog_attachment(&json!({"contentBase64": "aGVsbG8="}), None).unwrap();
        let from_disk = decode_gog_attachment(
            &json!({"path": "/tmp/x", "bytes": 4}),
            Some(b"ics!".to_vec()),
        )
        .unwrap();

        assert_eq!(inline, b"hello");
        assert_eq!(from_disk, b"ics!");
    }
}
