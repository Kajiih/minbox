//! Per-account `historyId` cursors, cached Gmail labels, message metadata, and feedback events.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension as _, params};

use crate::domain::{
    AccountConfig, AccountId, AccountLabelId, AccountStatusRow, CalendarNotificationToken,
    EmailAddress, EpochSecs, FeedbackEvent, FeedbackEventType, LabelColor, LabelListVisibility,
    LabelName, LiveLabel, MessageId, MessageListVisibility, MessageMeta, ScopedMessageId, ThreadId,
    ValidatedMutation,
};

const INSERT_MESSAGE_LABEL_SQL: &str =
    "INSERT OR IGNORE INTO message_labels (account_id, message_id, label_name) VALUES (?1, ?2, ?3)";
const DELETE_MESSAGE_LABEL_SQL: &str =
    "DELETE FROM message_labels WHERE account_id = ?1 AND message_id = ?2 AND label_name = ?3";
const CLEAR_MESSAGE_LABELS_SQL: &str =
    "DELETE FROM message_labels WHERE account_id = ?1 AND message_id = ?2";
const CLEAR_MESSAGE_RECIPIENTS_SQL: &str =
    "DELETE FROM message_recipients WHERE account_id = ?1 AND message_id = ?2";

/// Cached message metadata snapshot returned from SQLite for incremental diffing and sweeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedMessageRow {
    /// Stored message metadata.
    pub meta: MessageMeta,
}

/// Ensures every configured account row exists in `accounts`.
///
/// # Errors
///
/// Propagates SQLite write errors.
pub fn upsert_accounts(connection: &Connection, accounts: &[AccountConfig]) -> Result<(), String> {
    for account in accounts {
        connection
            .execute(
                concat!(
                    "INSERT INTO accounts (account_id, email) VALUES (?1, ?2) ",
                    "ON CONFLICT(account_id) DO UPDATE SET email = excluded.email"
                ),
                params![account.id.as_str(), account.email.as_str()],
            )
            .map_err(|error| format!("failed to upsert account `{}`: {error}", account.id))?;
    }
    Ok(())
}

/// Reads the persisted `last_history_id` cursor for `account`.
///
/// # Errors
///
/// Propagates SQLite query errors.
pub fn get_history_cursor(
    connection: &Connection,
    account: &AccountId,
) -> Result<Option<u64>, String> {
    let raw: Option<Option<i64>> = connection
        .query_row(
            "SELECT last_history_id FROM accounts WHERE account_id = ?1",
            [account.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| format!("failed to query history cursor for `{account}`: {error}"))?;
    Ok(raw.flatten().and_then(|value| u64::try_from(value).ok()))
}

/// Persists a new `last_history_id` cursor and `last_sync_epoch` for `account`.
///
/// # Errors
///
/// Propagates SQLite write errors.
pub fn update_history_cursor(
    connection: &Connection,
    account: &AccountId,
    history_id: Option<u64>,
    synced_at: EpochSecs,
) -> Result<(), String> {
    let hid_i64 = history_id.and_then(|val| i64::try_from(val).ok());
    connection
        .execute(
            "UPDATE accounts SET last_history_id = ?1, last_sync_epoch = ?2 WHERE account_id = ?3",
            params![hid_i64, synced_at.as_i64(), account.as_str()],
        )
        .map_err(|error| format!("failed to update history cursor for `{account}`: {error}"))?;
    Ok(())
}

/// Replaces cached `account_labels` for `account` atomically.
///
/// # Errors
///
/// Propagates SQLite transaction errors.
pub fn replace_account_labels(
    connection: &mut Connection,
    account: &AccountId,
    labels: &[LiveLabel],
    synced_at: EpochSecs,
) -> Result<(), String> {
    let transaction = connection
        .transaction()
        .map_err(|error| format!("failed to start replace_account_labels tx: {error}"))?;
    transaction
        .execute(
            "DELETE FROM account_labels WHERE account_id = ?1",
            [account.as_str()],
        )
        .map_err(|error| format!("failed to clear account_labels for `{account}`: {error}"))?;

    for label in labels {
        let (bg, fg) = label.color.as_ref().map_or((None, None), |color| {
            (Some(color.background()), Some(color.text()))
        });
        transaction
            .execute(
                concat!(
                    "INSERT INTO account_labels ",
                    "(account_id, label_id, label_name, is_user, bg_color, text_color, ",
                    "label_list_visibility, message_list_visibility) ",
                    "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
                ),
                params![
                    account.as_str(),
                    label.id.as_str(),
                    label.name.as_str(),
                    i64::from(label.is_user),
                    bg,
                    fg,
                    label
                        .label_list_visibility
                        .map(LabelListVisibility::as_gmail_str),
                    label
                        .message_list_visibility
                        .map(MessageListVisibility::as_gmail_str),
                ],
            )
            .map_err(|error| format!("failed to insert account label `{}`: {error}", label.name))?;
    }
    transaction
        .execute(
            "UPDATE accounts SET last_metadata_sync_epoch = ?1 WHERE account_id = ?2",
            params![synced_at.as_i64(), account.as_str()],
        )
        .map_err(|error| format!("failed to touch metadata sync for `{account}`: {error}"))?;
    transaction
        .commit()
        .map_err(|error| format!("failed to commit account_labels for `{account}`: {error}"))?;
    Ok(())
}

/// Loads all cached [`LiveLabel`]s for `account`.
///
/// # Errors
///
/// Propagates SQLite query or decoding errors.
pub fn load_account_labels(
    connection: &Connection,
    account: &AccountId,
) -> Result<Vec<LiveLabel>, String> {
    let mut statement = connection
        .prepare(concat!(
            "SELECT label_id, label_name, is_user, bg_color, text_color, ",
            "label_list_visibility, message_list_visibility ",
            "FROM account_labels WHERE account_id = ?1 ORDER BY label_name ASC"
        ))
        .map_err(|error| format!("failed to prepare load_account_labels: {error}"))?;
    let rows = statement
        .query_map([account.as_str()], |row| {
            Ok((
                row.get::<_, String>("label_id")?,
                row.get::<_, String>("label_name")?,
                row.get::<_, i64>("is_user")?,
                row.get::<_, Option<String>>("bg_color")?,
                row.get::<_, Option<String>>("text_color")?,
                row.get::<_, Option<String>>("label_list_visibility")?,
                row.get::<_, Option<String>>("message_list_visibility")?,
            ))
        })
        .map_err(|error| format!("failed to query account_labels: {error}"))?;

    let mut out = Vec::new();
    for row_result in rows {
        let (
            raw_id,
            raw_name,
            is_user,
            background_color,
            text_color,
            list_visibility,
            message_visibility,
        ) = row_result.map_err(|error| format!("failed to decode account_label: {error}"))?;
        let id = AccountLabelId::parse(&raw_id).map_err(|error| error.to_string())?;
        let name = LabelName::parse(&raw_name).map_err(|error| error.to_string())?;
        let color = match (background_color.as_deref(), text_color.as_deref()) {
            (Some(background), Some(text)) => LabelColor::new(background, text).ok(),
            _ => None,
        };
        out.push(LiveLabel {
            id,
            name,
            is_user: is_user != 0,
            color,
            label_list_visibility: list_visibility
                .as_deref()
                .and_then(LabelListVisibility::parse_gmail),
            message_list_visibility: message_visibility
                .as_deref()
                .and_then(MessageListVisibility::parse_gmail),
        });
    }
    Ok(out)
}

/// Loads one cached [`MessageMeta`] if present in SQLite.
///
/// # Errors
///
/// Propagates SQLite query errors.
pub fn load_message(
    connection: &Connection,
    account: &AccountId,
    message_id: &MessageId,
) -> Result<Option<CachedMessageRow>, String> {
    let row = connection
        .query_row(
            concat!(
                "SELECT thread_id, history_id, internal_date_epoch, sender, delivered_to, ",
                "list_id, has_list_unsubscribe, calendar_token, subject, snippet ",
                "FROM messages WHERE account_id = ?1 AND message_id = ?2"
            ),
            params![account.as_str(), message_id.as_str()],
            |record| {
                Ok((
                    record.get::<_, String>("thread_id")?,
                    record.get::<_, Option<i64>>("history_id")?,
                    record.get::<_, i64>("internal_date_epoch")?,
                    record.get::<_, Option<String>>("sender")?,
                    record.get::<_, Option<String>>("delivered_to")?,
                    record.get::<_, Option<String>>("list_id")?,
                    record.get::<_, i64>("has_list_unsubscribe")?,
                    record.get::<_, Option<String>>("calendar_token")?,
                    record.get::<_, String>("subject")?,
                    record.get::<_, String>("snippet")?,
                ))
            },
        )
        .optional()
        .map_err(|error| format!("failed to load cached message `{message_id}`: {error}"))?;

    let Some((
        raw_thread,
        raw_hid,
        date_epoch,
        raw_sender,
        raw_delivered,
        list_id,
        has_unsub,
        raw_cal_tok,
        subject,
        snippet,
    )) = row
    else {
        return Ok(None);
    };

    let labels = load_message_labels(connection, account, message_id)?;
    let recipients = load_message_recipients(connection, account, message_id)?;
    let thread_id = ThreadId::parse(&raw_thread).map_err(|error| error.to_string())?;
    Ok(Some(CachedMessageRow {
        meta: MessageMeta {
            account: account.clone(),
            id: message_id.clone(),
            thread_id,
            history_id: raw_hid.and_then(|val| u64::try_from(val).ok()),
            internal_date: EpochSecs::from_secs(date_epoch),
            from: raw_sender
                .as_deref()
                .and_then(|raw| EmailAddress::parse(raw).ok()),
            to: recipients,
            delivered_to: raw_delivered
                .as_deref()
                .and_then(|raw| EmailAddress::parse(raw).ok()),
            list_id,
            has_list_unsubscribe: has_unsub != 0,
            calendar_token: raw_cal_tok
                .as_deref()
                .and_then(CalendarNotificationToken::parse),
            subject,
            snippet,
            label_names: labels,
        },
    }))
}

/// Upserts normalized [`MessageMeta`] rows and replaces their `message_labels` atomically.
///
/// # Errors
///
/// Propagates SQLite transaction errors.
pub fn upsert_messages(
    connection: &mut Connection,
    messages: &[MessageMeta],
    updated_at: EpochSecs,
) -> Result<usize, String> {
    if messages.is_empty() {
        return Ok(0);
    }
    let transaction = connection
        .transaction()
        .map_err(|error| format!("failed to start upsert_messages tx: {error}"))?;
    for message in messages {
        let hid_i64 = message.history_id.and_then(|val| i64::try_from(val).ok());
        transaction
            .execute(
                concat!(
                    "INSERT INTO messages ",
                    "(account_id, message_id, thread_id, history_id, internal_date_epoch, ",
                    "sender, delivered_to, list_id, has_list_unsubscribe, calendar_token, ",
                    "subject, snippet, updated_at_epoch) ",
                    "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) ",
                    "ON CONFLICT(account_id, message_id) DO UPDATE SET ",
                    "thread_id = excluded.thread_id, ",
                    "history_id = excluded.history_id, ",
                    "internal_date_epoch = excluded.internal_date_epoch, ",
                    "sender = excluded.sender, ",
                    "delivered_to = excluded.delivered_to, ",
                    "list_id = excluded.list_id, ",
                    "has_list_unsubscribe = excluded.has_list_unsubscribe, ",
                    "calendar_token = excluded.calendar_token, ",
                    "subject = excluded.subject, ",
                    "snippet = excluded.snippet, ",
                    "updated_at_epoch = excluded.updated_at_epoch"
                ),
                params![
                    message.account.as_str(),
                    message.id.as_str(),
                    message.thread_id.as_str(),
                    hid_i64,
                    message.internal_date.as_i64(),
                    message.from.as_ref().map(EmailAddress::as_str),
                    message.delivered_to.as_ref().map(EmailAddress::as_str),
                    message.list_id.as_deref(),
                    i64::from(message.has_list_unsubscribe),
                    message
                        .calendar_token
                        .map(CalendarNotificationToken::as_gmail_token),
                    message.subject.as_str(),
                    message.snippet.as_str(),
                    updated_at.as_i64(),
                ],
            )
            .map_err(|error| format!("failed to upsert message `{}`: {error}", message.id))?;
        transaction
            .execute(
                CLEAR_MESSAGE_LABELS_SQL,
                params![message.account.as_str(), message.id.as_str()],
            )
            .map_err(|error| format!("failed to clear message_labels: {error}"))?;
        for label in &message.label_names {
            transaction
                .execute(
                    INSERT_MESSAGE_LABEL_SQL,
                    params![
                        message.account.as_str(),
                        message.id.as_str(),
                        label.as_str()
                    ],
                )
                .map_err(|error| format!("failed to insert message_label: {error}"))?;
        }
        transaction
            .execute(
                CLEAR_MESSAGE_RECIPIENTS_SQL,
                params![message.account.as_str(), message.id.as_str()],
            )
            .map_err(|error| format!("failed to clear message_recipients: {error}"))?;
        for recipient in &message.to {
            transaction
                .execute(
                    "INSERT OR IGNORE INTO message_recipients (account_id, message_id, address) VALUES (?1, ?2, ?3)",
                    params![message.account.as_str(), message.id.as_str(), recipient.as_str()],
                )
                .map_err(|error| format!("failed to insert message_recipient: {error}"))?;
        }
    }
    transaction
        .commit()
        .map_err(|error| format!("failed to commit upsert_messages: {error}"))?;
    Ok(messages.len())
}

/// Deletes permanently expunged messages (`messagesDeleted`) and their labels/recipients from SQLite.
///
/// # Errors
///
/// Propagates SQLite transaction errors.
pub fn delete_messages(
    connection: &mut Connection,
    account: &AccountId,
    message_ids: &[MessageId],
) -> Result<usize, String> {
    if message_ids.is_empty() {
        return Ok(0);
    }
    let transaction = connection
        .transaction()
        .map_err(|error| format!("failed to start delete_messages tx: {error}"))?;
    let mut deleted = 0usize;
    for message_id in message_ids {
        transaction
            .execute(
                CLEAR_MESSAGE_LABELS_SQL,
                params![account.as_str(), message_id.as_str()],
            )
            .map_err(|error| format!("failed to delete message_labels: {error}"))?;
        transaction
            .execute(
                CLEAR_MESSAGE_RECIPIENTS_SQL,
                params![account.as_str(), message_id.as_str()],
            )
            .map_err(|error| format!("failed to delete message_recipients: {error}"))?;
        deleted += transaction
            .execute(
                "DELETE FROM messages WHERE account_id = ?1 AND message_id = ?2",
                params![account.as_str(), message_id.as_str()],
            )
            .map_err(|error| format!("failed to delete message `{message_id}`: {error}"))?;
    }
    transaction
        .commit()
        .map_err(|error| format!("failed to commit delete_messages: {error}"))?;
    Ok(deleted)
}

/// Applies committed [`ValidatedMutation`] label deltas directly to cached `message_labels` rows
/// so subsequent sweeps never act on stale cached `INBOX` membership.
///
/// # Errors
///
/// Propagates SQLite transaction errors.
pub fn apply_committed_label_deltas(
    connection: &mut Connection,
    mutations: &[&ValidatedMutation],
) -> Result<(), String> {
    if mutations.is_empty() {
        return Ok(());
    }
    let transaction = connection
        .transaction()
        .map_err(|error| format!("failed to start apply_committed_label_deltas tx: {error}"))?;
    for mutation in mutations {
        let account = mutation.target().account.as_str();
        let message_id = mutation.target().id.as_str();
        let exists: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE account_id = ?1 AND message_id = ?2",
                params![account, message_id],
                |row| row.get(0),
            )
            .map_err(|error| format!("failed checking cached message `{message_id}`: {error}"))?;
        if exists == 0 {
            continue;
        }
        for label in mutation.add_labels() {
            transaction
                .execute(
                    INSERT_MESSAGE_LABEL_SQL,
                    params![account, message_id, label.as_str()],
                )
                .map_err(|error| format!("failed adding cached label `{label}`: {error}"))?;
        }
        for label in mutation.remove_labels() {
            transaction
                .execute(
                    DELETE_MESSAGE_LABEL_SQL,
                    params![account, message_id, label.as_str()],
                )
                .map_err(|error| format!("failed removing cached label `{label}`: {error}"))?;
        }
    }
    transaction
        .commit()
        .map_err(|error| format!("failed to commit apply_committed_label_deltas: {error}"))?;
    Ok(())
}

/// Inserts deduplicated [`FeedbackEvent`] rows.
///
/// # Errors
///
/// Propagates SQLite transaction errors.
pub fn record_feedback_events(
    connection: &mut Connection,
    events: &[FeedbackEvent],
) -> Result<usize, String> {
    if events.is_empty() {
        return Ok(0);
    }
    let transaction = connection
        .transaction()
        .map_err(|error| format!("failed to start feedback_events tx: {error}"))?;
    let mut inserted = 0usize;
    for event in events {
        let hid_i64 = i64::try_from(event.history_id).unwrap_or(0);
        let changed = transaction
            .execute(
                concat!(
                    "INSERT OR IGNORE INTO feedback_events ",
                    "(account_id, message_id, history_id, event_type, detail, observed_at_epoch) ",
                    "VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
                ),
                params![
                    event.account.as_str(),
                    event.message_id.as_str(),
                    hid_i64,
                    event.event_type.as_str(),
                    event.detail.as_str(),
                    event.observed_at.as_i64(),
                ],
            )
            .map_err(|error| format!("failed to insert feedback event: {error}"))?;
        inserted += changed;
    }
    transaction
        .commit()
        .map_err(|error| format!("failed to commit feedback_events: {error}"))?;
    Ok(inserted)
}

/// Lists persisted account cursor and message-count rows for `minbox status`.
///
/// # Errors
///
/// Propagates SQLite query errors.
pub fn list_account_statuses(connection: &Connection) -> Result<Vec<AccountStatusRow>, String> {
    let mut statement = connection
        .prepare(concat!(
            "SELECT a.account_id AS account_id, a.email AS email, ",
            "  a.last_history_id AS last_history_id, a.last_sync_epoch AS last_sync_epoch, ",
            "  (SELECT COUNT(*) FROM messages m WHERE m.account_id = a.account_id) AS message_count, ",
            "  (SELECT COUNT(*) FROM account_labels l WHERE l.account_id = a.account_id AND l.is_user = 1) AS label_count ",
            "FROM accounts a ORDER BY a.account_id ASC"
        ))
        .map_err(|error| format!("failed to prepare account status query: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            let hid: Option<i64> = row.get("last_history_id")?;
            let sync_epoch: Option<i64> = row.get("last_sync_epoch")?;
            let message_count: i64 = row.get("message_count")?;
            let label_count: i64 = row.get("label_count")?;
            Ok((
                row.get::<_, String>("account_id")?,
                row.get::<_, String>("email")?,
                hid,
                sync_epoch,
                message_count,
                label_count,
            ))
        })
        .map_err(|error| format!("failed to query account statuses: {error}"))?;

    let mut out = Vec::new();
    for row_result in rows {
        let (raw_id, email, hid, sync_epoch, message_count, label_count) =
            row_result.map_err(|error| format!("failed to decode account status: {error}"))?;
        let account = AccountId::parse(&raw_id).map_err(|error| error.to_string())?;
        out.push(AccountStatusRow {
            account,
            email,
            last_history_id: hid.and_then(|val| u64::try_from(val).ok()),
            last_sync_at: sync_epoch.map(EpochSecs::from_secs),
            cached_messages: usize::try_from(message_count).unwrap_or(0),
            cached_user_labels: usize::try_from(label_count).unwrap_or(0),
        });
    }
    Ok(out)
}

/// Loads all cached [`MessageMeta`] rows across all accounts in the profile database.
///
/// # Errors
///
/// Propagates SQLite query or identifier decoding errors.
pub fn load_all_messages(connection: &Connection) -> Result<Vec<MessageMeta>, String> {
    let snapshot = connection
        .unchecked_transaction()
        .map_err(|error| format!("failed to start WAL read snapshot: {error}"))?;
    let mut labels_by_message = load_all_message_labels(&snapshot)?;
    let mut recipients_by_message = load_all_message_recipients(&snapshot)?;
    let mut statement = snapshot
        .prepare(concat!(
            "SELECT account_id, message_id, thread_id, history_id, internal_date_epoch, ",
            "sender, delivered_to, list_id, has_list_unsubscribe, calendar_token, subject, snippet ",
            "FROM messages ORDER BY internal_date_epoch DESC, message_id ASC"
        ))
        .map_err(|error| format!("failed to prepare load_all_messages: {error}"))?;
    let rows = statement
        .query_map([], |record| {
            Ok(RawCachedMessage {
                account_id: record.get("account_id")?,
                message_id: record.get("message_id")?,
                thread_id: record.get("thread_id")?,
                history_id: record.get("history_id")?,
                internal_date_epoch: record.get("internal_date_epoch")?,
                sender: record.get("sender")?,
                delivered_to: record.get("delivered_to")?,
                list_id: record.get("list_id")?,
                has_list_unsubscribe: record.get("has_list_unsubscribe")?,
                calendar_token: record.get("calendar_token")?,
                subject: record.get("subject")?,
                snippet: record.get("snippet")?,
            })
        })
        .map_err(|error| format!("failed to query all messages: {error}"))?;

    let mut messages = Vec::new();
    for row_result in rows {
        let raw =
            row_result.map_err(|error| format!("failed to decode cached message: {error}"))?;
        let account = AccountId::parse(&raw.account_id).map_err(|error| error.to_string())?;
        let id = MessageId::parse(&raw.message_id).map_err(|error| error.to_string())?;
        let thread_id = ThreadId::parse(&raw.thread_id).map_err(|error| error.to_string())?;
        let key = ScopedMessageId {
            account: account.clone(),
            id: id.clone(),
        };
        let label_names = labels_by_message.remove(&key).unwrap_or_default();
        let to = recipients_by_message.remove(&key).unwrap_or_default();
        messages.push(MessageMeta {
            account,
            id,
            thread_id,
            history_id: raw.history_id.and_then(|value| u64::try_from(value).ok()),
            internal_date: EpochSecs::from_secs(raw.internal_date_epoch),
            from: raw
                .sender
                .as_deref()
                .and_then(|value| EmailAddress::parse(value).ok()),
            to,
            delivered_to: raw
                .delivered_to
                .as_deref()
                .and_then(|value| EmailAddress::parse(value).ok()),
            list_id: raw.list_id,
            has_list_unsubscribe: raw.has_list_unsubscribe != 0,
            calendar_token: raw
                .calendar_token
                .as_deref()
                .and_then(CalendarNotificationToken::parse),
            subject: raw.subject,
            snippet: raw.snippet,
            label_names,
        });
    }
    Ok(messages)
}

/// Loads all recorded [`FeedbackEvent`] rows for read-only audit analysis.
///
/// # Errors
///
/// Propagates SQLite query or identifier decoding errors.
pub fn load_feedback_events(connection: &Connection) -> Result<Vec<FeedbackEvent>, String> {
    let mut statement = connection
        .prepare(concat!(
            "SELECT account_id, message_id, history_id, event_type, detail, observed_at_epoch ",
            "FROM feedback_events ORDER BY id ASC"
        ))
        .map_err(|error| format!("failed to prepare feedback_events query: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>("account_id")?,
                row.get::<_, String>("message_id")?,
                row.get::<_, i64>("history_id")?,
                row.get::<_, String>("event_type")?,
                row.get::<_, String>("detail")?,
                row.get::<_, i64>("observed_at_epoch")?,
            ))
        })
        .map_err(|error| format!("failed to query feedback_events: {error}"))?;

    let mut events = Vec::new();
    for row_result in rows {
        let (raw_account, raw_message, history_id, raw_event_type, detail, observed_epoch) =
            row_result.map_err(|error| format!("failed to decode feedback event: {error}"))?;
        let Some(event_type) = FeedbackEventType::parse(&raw_event_type) else {
            continue;
        };
        events.push(FeedbackEvent {
            account: AccountId::parse(&raw_account).map_err(|error| error.to_string())?,
            message_id: MessageId::parse(&raw_message).map_err(|error| error.to_string())?,
            history_id: u64::try_from(history_id).unwrap_or(0),
            event_type,
            detail,
            observed_at: EpochSecs::from_secs(observed_epoch),
        });
    }
    Ok(events)
}

struct RawCachedMessage {
    account_id: String,
    message_id: String,
    thread_id: String,
    history_id: Option<i64>,
    internal_date_epoch: i64,
    sender: Option<String>,
    delivered_to: Option<String>,
    list_id: Option<String>,
    has_list_unsubscribe: i64,
    calendar_token: Option<String>,
    subject: String,
    snippet: String,
}

fn load_all_message_labels(
    connection: &Connection,
) -> Result<BTreeMap<ScopedMessageId, BTreeSet<LabelName>>, String> {
    let mut statement = connection
        .prepare("SELECT account_id, message_id, label_name FROM message_labels")
        .map_err(|error| format!("failed to prepare all message_labels query: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>("account_id")?,
                row.get::<_, String>("message_id")?,
                row.get::<_, String>("label_name")?,
            ))
        })
        .map_err(|error| format!("failed to query all message_labels: {error}"))?;

    let mut grouped: BTreeMap<ScopedMessageId, BTreeSet<LabelName>> = BTreeMap::new();
    for row_result in rows {
        let (raw_account, raw_message, raw_label) =
            row_result.map_err(|error| format!("failed to decode message_label: {error}"))?;
        let key = ScopedMessageId {
            account: AccountId::parse(&raw_account).map_err(|error| error.to_string())?,
            id: MessageId::parse(&raw_message).map_err(|error| error.to_string())?,
        };
        let label = LabelName::parse(&raw_label).map_err(|error| error.to_string())?;
        grouped.entry(key).or_default().insert(label);
    }
    Ok(grouped)
}

fn load_message_labels(
    connection: &Connection,
    account: &AccountId,
    message_id: &MessageId,
) -> Result<BTreeSet<LabelName>, String> {
    let mut statement = connection
        .prepare("SELECT label_name FROM message_labels WHERE account_id = ?1 AND message_id = ?2")
        .map_err(|error| format!("failed to prepare message_labels query: {error}"))?;
    let rows = statement
        .query_map(params![account.as_str(), message_id.as_str()], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|error| format!("failed to query message_labels: {error}"))?;

    let mut labels = BTreeSet::new();
    for row_result in rows {
        let raw = row_result.map_err(|error| format!("failed to decode message_label: {error}"))?;
        labels.insert(LabelName::parse(&raw).map_err(|error| error.to_string())?);
    }
    Ok(labels)
}

fn load_message_recipients(
    connection: &Connection,
    account: &AccountId,
    message_id: &MessageId,
) -> Result<Vec<EmailAddress>, String> {
    let mut statement = connection
        .prepare("SELECT address FROM message_recipients WHERE account_id = ?1 AND message_id = ?2")
        .map_err(|error| format!("failed to prepare message_recipients query: {error}"))?;
    let rows = statement
        .query_map(params![account.as_str(), message_id.as_str()], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|error| format!("failed to query message_recipients: {error}"))?;

    let mut recipients = Vec::new();
    for row_result in rows {
        let raw =
            row_result.map_err(|error| format!("failed to decode message_recipient: {error}"))?;
        if let Ok(address) = EmailAddress::parse(&raw) {
            recipients.push(address);
        }
    }
    Ok(recipients)
}

fn load_all_message_recipients(
    connection: &Connection,
) -> Result<BTreeMap<ScopedMessageId, Vec<EmailAddress>>, String> {
    let mut statement = connection
        .prepare("SELECT account_id, message_id, address FROM message_recipients")
        .map_err(|error| format!("failed to prepare all message_recipients query: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>("account_id")?,
                row.get::<_, String>("message_id")?,
                row.get::<_, String>("address")?,
            ))
        })
        .map_err(|error| format!("failed to query all message_recipients: {error}"))?;

    let mut grouped: BTreeMap<ScopedMessageId, Vec<EmailAddress>> = BTreeMap::new();
    for row_result in rows {
        let (raw_account, raw_message, raw_address) =
            row_result.map_err(|error| format!("failed to decode message_recipient: {error}"))?;
        let key = ScopedMessageId {
            account: AccountId::parse(&raw_account).map_err(|error| error.to_string())?,
            id: MessageId::parse(&raw_message).map_err(|error| error.to_string())?,
        };
        if let Ok(address) = EmailAddress::parse(&raw_address) {
            grouped.entry(key).or_default().push(address);
        }
    }
    Ok(grouped)
}
