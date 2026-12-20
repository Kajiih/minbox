//! Multi-account identity, message metadata/body views, live Gmail snapshots, and Calendar tokens.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use super::error::DomainError;
use super::vocab::{
    AccountLabelId, LABEL_STATUS_QUARANTINE, LabelColor, LabelListVisibility, LabelName,
    MessageListVisibility,
};

/// Pure UTC epoch seconds newtype (keeps `Domain` independent of wall-clock / timezone crates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct EpochSecs(i64);

impl EpochSecs {
    /// Creates an [`EpochSecs`] from a signed Unix timestamp in seconds.
    #[must_use]
    pub const fn from_secs(seconds: i64) -> Self {
        Self(seconds)
    }

    /// Returns the raw signed Unix epoch seconds value.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }

    /// Returns the non-negative elapsed [`Duration`] from `self` to `later` (saturating at zero).
    #[must_use]
    pub const fn elapsed_until(self, later: Self) -> Duration {
        let delta = later.0.saturating_sub(self.0);
        if delta <= 0 {
            Duration::ZERO
        } else {
            Duration::from_secs(delta.cast_unsigned())
        }
    }
}

/// Validated lowercase account identifier (slug or email) scoping every mailbox operation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId(String);

impl AccountId {
    /// Parses and normalizes an [`AccountId`] (non-empty lowercase ASCII/UTF-8 without whitespace).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidAccountId`] if `raw` is empty, contains whitespace, or
    /// contains path separators or control characters.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DomainError::InvalidAccountId {
                value: raw.to_owned(),
                reason: "account id must not be empty".to_owned(),
            });
        }
        if trimmed.chars().any(|character| {
            character.is_whitespace() || character.is_control() || matches!(character, '/' | '\\')
        }) {
            return Err(DomainError::InvalidAccountId {
                value: raw.to_owned(),
                reason: "account id must not contain whitespace, control chars, or path separators"
                    .to_owned(),
            });
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Returns the canonical lowercase account identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated opaque Gmail message identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(String);

impl MessageId {
    /// Wraps a non-empty Gmail message ID.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidConfig`] if `raw` is empty or contains whitespace/control chars.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed != raw
            || raw
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(DomainError::InvalidConfig(format!(
                "invalid Gmail message id `{raw}`"
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the raw message ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated opaque Gmail thread identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ThreadId(String);

impl ThreadId {
    /// Wraps a non-empty Gmail thread ID.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidConfig`] if `raw` is empty or contains whitespace/control chars.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed != raw
            || raw
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(DomainError::InvalidConfig(format!(
                "invalid Gmail thread id `{raw}`"
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the raw thread ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ThreadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Account-scoped Gmail message identity preventing cross-account collisions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopedMessageId {
    /// Owning account identifier.
    pub account: AccountId,
    /// Account-local Gmail message ID.
    pub id: MessageId,
}

/// Validated lowercased email address (`local@domain`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmailAddress(String);

impl EmailAddress {
    /// Parses and lowercases a bare `local@domain` email address.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidEmailAddress`] if `raw` lacks a single `@`, has an empty
    /// local or domain part, lacks a dot in the domain, or contains whitespace/control chars.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(DomainError::InvalidEmailAddress {
                value: raw.to_owned(),
                reason: "email address must not contain whitespace or control chars".to_owned(),
            });
        }
        let Some((local, domain)) = trimmed.split_once('@') else {
            return Err(DomainError::InvalidEmailAddress {
                value: raw.to_owned(),
                reason: "missing `@` separator".to_owned(),
            });
        };
        if local.is_empty()
            || domain.is_empty()
            || domain.contains('@')
            || !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
        {
            return Err(DomainError::InvalidEmailAddress {
                value: raw.to_owned(),
                reason: "malformed local or domain segment".to_owned(),
            });
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Returns the canonical lowercased `local@domain` address.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Closed 18-variant allowlist of official `header:X-Google-Calendar-Notification:<token>` values
/// indexed by Gmail (Google Help 17366804).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CalendarNotificationToken {
    /// New event invitation (`eventCreated`).
    EventCreated,
    /// Cancelled event notification (`eventCancelled`).
    EventCancelled,
    /// Event time or recurrence updated (`timeOrRecurrenceUpdated`).
    TimeOrRecurrenceUpdated,
    /// Conference room added (`roomAdded`).
    RoomAdded,
    /// Conference room removed (`roomRemoved`).
    RoomRemoved,
    /// Event location updated (`locationUpdated`).
    LocationUpdated,
    /// Event title updated (`titleUpdated`).
    TitleUpdated,
    /// Event description updated (`descriptionUpdated`).
    DescriptionUpdated,
    /// Event attachment added (`attachmentAdded`).
    AttachmentAdded,
    /// Event attachment removed (`attachmentRemoved`).
    AttachmentRemoved,
    /// Video conference details updated (`conferenceUpdated`).
    ConferenceUpdated,
    /// Guest accepted invitation (`rsvpAccepted`).
    RsvpAccepted,
    /// Guest declined invitation (`rsvpDeclined`).
    RsvpDeclined,
    /// Guest responded tentative (`rsvpTentative`).
    RsvpTentative,
    /// Guest RSVP included a personal note (`rsvpWithNote`).
    RsvpWithNote,
    /// Guest proposed a new time (`rsvpProposeNewTime`).
    RsvpProposeNewTime,
    /// Room resource accepted booking (`roomAccepted`).
    RoomAccepted,
    /// Room resource declined booking (`roomDeclined`).
    RoomDeclined,
}

impl CalendarNotificationToken {
    /// Parses an exact Google Calendar notification token string (case-sensitive per Gmail).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "eventCreated" => Some(Self::EventCreated),
            "eventCancelled" => Some(Self::EventCancelled),
            "timeOrRecurrenceUpdated" => Some(Self::TimeOrRecurrenceUpdated),
            "roomAdded" => Some(Self::RoomAdded),
            "roomRemoved" => Some(Self::RoomRemoved),
            "locationUpdated" => Some(Self::LocationUpdated),
            "titleUpdated" => Some(Self::TitleUpdated),
            "descriptionUpdated" => Some(Self::DescriptionUpdated),
            "attachmentAdded" => Some(Self::AttachmentAdded),
            "attachmentRemoved" => Some(Self::AttachmentRemoved),
            "conferenceUpdated" => Some(Self::ConferenceUpdated),
            "rsvpAccepted" => Some(Self::RsvpAccepted),
            "rsvpDeclined" => Some(Self::RsvpDeclined),
            "rsvpTentative" => Some(Self::RsvpTentative),
            "rsvpWithNote" => Some(Self::RsvpWithNote),
            "rsvpProposeNewTime" => Some(Self::RsvpProposeNewTime),
            "roomAccepted" => Some(Self::RoomAccepted),
            "roomDeclined" => Some(Self::RoomDeclined),
            _ => None,
        }
    }

    /// Returns the exact Gmail `header:X-Google-Calendar-Notification:<token>` suffix.
    #[must_use]
    pub const fn as_gmail_token(self) -> &'static str {
        match self {
            Self::EventCreated => "eventCreated",
            Self::EventCancelled => "eventCancelled",
            Self::TimeOrRecurrenceUpdated => "timeOrRecurrenceUpdated",
            Self::RoomAdded => "roomAdded",
            Self::RoomRemoved => "roomRemoved",
            Self::LocationUpdated => "locationUpdated",
            Self::TitleUpdated => "titleUpdated",
            Self::DescriptionUpdated => "descriptionUpdated",
            Self::AttachmentAdded => "attachmentAdded",
            Self::AttachmentRemoved => "attachmentRemoved",
            Self::ConferenceUpdated => "conferenceUpdated",
            Self::RsvpAccepted => "rsvpAccepted",
            Self::RsvpDeclined => "rsvpDeclined",
            Self::RsvpTentative => "rsvpTentative",
            Self::RsvpWithNote => "rsvpWithNote",
            Self::RsvpProposeNewTime => "rsvpProposeNewTime",
            Self::RoomAccepted => "roomAccepted",
            Self::RoomDeclined => "roomDeclined",
        }
    }
}

impl fmt::Display for CalendarNotificationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_gmail_token())
    }
}

/// RFC 5545 `METHOD` property extracted from `VCALENDAR`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IcsMethod {
    /// Event invitation or revision (`REQUEST`).
    Request,
    /// Event cancellation (`CANCEL`).
    Cancel,
    /// Attendee RSVP reply (`REPLY`).
    Reply,
    /// Missing or unrecognized `METHOD` value.
    Other(String),
}

/// Minimal RFC 5545 `VEVENT` metadata required for `calendar_dedup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcsEvent {
    /// `VCALENDAR` `METHOD`.
    pub method: IcsMethod,
    /// `VEVENT` `UID`.
    pub uid: String,
    /// `VEVENT` `SEQUENCE` (defaults to `0` when omitted per RFC 5545 §3.8.7.4).
    pub sequence: u32,
    /// Optional `RECURRENCE-ID` value distinguishing recurring event instances.
    pub recurrence_id: Option<String>,
    /// Optional raw `DTSTART` value.
    pub dtstart: Option<String>,
}

/// Normalized message metadata hydrated by `format=metadata` (20 quota units) or stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageMeta {
    /// Owning account identifier.
    pub account: AccountId,
    /// Gmail message ID.
    pub id: MessageId,
    /// Gmail thread ID.
    pub thread_id: ThreadId,
    /// Message `historyId` when reported by Gmail.
    pub history_id: Option<u64>,
    /// Internal Gmail receipt timestamp (UTC epoch seconds).
    pub internal_date: EpochSecs,
    /// Parsed `From:` address.
    pub from: Option<EmailAddress>,
    /// Parsed `To:` addresses.
    pub to: Vec<EmailAddress>,
    /// Parsed `Delivered-To:` address when present.
    pub delivered_to: Option<EmailAddress>,
    /// Normalized `List-Id:` header value when present.
    pub list_id: Option<String>,
    /// Whether `List-Unsubscribe:` header is present.
    pub has_list_unsubscribe: bool,
    /// Parsed `X-Google-Calendar-Notification` header token when present.
    pub calendar_token: Option<CalendarNotificationToken>,
    /// Redacted message `Subject:`.
    pub subject: String,
    /// Redacted Gmail message snippet.
    pub snippet: String,
    /// Resolved canonical label names currently applied to this message.
    pub label_names: BTreeSet<LabelName>,
}

impl MessageMeta {
    /// Returns the [`ScopedMessageId`] for this message.
    #[must_use]
    pub fn scoped_id(&self) -> ScopedMessageId {
        ScopedMessageId {
            account: self.account.clone(),
            id: self.id.clone(),
        }
    }

    /// Returns `true` if `label_name` is present on this message.
    #[must_use]
    pub fn has_label_str(&self, label_name: &str) -> bool {
        self.label_names
            .iter()
            .any(|label| label.as_str() == label_name)
    }

    /// Returns `true` if the message is in `INBOX`.
    #[must_use]
    pub fn in_inbox(&self) -> bool {
        self.has_label_str("INBOX")
    }

    /// Returns `true` if the message is `UNREAD`.
    #[must_use]
    pub fn is_unread(&self) -> bool {
        self.has_label_str("UNREAD")
    }

    /// Returns `true` if the message is `STARRED`.
    #[must_use]
    pub fn is_starred(&self) -> bool {
        self.has_label_str("STARRED")
    }

    /// Returns `true` if the message is in `SENT`.
    #[must_use]
    pub fn is_sent(&self) -> bool {
        self.has_label_str("SENT")
    }

    /// Returns `true` if the message is in `TRASH` or `SPAM`.
    #[must_use]
    pub fn is_trash_or_spam(&self) -> bool {
        self.label_names.iter().any(LabelName::is_trash_or_spam)
    }

    /// Returns `true` if the message carries `@/quarantine` (or a `@/quarantine-*` / `@/quarantine/*` staging label).
    #[must_use]
    pub fn is_quarantined(&self) -> bool {
        self.label_names.iter().any(|label| {
            let name = label.as_str();
            name == LABEL_STATUS_QUARANTINE
                || name.starts_with("@/quarantine/")
                || name.starts_with("@/quarantine-")
        })
    }
}

/// Decoded message body and optional Calendar ICS metadata from `format=full` (60 quota units).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MessageBody {
    /// Redacted plain-text body.
    pub plain_text: String,
    /// Parsed single-`VEVENT` ICS payload when present and valid.
    pub ics: Option<IcsEvent>,
    /// Attachment IDs of external `.ics` parts needing follow-up fetch and consistency validation.
    pub ics_attachment_ids: Vec<String>,
    /// `true` when an inline `VEVENT` failed closed (e.g., multi-VEVENT), blocking fallback.
    pub ics_parse_failed_closed: bool,
}

/// Full hydrated message combining [`MessageMeta`] and [`MessageBody`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFull {
    /// Header and label metadata.
    pub meta: MessageMeta,
    /// Decoded plain text and ICS payload.
    pub body: MessageBody,
}

/// Live Gmail label definition fetched from `LabelAdmin::list_labels`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveLabel {
    /// Account-local opaque Gmail label ID (`Label_42`, `INBOX`, etc.).
    pub id: AccountLabelId,
    /// Canonical Gmail label name.
    pub name: LabelName,
    /// `true` for user-created labels; `false` for built-in system labels.
    pub is_user: bool,
    /// Optional configured palette color pair.
    pub color: Option<LabelColor>,
    /// Optional sidebar list visibility.
    pub label_list_visibility: Option<LabelListVisibility>,
    /// Optional message-row chip visibility.
    pub message_list_visibility: Option<MessageListVisibility>,
}

/// One message-level delta reported by `GmailRead::fetch_history`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryDelta {
    /// Changed Gmail message ID.
    pub message_id: MessageId,
    /// Labels added in this history record (empty if transport omits deltas).
    pub labels_added: Vec<AccountLabelId>,
    /// Labels removed in this history record (empty if transport omits deltas).
    pub labels_removed: Vec<AccountLabelId>,
    /// `true` when the message was permanently expunged (`messagesDeleted`).
    pub permanently_deleted: bool,
}

/// Result of one incremental `history.list` sync query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPage {
    /// Latest mailbox `historyId` reported by Gmail.
    pub latest_history_id: Option<u64>,
    /// Chronological message deltas since `startHistoryId`.
    pub deltas: Vec<HistoryDelta>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_account_ids_and_epochs() {
        let earlier = EpochSecs::from_secs(1_000);
        let later = EpochSecs::from_secs(1_090);
        assert_eq!(
            AccountId::parse("Personal-Main").unwrap().as_str(),
            "personal-main"
        );
        assert!(AccountId::parse("bad/id").is_err());
        assert_eq!(earlier.elapsed_until(later), Duration::from_secs(90));
        assert_eq!(later.elapsed_until(earlier), Duration::ZERO);
    }

    #[test]
    fn validates_email_addresses() {
        let address = EmailAddress::parse("Alice+Tag@Example.COM").unwrap();
        assert_eq!(address.as_str(), "alice+tag@example.com");
        assert!(EmailAddress::parse("no-at-sign").is_err());
        assert!(EmailAddress::parse("bad@localhost").is_err());
    }

    #[test]
    fn round_trips_all_18_calendar_notification_tokens() {
        let all = [
            CalendarNotificationToken::EventCreated,
            CalendarNotificationToken::EventCancelled,
            CalendarNotificationToken::TimeOrRecurrenceUpdated,
            CalendarNotificationToken::RoomAdded,
            CalendarNotificationToken::RoomRemoved,
            CalendarNotificationToken::LocationUpdated,
            CalendarNotificationToken::TitleUpdated,
            CalendarNotificationToken::DescriptionUpdated,
            CalendarNotificationToken::AttachmentAdded,
            CalendarNotificationToken::AttachmentRemoved,
            CalendarNotificationToken::ConferenceUpdated,
            CalendarNotificationToken::RsvpAccepted,
            CalendarNotificationToken::RsvpDeclined,
            CalendarNotificationToken::RsvpTentative,
            CalendarNotificationToken::RsvpWithNote,
            CalendarNotificationToken::RsvpProposeNewTime,
            CalendarNotificationToken::RoomAccepted,
            CalendarNotificationToken::RoomDeclined,
        ];
        let parsed: Vec<Option<CalendarNotificationToken>> = all
            .iter()
            .map(|token| CalendarNotificationToken::parse(token.as_gmail_token()))
            .collect();
        let expected: Vec<Option<CalendarNotificationToken>> =
            all.iter().copied().map(Some).collect();

        assert_eq!(all.len(), 18);
        assert_eq!(parsed, expected);
        assert_eq!(CalendarNotificationToken::parse("unknownToken"), None);
    }
}
