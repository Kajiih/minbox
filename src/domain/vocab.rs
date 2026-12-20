//! 4-facet taxonomy vocabulary, Gmail label names, and the 102-color official palette.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::error::DomainError;

/// Maximum Unicode scalar length for SKOS-style `scope_note` metadata on a label.
pub const MAX_SCOPE_NOTE_CHARS: usize = 120;

/// Built-in status label constants used across filters and sweeps.
pub const LABEL_STATUS_TODO: &str = "@/todo";
/// Status label for threads awaiting external reply or milestone.
pub const LABEL_STATUS_WAITING: &str = "@/waiting";
/// Status label for long-form items saved to read later.
pub const LABEL_STATUS_READ_LATER: &str = "@/read-later";
/// Status label for archived passive awareness mail.
pub const LABEL_STATUS_FYI: &str = "@/fyi";
/// Status label for resolved or superseded mail.
pub const LABEL_STATUS_DONE: &str = "@/done";
/// Transient status label for quarantined mail awaiting review.
pub const LABEL_STATUS_QUARANTINE: &str = "@/quarantine";

const PREFIX_STATUS: &str = "@/";
const PREFIX_KIND: &str = "kind/";
const PREFIX_CIRCLE: &str = "circle/";
const PREFIX_TOPIC: &str = "topic/";

const PALETTE_BLACK: &str = "#000000";
const PALETTE_WHITE: &str = "#ffffff";
const PALETTE_DARK_GRAY: &str = "#434343";
const PALETTE_LIGHT_GRAY: &str = "#efefef";
const PALETTE_BLUE_BG: &str = "#c9daf8";
const PALETTE_BLUE_FG: &str = "#0d3472";
const PALETTE_PURPLE_BG: &str = "#e4d7f5";
const PALETTE_PURPLE_FG: &str = "#3d188e";
const PALETTE_GREEN_BG: &str = "#b9e4d0";
const PALETTE_GREEN_FG: &str = "#0b4f30";

/// Gmail's official 102 allowed hex color values for `users.labels` `Color`
/// (`textColor` and `backgroundColor` share this exact set).
pub const GMAIL_ALLOWED_COLORS: [&str; 102] = [
    PALETTE_BLACK,
    PALETTE_DARK_GRAY,
    "#666666",
    "#999999",
    "#cccccc",
    PALETTE_LIGHT_GRAY,
    "#f3f3f3",
    PALETTE_WHITE,
    "#fb4c2f",
    "#ffad47",
    "#fad165",
    "#16a766",
    "#43d692",
    "#4a86e8",
    "#a479e2",
    "#f691b3",
    "#f6c5be",
    "#ffe6c7",
    "#fef1d1",
    PALETTE_GREEN_BG,
    "#c6f3de",
    PALETTE_BLUE_BG,
    PALETTE_PURPLE_BG,
    "#fcdee8",
    "#efa093",
    "#ffd6a2",
    "#fce8b3",
    "#89d3b2",
    "#a0eac9",
    "#a4c2f4",
    "#d0bcf1",
    "#fbc8d9",
    "#e66550",
    "#ffbc6b",
    "#fcda83",
    "#44b984",
    "#68dfa9",
    "#6d9eeb",
    "#b694e8",
    "#f7a7c0",
    "#cc3a21",
    "#eaa041",
    "#f2c960",
    "#149e60",
    "#3dc789",
    "#3c78d8",
    "#8e63ce",
    "#e07798",
    "#ac2b16",
    "#cf8933",
    "#d5ae49",
    "#0b804b",
    "#2a9c68",
    "#285bac",
    "#653e9b",
    "#b65775",
    "#822111",
    "#a46a21",
    "#aa8831",
    "#076239",
    "#1a764d",
    "#1c4587",
    "#41236d",
    "#83334c",
    "#464646",
    "#e7e7e7",
    PALETTE_BLUE_FG,
    "#b6cff5",
    "#0d3b44",
    "#98d7e4",
    PALETTE_PURPLE_FG,
    "#e3d7ff",
    "#711a36",
    "#fbd3e0",
    "#8a1c0a",
    "#f2b2a8",
    "#7a2e0b",
    "#ffc8af",
    "#7a4706",
    "#ffdeb5",
    "#594c05",
    "#fbe983",
    "#684e07",
    "#fdedc1",
    PALETTE_GREEN_FG,
    "#b3efd3",
    "#04502e",
    "#a2dcc1",
    "#c2c2c2",
    "#4986e7",
    "#2da2bb",
    "#b99aff",
    "#994a64",
    "#f691b2",
    "#ff7537",
    "#ffad46",
    "#662e37",
    "#ebdbde",
    "#cca6ac",
    "#094228",
    "#42d692",
    "#16a765",
];

const SYSTEM_LABELS: [&str; 13] = [
    "INBOX",
    "UNREAD",
    "STARRED",
    "IMPORTANT",
    "SENT",
    "DRAFT",
    "TRASH",
    "SPAM",
    "CATEGORY_PERSONAL",
    "CATEGORY_SOCIAL",
    "CATEGORY_PROMOTIONS",
    "CATEGORY_UPDATES",
    "CATEGORY_FORUMS",
];

/// The four orthogonal facets of the unified email taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Facet {
    /// `@/` lifecycle status (single-valued invariant).
    Status,
    /// `kind/` document or notification form.
    Kind,
    /// `circle/` organizational or social collective.
    Circle,
    /// `topic/` subject matter.
    Topic,
}

/// Non-status organizational/topical facets eligible for thread-continuity propagation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonStatusFacet {
    /// `circle/` organizational or social collective.
    Circle,
    /// `topic/` subject matter.
    Topic,
}

/// Statically distinct account-local Gmail label identifier (e.g., `Label_42` or `INBOX`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountLabelId(String);

impl AccountLabelId {
    /// Wraps a non-empty account-local Gmail label ID.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidLabelName`] if `raw` is empty or contains whitespace.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.is_empty()
            || raw
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(DomainError::InvalidLabelName {
                name: raw.to_owned(),
                reason: "account label id must be non-empty without whitespace or control chars"
                    .to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the raw Gmail label ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountLabelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated canonical Gmail label name (distinct from [`AccountLabelId`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LabelName(String);

impl LabelName {
    /// Validates and wraps a Gmail label name.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidLabelName`] if `raw` is empty, has leading/trailing
    /// whitespace or slashes, contains empty path segments (`//`), or contains control characters.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.is_empty() {
            return Err(DomainError::InvalidLabelName {
                name: raw.to_owned(),
                reason: "label name must not be empty".to_owned(),
            });
        }
        if raw.trim() != raw {
            return Err(DomainError::InvalidLabelName {
                name: raw.to_owned(),
                reason: "label name must not have leading or trailing whitespace".to_owned(),
            });
        }
        if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") {
            return Err(DomainError::InvalidLabelName {
                name: raw.to_owned(),
                reason: "label name must not have empty path segments".to_owned(),
            });
        }
        if raw.chars().any(char::is_control) {
            return Err(DomainError::InvalidLabelName {
                name: raw.to_owned(),
                reason: "label name must not contain control characters".to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the raw canonical label name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this is a built-in Gmail system label (`INBOX`, `TRASH`, `CATEGORY_*`, etc.).
    #[must_use]
    pub fn is_system(&self) -> bool {
        SYSTEM_LABELS
            .iter()
            .any(|system| self.0.eq_ignore_ascii_case(system))
    }

    /// Returns the owning taxonomy [`Facet`], or `None` for system/unfaceted labels.
    #[must_use]
    pub fn facet(&self) -> Option<Facet> {
        if self.0.starts_with(PREFIX_STATUS) {
            Some(Facet::Status)
        } else if self.0.starts_with(PREFIX_KIND) {
            Some(Facet::Kind)
        } else if self.0.starts_with(PREFIX_CIRCLE) {
            Some(Facet::Circle)
        } else if self.0.starts_with(PREFIX_TOPIC) {
            Some(Facet::Topic)
        } else {
            None
        }
    }

    /// Returns `Some(NonStatusFacet)` for `circle/` and `topic/` labels only.
    #[must_use]
    pub fn non_status_facet(&self) -> Option<NonStatusFacet> {
        match self.facet() {
            Some(Facet::Circle) => Some(NonStatusFacet::Circle),
            Some(Facet::Topic) => Some(NonStatusFacet::Topic),
            _ => None,
        }
    }

    /// Returns `true` if this label belongs to the single-valued `@/` status facet.
    #[must_use]
    pub fn is_status(&self) -> bool {
        self.facet() == Some(Facet::Status)
    }

    /// Returns `true` for `TRASH` or `SPAM`.
    #[must_use]
    pub fn is_trash_or_spam(&self) -> bool {
        self.0.eq_ignore_ascii_case("TRASH") || self.0.eq_ignore_ascii_case("SPAM")
    }

    /// Formats this label as a Gmail search `label:` term, quoting when whitespace or operator
    /// characters are present.
    #[must_use]
    pub fn as_gmail_query_term(&self) -> String {
        let raw = self.0.as_str();
        let needs_quotes = raw.chars().any(char::is_whitespace)
            || raw.contains(['(', ')', '{', '}', '"', '\\', ':']);
        if needs_quotes {
            let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
            format!("label:\"{escaped}\"")
        } else {
            format!("label:{raw}")
        }
    }

    /// Returns the direct parent label path (`a/b/c` -> `Some("a/b")`), or `None` for top-level.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.0
            .rsplit_once('/')
            .map(|(head, _)| Self(head.to_owned()))
    }

    /// Returns all ancestor label paths ordered parents-first (`a/b/c` -> `["a", "a/b"]`).
    #[must_use]
    pub fn ancestors(&self) -> Vec<Self> {
        let mut chain = Vec::new();
        let mut current = self.parent();
        while let Some(parent) = current {
            let next = parent.parent();
            chain.push(parent);
            current = next;
        }
        chain.reverse();
        chain
    }

    /// Returns nesting depth (`0` for top-level, `1` for `a/b`, etc.).
    #[must_use]
    pub fn depth(&self) -> usize {
        self.0.bytes().filter(|&byte| byte == b'/').count()
    }
}

impl fmt::Display for LabelName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Gmail label color pair checked against [`GMAIL_ALLOWED_COLORS`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LabelColor {
    background: String,
    text: String,
}

impl LabelColor {
    /// Validates `background` and `text` hex colors against Gmail's 102-color palette.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidColor`] if either color is outside Gmail's allowed palette.
    pub fn new(background: &str, text: &str) -> Result<Self, DomainError> {
        let background_hex = background.to_ascii_lowercase();
        let text_hex = text.to_ascii_lowercase();
        if !GMAIL_ALLOWED_COLORS.contains(&background_hex.as_str()) {
            return Err(DomainError::InvalidColor {
                hex: background.to_owned(),
            });
        }
        if !GMAIL_ALLOWED_COLORS.contains(&text_hex.as_str()) {
            return Err(DomainError::InvalidColor {
                hex: text.to_owned(),
            });
        }
        Ok(Self {
            background: background_hex,
            text: text_hex,
        })
    }

    /// Returns the lowercase `#rrggbb` background hex color.
    #[must_use]
    pub fn background(&self) -> &str {
        &self.background
    }

    /// Returns the lowercase `#rrggbb` text hex color.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Gmail sidebar label visibility (`labelListVisibility`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LabelListVisibility {
    /// Always show in the label list (`labelShow`).
    Show,
    /// Show only when unread messages exist (`labelShowIfUnread`).
    ShowIfUnread,
    /// Hide in the label list (`labelHide`).
    Hide,
}

impl LabelListVisibility {
    /// Returns the canonical Gmail API / CLI wire string.
    #[must_use]
    pub const fn as_gmail_str(self) -> &'static str {
        match self {
            Self::Show => "labelShow",
            Self::ShowIfUnread => "labelShowIfUnread",
            Self::Hide => "labelHide",
        }
    }

    /// Parses a Gmail API / CLI wire string into [`LabelListVisibility`].
    #[must_use]
    pub fn parse_gmail(raw: &str) -> Option<Self> {
        match raw {
            "labelShow" => Some(Self::Show),
            "labelShowIfUnread" => Some(Self::ShowIfUnread),
            "labelHide" => Some(Self::Hide),
            _ => None,
        }
    }
}

/// Gmail message-row label chip visibility (`messageListVisibility`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageListVisibility {
    /// Show chip in message lists (`show`).
    Show,
    /// Hide chip in message lists (`hide`).
    Hide,
}

impl MessageListVisibility {
    /// Returns the canonical Gmail API / CLI wire string.
    #[must_use]
    pub const fn as_gmail_str(self) -> &'static str {
        match self {
            Self::Show => "show",
            Self::Hide => "hide",
        }
    }

    /// Parses a Gmail API / CLI wire string into [`MessageListVisibility`].
    #[must_use]
    pub fn parse_gmail(raw: &str) -> Option<Self> {
        match raw {
            "show" => Some(Self::Show),
            "hide" => Some(Self::Hide),
            _ => None,
        }
    }
}

/// Declarative specification of one managed taxonomy label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelSpec {
    /// Canonical label name.
    pub name: LabelName,
    /// Short SKOS-style scope note (`<= 120` Unicode scalar chars).
    pub scope_note: String,
    /// Optional Gmail palette color pair.
    pub color: Option<LabelColor>,
    /// Optional sidebar list visibility.
    pub label_list_visibility: Option<LabelListVisibility>,
    /// Optional message-row chip visibility.
    pub message_list_visibility: Option<MessageListVisibility>,
    /// Parent/broader labels implied by this label for saved-search expansion.
    pub implies: Vec<LabelName>,
    /// Optional prior label name for in-place rename during `rules apply`.
    pub renamed_from: Option<LabelName>,
    /// Whether this label is created lazily only when first applied.
    pub lazy: bool,
}

impl LabelSpec {
    /// Validates the label specification's local invariants (`scope_note` length, non-system).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::ScopeNoteTooLong`] or [`DomainError::InvalidVocab`] on violation.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.name.is_system() {
            return Err(DomainError::InvalidVocab(format!(
                "system label `{}` cannot be declared as a user taxonomy label",
                self.name
            )));
        }
        let len = self.scope_note.chars().count();
        if len > MAX_SCOPE_NOTE_CHARS {
            return Err(DomainError::ScopeNoteTooLong {
                label: self.name.as_str().to_owned(),
                len,
                limit: MAX_SCOPE_NOTE_CHARS,
            });
        }
        if let Some(old) = &self.renamed_from {
            if old.is_system() {
                return Err(DomainError::InvalidVocab(format!(
                    "label `{}` cannot set renamed_from to system label `{old}`",
                    self.name
                )));
            }
            if old == &self.name {
                return Err(DomainError::InvalidVocab(format!(
                    "label `{}` cannot set renamed_from to itself",
                    self.name
                )));
            }
        }
        Ok(())
    }
}

/// Validated runtime 4-facet taxonomy vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FacetVocab {
    labels: BTreeMap<LabelName, LabelSpec>,
}

impl FacetVocab {
    /// Builds and validates a [`FacetVocab`], rejecting broken `implies` edges and rename cycles.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if any label spec is invalid, references an unknown `implies`
    /// target, or forms an `implies` or `renamed_from` cycle/collision.
    pub fn from_specs(specs: impl IntoIterator<Item = LabelSpec>) -> Result<Self, DomainError> {
        let mut labels = BTreeMap::new();
        for spec in specs {
            spec.validate()?;
            if labels.contains_key(&spec.name) {
                return Err(DomainError::InvalidVocab(format!(
                    "duplicate label specification `{}`",
                    spec.name
                )));
            }
            labels.insert(spec.name.clone(), spec);
        }
        let vocab = Self { labels };
        vocab.validate_graph()?;
        Ok(vocab)
    }

    /// Returns the Layer 0 built-in 4-facet shared taxonomy defaults.
    #[must_use]
    pub fn builtin_default() -> Self {
        let mut labels = BTreeMap::new();
        for entry in BUILTIN_LABELS {
            let label = LabelName(entry.name.to_owned());
            labels.insert(
                label.clone(),
                LabelSpec {
                    name: label,
                    scope_note: entry.scope_note.to_owned(),
                    color: Some(LabelColor {
                        background: entry.background.to_owned(),
                        text: entry.text.to_owned(),
                    }),
                    label_list_visibility: Some(entry.list_visibility),
                    message_list_visibility: Some(MessageListVisibility::Show),
                    implies: Vec::new(),
                    renamed_from: None,
                    lazy: entry.lazy,
                },
            );
        }
        Self { labels }
    }

    /// Returns `true` if `label` is declared in this vocabulary.
    #[must_use]
    pub fn contains(&self, label: &LabelName) -> bool {
        self.labels.contains_key(label)
    }

    /// Iterates over all declared [`LabelSpec`]s in canonical name order.
    pub fn iter(&self) -> impl Iterator<Item = &LabelSpec> {
        self.labels.values()
    }

    /// Returns the [`LabelSpec`] for `label`, if declared.
    #[must_use]
    pub fn get(&self, label: &LabelName) -> Option<&LabelSpec> {
        self.labels.get(label)
    }

    /// Returns all labels that match or transitively imply `target` (including `target` itself),
    /// sorted deterministically for Gmail saved-search expansion.
    #[must_use]
    pub fn expand_implied_by(&self, target: &LabelName) -> Vec<LabelName> {
        let mut reverse: BTreeMap<&LabelName, Vec<&LabelName>> = BTreeMap::new();
        for spec in self.labels.values() {
            for parent in &spec.implies {
                reverse.entry(parent).or_default().push(&spec.name);
            }
        }
        let mut result = BTreeSet::new();
        let mut stack = vec![target];
        while let Some(current) = stack.pop() {
            if !result.insert(current.clone()) {
                continue;
            }
            if let Some(children) = reverse.get(current) {
                stack.extend(children.iter().copied());
            }
        }
        result.into_iter().collect()
    }

    /// Renders a Gmail OR query covering `target` and every label that transitively implies it.
    #[must_use]
    pub fn implied_query(&self, target: &LabelName) -> String {
        let expanded = self.expand_implied_by(target);
        let terms: Vec<String> = expanded
            .into_iter()
            .map(|label| label.as_gmail_query_term())
            .collect();
        if terms.len() == 1 {
            terms.into_iter().next().unwrap_or_default()
        } else {
            format!("({})", terms.join(" OR "))
        }
    }

    fn validate_graph(&self) -> Result<(), DomainError> {
        for spec in self.labels.values() {
            for target in &spec.implies {
                if !self.labels.contains_key(target) {
                    return Err(DomainError::InvalidVocab(format!(
                        "label `{}` implies undeclared label `{target}`",
                        spec.name
                    )));
                }
            }
        }
        let mut state: BTreeMap<&LabelName, u8> = BTreeMap::new();
        for name in self.labels.keys() {
            self.check_implies_cycle(name, &mut state)?;
        }

        let mut seen_sources = BTreeSet::new();
        for spec in self.labels.values() {
            if let Some(old) = &spec.renamed_from {
                if !seen_sources.insert(old) {
                    return Err(DomainError::InvalidVocab(format!(
                        "multiple labels declare `renamed_from = \"{old}\"`"
                    )));
                }
                if self.labels.contains_key(old) {
                    return Err(DomainError::InvalidVocab(format!(
                        "label `{}` declares `renamed_from = \"{old}\"`, which is still declared as an active label",
                        spec.name
                    )));
                }
            }
        }
        Ok(())
    }

    fn check_implies_cycle<'a>(
        &'a self,
        node: &'a LabelName,
        state: &mut BTreeMap<&'a LabelName, u8>,
    ) -> Result<(), DomainError> {
        match state.get(node).copied() {
            Some(2) => return Ok(()),
            Some(1) => {
                return Err(DomainError::InvalidVocab(format!(
                    "cycle detected in `implies` graph involving `{node}`"
                )));
            }
            _ => {}
        }
        state.insert(node, 1);
        if let Some(spec) = self.labels.get(node) {
            for next in &spec.implies {
                self.check_implies_cycle(next, state)?;
            }
        }
        state.insert(node, 2);
        Ok(())
    }
}

struct BuiltinLabelDef {
    name: &'static str,
    scope_note: &'static str,
    background: &'static str,
    text: &'static str,
    list_visibility: LabelListVisibility,
    lazy: bool,
}

const BUILTIN_LABELS: &[BuiltinLabelDef] = &[
    BuiltinLabelDef {
        name: "@/todo",
        scope_note: "Action required by me",
        background: "#fb4c2f",
        text: PALETTE_WHITE,
        list_visibility: LabelListVisibility::Show,
        lazy: false,
    },
    BuiltinLabelDef {
        name: "@/waiting",
        scope_note: "Waiting on someone else or an external milestone",
        background: "#ffad47",
        text: PALETTE_BLACK,
        list_visibility: LabelListVisibility::Show,
        lazy: false,
    },
    BuiltinLabelDef {
        name: "@/read-later",
        scope_note: "Long-form items saved to read when free",
        background: "#4a86e8",
        text: PALETTE_WHITE,
        list_visibility: LabelListVisibility::Show,
        lazy: false,
    },
    BuiltinLabelDef {
        name: "@/fyi",
        scope_note: "Passive awareness archived out of INBOX",
        background: "#cccccc",
        text: PALETTE_BLACK,
        list_visibility: LabelListVisibility::ShowIfUnread,
        lazy: false,
    },
    BuiltinLabelDef {
        name: "@/done",
        scope_note: "Resolved or superseded mail archived out of INBOX",
        background: "#16a766",
        text: PALETTE_WHITE,
        list_visibility: LabelListVisibility::Hide,
        lazy: false,
    },
    BuiltinLabelDef {
        name: "@/quarantine",
        scope_note: "Transient quarantine awaiting human review",
        background: "#fad165",
        text: PALETTE_BLACK,
        list_visibility: LabelListVisibility::ShowIfUnread,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "kind/alert",
        scope_note: "Security, outage, or high-severity automated alert",
        background: "#cc3a21",
        text: PALETTE_WHITE,
        list_visibility: LabelListVisibility::ShowIfUnread,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "kind/calendar",
        scope_note: "Calendar invitations, updates, cancellations, and RSVPs",
        background: PALETTE_BLUE_BG,
        text: PALETTE_BLUE_FG,
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "kind/doc",
        scope_note: "Document shares, comments, and collaborative edit notices",
        background: PALETTE_BLUE_BG,
        text: PALETTE_BLUE_FG,
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "kind/meeting-note",
        scope_note: "Meeting notes, agendas, and automated recaps",
        background: PALETTE_PURPLE_BG,
        text: PALETTE_PURPLE_FG,
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "kind/newsletter",
        scope_note: "Recurring editorial newsletters and digests",
        background: "#fef1d1",
        text: "#684e07",
        list_visibility: LabelListVisibility::ShowIfUnread,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "kind/promo",
        scope_note: "Marketing promotions, coupons, and commercial announcements",
        background: PALETTE_LIGHT_GRAY,
        text: "#666666",
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "kind/receipt",
        scope_note: "Invoices, order confirmations, and payment receipts",
        background: PALETTE_GREEN_BG,
        text: PALETTE_GREEN_FG,
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "kind/notification",
        scope_note: "Generic automated service or account notification",
        background: PALETTE_LIGHT_GRAY,
        text: PALETTE_DARK_GRAY,
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "topic/finance",
        scope_note: "Banking, taxes, payroll, investments, and billing",
        background: PALETTE_GREEN_BG,
        text: PALETTE_GREEN_FG,
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "topic/shopping",
        scope_note: "E-commerce orders, shipments, warranties, and returns",
        background: "#ffe6c7",
        text: "#7a4706",
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "topic/travel",
        scope_note: "Flights, hotels, transit tickets, and trip itineraries",
        background: "#98d7e4",
        text: "#0d3b44",
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "topic/admin",
        scope_note: "Housing, government, healthcare, legal, and utilities",
        background: "#e7e7e7",
        text: PALETTE_DARK_GRAY,
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "topic/career",
        scope_note: "Recruiting, performance reviews, interviews, and mentorship",
        background: PALETTE_PURPLE_BG,
        text: PALETTE_PURPLE_FG,
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "topic/security",
        scope_note: "Account security, 2FA, login alerts, and vulnerability notices",
        background: "#f6c5be",
        text: "#8a1c0a",
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "topic/dev",
        scope_note: "Software engineering, CI, code reviews, and developer tooling",
        background: PALETTE_BLUE_BG,
        text: PALETTE_BLUE_FG,
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
    BuiltinLabelDef {
        name: "topic/hobby",
        scope_note: "Personal interests, clubs, gaming, and side projects",
        background: "#fcdee8",
        text: "#711a36",
        list_visibility: LabelListVisibility::Hide,
        lazy: true,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_default_satisfies_all_invariants() {
        let vocab = FacetVocab::builtin_default();
        let specs: Vec<LabelSpec> = vocab.iter().cloned().collect();
        let validated = FacetVocab::from_specs(specs);
        let all_colors_valid = vocab.iter().all(|spec| {
            spec.color
                .as_ref()
                .is_none_or(|color| LabelColor::new(&color.background, &color.text).is_ok())
        });

        assert!(validated.is_ok());
        assert!(all_colors_valid);
        assert_eq!(GMAIL_ALLOWED_COLORS.len(), 102);
    }

    #[test]
    fn validates_gmail_palette_colors() {
        assert!(LabelColor::new("#123456", PALETTE_WHITE).is_err());
        assert!(LabelColor::new("#fb4c2f", PALETTE_WHITE).is_ok());
    }

    #[test]
    fn rejects_implies_cycles() {
        let first_label = LabelName::parse("topic/first").unwrap();
        let second_label = LabelName::parse("topic/second").unwrap();
        let result = FacetVocab::from_specs([
            LabelSpec {
                name: first_label.clone(),
                scope_note: "First".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![second_label.clone()],
                renamed_from: None,
                lazy: true,
            },
            LabelSpec {
                name: second_label,
                scope_note: "Second".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![first_label],
                renamed_from: None,
                lazy: true,
            },
        ]);
        assert!(matches!(result, Err(DomainError::InvalidVocab(_))));
    }

    #[test]
    fn expands_transitive_implies_queries_deterministically() {
        let platform = LabelName::parse("topic/platform").unwrap();
        let backend = LabelName::parse("topic/backend").unwrap();
        let evals = LabelName::parse("topic/evals").unwrap();
        let vocab = FacetVocab::from_specs([
            LabelSpec {
                name: platform.clone(),
                scope_note: "Platform umbrella".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![],
                renamed_from: None,
                lazy: true,
            },
            LabelSpec {
                name: backend.clone(),
                scope_note: "Backend services".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![platform.clone()],
                renamed_from: None,
                lazy: true,
            },
            LabelSpec {
                name: evals,
                scope_note: "Evals".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![backend],
                renamed_from: None,
                lazy: true,
            },
        ])
        .unwrap();

        assert_eq!(
            vocab.implied_query(&platform),
            "(label:topic/backend OR label:topic/evals OR label:topic/platform)"
        );
    }
}
