//! Leaf-extends-base TOML configuration overlay loader with DAG diamond deduplication.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use thiserror::Error;

use crate::domain::{
    AccountConfig, AccountId, AccountScope, AiPolicy, CalendarNotificationToken, CompiledPattern,
    DomainError, EmailAddress, FacetVocab, FilterAction, FilterAtom, FilterDelivery, FilterExpr,
    GmailCategory, ImportanceAction, LabelColor, LabelListVisibility, LabelName, LabelSpec,
    MessageListVisibility, ProfileConfig, ResolverSpec, RuleSpec, RuleTestCase, SizeComparison,
    SweepKind, SweepSettings, TransportKind,
};
use crate::locate::HostPaths;

const BUILTIN_DEFAULT_EXTENDS: &str = "builtin:default";
const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_GMAIL_CONCURRENCY: usize = 12;
const DEFAULT_RESOLVER_TIMEOUT: Duration = Duration::from_secs(60);
const SECONDS_PER_HOUR: u64 = 3_600;
const SECONDS_PER_DAY: u64 = 86_400;

/// Error raised while reading, parsing, merging, or lowering a profile configuration DAG.
#[derive(Debug, Error)]
pub enum CodecError {
    /// Failed to read or canonicalize a config file on disk.
    #[error("cannot load config `{path}`: {detail}")]
    Io {
        /// Path that failed to load.
        path: PathBuf,
        /// Underlying failure explanation.
        detail: String,
    },

    /// Failed to parse TOML syntax or schema.
    #[error("invalid TOML in `{path}`: {detail}")]
    Toml {
        /// Path containing invalid TOML.
        path: PathBuf,
        /// Parser error message.
        detail: String,
    },

    /// Cycle detected in `extends` graph.
    #[error("cycle detected in config `extends` graph involving `{path}`")]
    ExtendsCycle {
        /// Canonical path where the cycle closed.
        path: PathBuf,
    },

    /// Domain invariant failure when lowering merged raw config into [`ProfileConfig`].
    #[error(transparent)]
    Domain(#[from] DomainError),
}

/// Loads and validates a [`ProfileConfig`] starting from leaf config `root_path`.
///
/// Traverses `extends` left-to-right in topological DAG order, deduplicating shared ancestors
/// by canonical path, and applying leaf overrides on top of bases.
///
/// # Errors
///
/// Returns [`CodecError`] on I/O, TOML syntax, `extends` cycles, unknown list references, or
/// domain validation failures.
pub fn load_profile_config(
    root_path: &Path,
    host: &HostPaths,
) -> Result<ProfileConfig, CodecError> {
    let mut loader = OverlayLoader::new(host);
    loader.visit_file(root_path)?;
    loader.into_profile_config()
}

struct OverlayLoader<'a> {
    host: &'a HostPaths,
    visiting: BTreeSet<PathBuf>,
    visited: BTreeSet<PathBuf>,
    use_builtin_default: bool,
    layers: Vec<(PathBuf, RawConfigLayer)>,
}

impl<'a> OverlayLoader<'a> {
    const fn new(host: &'a HostPaths) -> Self {
        Self {
            host,
            visiting: BTreeSet::new(),
            visited: BTreeSet::new(),
            use_builtin_default: false,
            layers: Vec::new(),
        }
    }

    fn visit_file(&mut self, path: &Path) -> Result<(), CodecError> {
        let canonical = fs::canonicalize(path).map_err(|error| CodecError::Io {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
        if self.visited.contains(&canonical) {
            return Ok(());
        }
        if !self.visiting.insert(canonical.clone()) {
            return Err(CodecError::ExtendsCycle { path: canonical });
        }

        let raw_text = read_capped_config(&canonical)?;
        let parsed: RawConfigLayer =
            toml::from_str(&raw_text).map_err(|error| CodecError::Toml {
                path: canonical.clone(),
                detail: error.to_string(),
            })?;

        let parent_dir = canonical.parent();
        for extends_entry in &parsed.extends {
            if extends_entry == BUILTIN_DEFAULT_EXTENDS {
                self.use_builtin_default = true;
            } else {
                let resolved = self.host.resolve_path(extends_entry, parent_dir);
                self.visit_file(&resolved)?;
            }
        }

        self.visiting.remove(&canonical);
        self.visited.insert(canonical.clone());
        self.layers.push((canonical, parsed));
        Ok(())
    }

    fn into_profile_config(self) -> Result<ProfileConfig, CodecError> {
        let mut merged = MergedRaw::new(self.use_builtin_default);
        for (path, layer) in self.layers {
            merged.apply(path.parent(), layer, self.host)?;
        }
        merged.lower()
    }
}

fn read_capped_config(path: &Path) -> Result<String, CodecError> {
    let meta = fs::metadata(path).map_err(|error| CodecError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })?;
    if !meta.is_file() {
        return Err(CodecError::Io {
            path: path.to_path_buf(),
            detail: "config path is not a regular file".to_owned(),
        });
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES as u64 {
        return Err(CodecError::Io {
            path: path.to_path_buf(),
            detail: format!("config file exceeds {MAX_CONFIG_FILE_BYTES}-byte limit"),
        });
    }
    fs::read_to_string(path).map_err(|error| CodecError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })
}

struct MergedRaw {
    profile_name: Option<String>,
    state_dir: Option<PathBuf>,
    transport: Option<TransportKind>,
    ai_policy: AiPolicy,
    enable_direct_trash: bool,
    labels: BTreeMap<LabelName, LabelSpec>,
    lists: BTreeMap<String, Vec<String>>,
    accounts: Vec<RawAccount>,
    rules: Vec<RawRule>,
    tests: Vec<RawRuleTest>,
    sweeps: RawSweeps,
    resolvers: Vec<RawResolver>,
}

impl MergedRaw {
    fn new(use_builtin_default: bool) -> Self {
        let labels = if use_builtin_default {
            FacetVocab::builtin_default()
                .iter()
                .cloned()
                .map(|spec| (spec.name.clone(), spec))
                .collect()
        } else {
            BTreeMap::new()
        };
        Self {
            profile_name: None,
            state_dir: None,
            transport: None,
            ai_policy: AiPolicy::Off,
            enable_direct_trash: false,
            labels,
            lists: BTreeMap::new(),
            accounts: Vec::new(),
            rules: Vec::new(),
            tests: Vec::new(),
            sweeps: RawSweeps::default(),
            resolvers: Vec::new(),
        }
    }

    fn apply(
        &mut self,
        layer_dir: Option<&Path>,
        layer: RawConfigLayer,
        host: &HostPaths,
    ) -> Result<(), CodecError> {
        if let Some(name) = layer.profile_name {
            self.profile_name = Some(name);
        }
        if let Some(dir) = layer.state_dir {
            self.state_dir = Some(host.resolve_path(&dir, layer_dir));
        }
        if let Some(transport) = layer.transport {
            self.transport = Some(transport.lower(host, layer_dir)?);
        }
        if let Some(policy) = layer.ai_policy {
            self.ai_policy = policy.into_domain();
        }
        if let Some(flag) = layer.enable_direct_trash {
            self.enable_direct_trash = flag;
        }
        for (name, items) in layer.lists {
            self.lists.insert(name, items);
        }
        reject_same_layer_duplicates(&layer.labels, "label", |item| item.name.clone())?;
        for raw_label in layer.labels {
            merge_label(&mut self.labels, raw_label)?;
        }
        reject_same_layer_duplicates(&layer.accounts, "account", |item| {
            item.id.trim().to_ascii_lowercase()
        })?;
        reject_same_layer_duplicates(&layer.rules, "rule", |item| item.id.clone())?;
        reject_same_layer_duplicates(&layer.tests, "test", |item| item.name.clone())?;
        reject_same_layer_duplicates(&layer.resolvers, "resolver", |item| item.name.clone())?;
        merge_keyed_vec(&mut self.accounts, layer.accounts, |item| {
            item.id.trim().to_ascii_lowercase()
        });
        merge_removable_rules(&mut self.rules, layer.rules);
        merge_keyed_vec(&mut self.tests, layer.tests, |item| item.name.clone());
        self.sweeps.merge(layer.sweeps);
        merge_resolvers(&mut self.resolvers, layer.resolvers, host, layer_dir);
        Ok(())
    }

    fn lower(self) -> Result<ProfileConfig, CodecError> {
        let profile_name = self.profile_name.ok_or_else(|| {
            DomainError::InvalidConfig("missing required `profile_name`".to_owned())
        })?;
        let transport = self.transport.ok_or_else(|| {
            DomainError::InvalidConfig("missing required `[transport]`".to_owned())
        })?;
        let state_dir = self.state_dir;
        let vocab = FacetVocab::from_specs(self.labels.into_values())?;
        let accounts = self
            .accounts
            .into_iter()
            .map(RawAccount::lower)
            .collect::<Result<Vec<_>, _>>()?;
        let rules = self
            .rules
            .into_iter()
            .map(|raw| raw.lower(&self.lists))
            .collect::<Result<Vec<_>, _>>()?;
        let tests = self
            .tests
            .into_iter()
            .map(RawRuleTest::lower)
            .collect::<Result<Vec<_>, _>>()?;
        let sweeps = self.sweeps.lower()?;
        let resolvers = self
            .resolvers
            .into_iter()
            .map(RawResolver::lower)
            .collect::<Result<Vec<_>, _>>()?;

        let config = ProfileConfig {
            profile_name,
            state_dir,
            transport,
            ai_policy: self.ai_policy,
            enable_direct_trash: self.enable_direct_trash,
            accounts,
            vocab,
            rules,
            tests,
            sweeps,
            resolvers,
        };
        config.validate()?;
        Ok(config)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfigLayer {
    #[serde(default)]
    extends: Vec<String>,
    profile_name: Option<String>,
    state_dir: Option<String>,
    transport: Option<RawTransport>,
    ai_policy: Option<RawAiPolicy>,
    enable_direct_trash: Option<bool>,
    #[serde(default)]
    lists: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    labels: Vec<RawLabel>,
    #[serde(default)]
    accounts: Vec<RawAccount>,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    tests: Vec<RawRuleTest>,
    #[serde(default)]
    sweeps: RawSweeps,
    #[serde(default)]
    resolvers: Vec<RawResolver>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawAiPolicy {
    Off,
    SuggestOnly,
    AdditiveTopicOnly,
}

impl RawAiPolicy {
    const fn into_domain(self) -> AiPolicy {
        match self {
            Self::Off => AiPolicy::Off,
            Self::SuggestOnly => AiPolicy::SuggestOnly,
            Self::AdditiveTopicOnly => AiPolicy::AdditiveTopicOnly,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawTransport {
    Gog {
        bin: Option<String>,
        #[serde(default)]
        disabled_commands: Vec<String>,
    },
    GmailCli {
        bin: String,
        concurrency: Option<usize>,
    },
}

impl RawTransport {
    fn lower(
        self,
        host: &HostPaths,
        base_dir: Option<&Path>,
    ) -> Result<TransportKind, DomainError> {
        match self {
            Self::Gog {
                bin,
                disabled_commands,
            } => Ok(TransportKind::Gog {
                bin: bin
                    .as_deref()
                    .map(|raw| resolve_executable_path(host, raw, base_dir)),
                disabled_commands,
            }),
            Self::GmailCli { bin, concurrency } => {
                if bin.trim().is_empty() {
                    return Err(DomainError::InvalidConfig(
                        "transport.bin must not be empty for gmail_cli".to_owned(),
                    ));
                }
                let workers = concurrency.unwrap_or(DEFAULT_GMAIL_CONCURRENCY);
                if workers == 0 {
                    return Err(DomainError::InvalidConfig(
                        "transport.concurrency must be >= 1".to_owned(),
                    ));
                }
                Ok(TransportKind::GmailCli {
                    bin: resolve_executable_path(host, &bin, base_dir),
                    concurrency: workers,
                })
            }
        }
    }
}

fn resolve_executable_path(host: &HostPaths, raw: &str, base_dir: Option<&Path>) -> PathBuf {
    if raw.starts_with('~') || raw.contains('/') {
        host.resolve_path(raw, base_dir)
    } else {
        PathBuf::from(raw)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLabel {
    name: String,
    #[serde(default)]
    remove: bool,
    scope_note: Option<String>,
    color: Option<RawLabelColor>,
    label_list_visibility: Option<RawLabelListVisibility>,
    message_list_visibility: Option<RawMessageListVisibility>,
    implies: Option<Vec<String>>,
    renamed_from: Option<String>,
    lazy: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLabelColor {
    background: String,
    text: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawLabelListVisibility {
    Show,
    ShowIfUnread,
    Hide,
}

impl RawLabelListVisibility {
    const fn into_domain(self) -> LabelListVisibility {
        match self {
            Self::Show => LabelListVisibility::Show,
            Self::ShowIfUnread => LabelListVisibility::ShowIfUnread,
            Self::Hide => LabelListVisibility::Hide,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawMessageListVisibility {
    Show,
    Hide,
}

impl RawMessageListVisibility {
    const fn into_domain(self) -> MessageListVisibility {
        match self {
            Self::Show => MessageListVisibility::Show,
            Self::Hide => MessageListVisibility::Hide,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAccount {
    id: String,
    email: String,
    #[serde(default)]
    aliases: Vec<String>,
}

impl RawAccount {
    fn lower(self) -> Result<AccountConfig, DomainError> {
        let id = AccountId::parse(&self.id)?;
        let email = EmailAddress::parse(&self.email)?;
        let aliases = parse_emails(&self.aliases)?;
        Ok(AccountConfig { id, email, aliases })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    #[serde(default)]
    remove: bool,
    #[serde(default)]
    description: String,
    #[serde(default)]
    accounts: Vec<String>,
    #[serde(rename = "match")]
    matcher: Option<RawMatchExpr>,
    #[serde(default)]
    exclude_rules: Vec<String>,
    #[serde(default)]
    action: RawFilterAction,
    #[serde(default)]
    untestable_offline: bool,
}

impl RawRule {
    fn lower(self, lists: &BTreeMap<String, Vec<String>>) -> Result<RuleSpec, DomainError> {
        let accounts =
            if self.accounts.is_empty() || (self.accounts.len() == 1 && self.accounts[0] == "*") {
                AccountScope::All
            } else {
                AccountScope::Only(
                    self.accounts
                        .iter()
                        .map(|raw| AccountId::parse(raw))
                        .collect::<Result<Vec<_>, _>>()?,
                )
            };
        let matcher = self.matcher.ok_or_else(|| {
            DomainError::InvalidConfig(format!("rule `{}` is missing `[rules.match]`", self.id))
        })?;
        let expr = matcher.lower(lists, &self.id)?;
        let action = self.action.lower(&self.id)?;
        Ok(RuleSpec {
            id: self.id,
            description: self.description,
            accounts,
            expr,
            exclude_rules: self.exclude_rules,
            action,
            untestable_offline: self.untestable_offline,
        })
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "TOML action boundary exposes Gmail filter checkboxes before lowering to mutually exclusive domain enums"
)]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFilterAction {
    #[serde(default)]
    add_labels: Vec<String>,
    #[serde(default)]
    archive: bool,
    #[serde(default)]
    mark_read: bool,
    #[serde(default)]
    star: bool,
    #[serde(default)]
    never_spam: bool,
    #[serde(default)]
    never_important: bool,
    #[serde(default)]
    mark_important: bool,
    #[serde(default)]
    trash: bool,
    forward: Option<String>,
}

impl RawFilterAction {
    fn lower(self, rule_id: &str) -> Result<FilterAction, DomainError> {
        let delivery = match (self.archive, self.trash) {
            (true, true) => {
                return Err(DomainError::InvalidConfig(format!(
                    "rule `{rule_id}` cannot set both `archive = true` and `trash = true`"
                )));
            }
            (true, false) => FilterDelivery::Archive,
            (false, true) => FilterDelivery::Trash,
            (false, false) => FilterDelivery::KeepInInbox,
        };
        let importance = match (self.mark_important, self.never_important) {
            (true, true) => {
                return Err(DomainError::InvalidConfig(format!(
                    "rule `{rule_id}` cannot set both `mark_important = true` and `never_important = true`"
                )));
            }
            (true, false) => ImportanceAction::MarkImportant,
            (false, true) => ImportanceAction::NeverImportant,
            (false, false) => ImportanceAction::Unchanged,
        };
        let add_labels = self
            .add_labels
            .iter()
            .map(|raw| LabelName::parse(raw))
            .collect::<Result<Vec<_>, _>>()?;
        let forward = self
            .forward
            .as_deref()
            .map(EmailAddress::parse)
            .transpose()?;
        Ok(FilterAction {
            add_labels,
            delivery,
            importance,
            mark_read: self.mark_read,
            star: self.star,
            never_spam: self.never_spam,
            forward,
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatchExpr {
    from: Option<StringOrList>,
    #[serde(rename = "from_list")]
    from_group: Option<String>,
    to: Option<StringOrList>,
    #[serde(rename = "to_list")]
    to_group: Option<String>,
    cc: Option<StringOrList>,
    subject: Option<StringOrList>,
    list: Option<StringOrList>,
    list_ref: Option<String>,
    has: Option<StringOrList>,
    calendar: Option<StringOrList>,
    has_attachment: Option<bool>,
    exclude_chats: Option<bool>,
    larger_bytes: Option<u64>,
    smaller_bytes: Option<u64>,
    category: Option<StringOrList>,
    raw_query: Option<String>,
    and: Option<Vec<Self>>,
    or: Option<Vec<Self>>,
    not: Option<Box<Self>>,
}

impl RawMatchExpr {
    fn lower(
        self,
        lists: &BTreeMap<String, Vec<String>>,
        rule_id: &str,
    ) -> Result<FilterExpr, DomainError> {
        let mut terms = Vec::new();
        push_or_atoms(&mut terms, self.from, "from", rule_id, FilterAtom::From)?;
        push_list_ref(
            &mut terms,
            self.from_group.as_deref(),
            lists,
            rule_id,
            FilterAtom::From,
        )?;
        push_or_atoms(&mut terms, self.to, "to", rule_id, FilterAtom::To)?;
        push_list_ref(
            &mut terms,
            self.to_group.as_deref(),
            lists,
            rule_id,
            FilterAtom::To,
        )?;
        push_or_atoms(&mut terms, self.cc, "cc", rule_id, FilterAtom::Cc)?;
        push_or_atoms(
            &mut terms,
            self.subject,
            "subject",
            rule_id,
            FilterAtom::Subject,
        )?;
        push_or_atoms(&mut terms, self.list, "list", rule_id, FilterAtom::List)?;
        push_list_ref(
            &mut terms,
            self.list_ref.as_deref(),
            lists,
            rule_id,
            FilterAtom::List,
        )?;
        push_or_atoms(&mut terms, self.has, "has", rule_id, FilterAtom::HasWords)?;
        push_categories(&mut terms, self.category, rule_id)?;
        push_calendar_tokens(&mut terms, self.calendar, rule_id)?;
        push_scalar_atoms(
            &mut terms,
            rule_id,
            self.has_attachment,
            self.exclude_chats,
            self.larger_bytes,
            self.smaller_bytes,
            self.raw_query,
        )?;
        push_boolean_combinators(&mut terms, self.and, self.or, self.not, lists, rule_id)?;

        match terms.len() {
            0 => Err(DomainError::InvalidConfig(format!(
                "rule `{rule_id}` match expression is empty"
            ))),
            1 => Ok(terms.swap_remove(0)),
            _ => Ok(FilterExpr::And(terms)),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrList {
    One(String),
    Many(Vec<String>),
}

impl StringOrList {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(single) => vec![single],
            Self::Many(values) => values,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuleTest {
    name: String,
    account: Option<String>,
    from: Option<String>,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    subject: String,
    list_id: Option<String>,
    calendar_token: Option<String>,
    #[serde(default)]
    has_attachment: bool,
    category: Option<String>,
    size_bytes: Option<u64>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    expect_labels: Vec<String>,
    expect_archive: Option<bool>,
    expect_trash: Option<bool>,
    expect_mark_read: Option<bool>,
    expect_rules: Option<Vec<String>>,
}

impl RawRuleTest {
    fn lower(self) -> Result<RuleTestCase, DomainError> {
        let account = self.account.as_deref().map(AccountId::parse).transpose()?;
        let calendar_token = self
            .calendar_token
            .as_deref()
            .map(|raw| {
                CalendarNotificationToken::parse(raw).ok_or_else(|| {
                    DomainError::InvalidConfig(format!(
                        "test `{}` uses unknown calendar_token `{raw}`",
                        self.name
                    ))
                })
            })
            .transpose()?;
        let category = self
            .category
            .as_deref()
            .map(GmailCategory::parse)
            .transpose()?;
        let expect_labels = self
            .expect_labels
            .iter()
            .map(|raw| LabelName::parse(raw))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let expect_rules = self
            .expect_rules
            .map(|entries| entries.into_iter().collect::<BTreeSet<_>>());
        Ok(RuleTestCase {
            name: self.name,
            account,
            from: self.from,
            to: self.to,
            cc: self.cc,
            subject: self.subject,
            list_id: self.list_id,
            calendar_token,
            has_attachment: self.has_attachment,
            category,
            size_bytes: self.size_bytes,
            body: self.body,
            expect_labels,
            expect_archive: self.expect_archive,
            expect_trash: self.expect_trash,
            expect_mark_read: self.expect_mark_read,
            expect_rules,
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSweeps {
    calendar_dedup: Option<bool>,
    docs_resolved: Option<bool>,
    archive_read: Option<bool>,
    thread_continuity: Option<bool>,
    resolvers: Option<bool>,
    #[serde(rename = "archive_read_age_hours")]
    archive_read_age: Option<u64>,
    #[serde(rename = "window_days")]
    window: Option<u64>,
    doc_comment_senders: Option<Vec<String>>,
}

impl RawSweeps {
    fn merge(&mut self, overlay: Self) {
        if overlay.calendar_dedup.is_some() {
            self.calendar_dedup = overlay.calendar_dedup;
        }
        if overlay.docs_resolved.is_some() {
            self.docs_resolved = overlay.docs_resolved;
        }
        if overlay.archive_read.is_some() {
            self.archive_read = overlay.archive_read;
        }
        if overlay.thread_continuity.is_some() {
            self.thread_continuity = overlay.thread_continuity;
        }
        if overlay.resolvers.is_some() {
            self.resolvers = overlay.resolvers;
        }
        if overlay.archive_read_age.is_some() {
            self.archive_read_age = overlay.archive_read_age;
        }
        if overlay.window.is_some() {
            self.window = overlay.window;
        }
        if overlay.doc_comment_senders.is_some() {
            self.doc_comment_senders = overlay.doc_comment_senders;
        }
    }

    fn lower(self) -> Result<SweepSettings, DomainError> {
        let defaults = SweepSettings::default();
        let mut enabled = defaults.enabled;
        apply_sweep_toggle(&mut enabled, SweepKind::CalendarDedup, self.calendar_dedup);
        apply_sweep_toggle(&mut enabled, SweepKind::DocsResolved, self.docs_resolved);
        apply_sweep_toggle(&mut enabled, SweepKind::ArchiveRead, self.archive_read);
        apply_sweep_toggle(
            &mut enabled,
            SweepKind::ThreadContinuity,
            self.thread_continuity,
        );
        apply_sweep_toggle(&mut enabled, SweepKind::Resolvers, self.resolvers);

        let archive_read_age = self
            .archive_read_age
            .map_or(defaults.archive_read_age, |hours| {
                Duration::from_secs(hours.saturating_mul(SECONDS_PER_HOUR))
            });
        let window = self.window.map_or(defaults.window, |days| {
            Duration::from_secs(days.saturating_mul(SECONDS_PER_DAY))
        });
        let doc_comment_senders = parse_emails(&self.doc_comment_senders.unwrap_or_default())?;
        Ok(SweepSettings {
            enabled,
            archive_read_age,
            window,
            doc_comment_senders,
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResolver {
    name: String,
    #[serde(default)]
    remove: bool,
    argv: Option<Vec<String>>,
    query: Option<String>,
    id_pattern: Option<String>,
    comment_header_pattern: Option<String>,
    footer_markers: Option<Vec<String>>,
    muted_senders: Option<Vec<String>>,
    muted_subaddress_tokens: Option<Vec<String>>,
    self_senders: Option<Vec<String>>,
    security_senders: Option<Vec<String>>,
    security_alert_labels: Option<Vec<String>>,
    #[serde(rename = "timeout_secs")]
    timeout: Option<u64>,
}

impl RawResolver {
    fn resolve_argv_paths(&mut self, host: &HostPaths, base_dir: Option<&Path>) {
        if let Some(argv) = &mut self.argv
            && let Some(program) = argv.first_mut()
            && (program.starts_with('~') || program.contains('/'))
        {
            *program = host
                .resolve_path(program, base_dir)
                .to_string_lossy()
                .into_owned();
        }
    }

    fn merge(&mut self, overlay: Self) {
        if overlay.argv.is_some() {
            self.argv = overlay.argv;
        }
        if overlay.query.is_some() {
            self.query = overlay.query;
        }
        if overlay.id_pattern.is_some() {
            self.id_pattern = overlay.id_pattern;
        }
        if overlay.comment_header_pattern.is_some() {
            self.comment_header_pattern = overlay.comment_header_pattern;
        }
        if overlay.footer_markers.is_some() {
            self.footer_markers = overlay.footer_markers;
        }
        if overlay.muted_senders.is_some() {
            self.muted_senders = overlay.muted_senders;
        }
        if overlay.muted_subaddress_tokens.is_some() {
            self.muted_subaddress_tokens = overlay.muted_subaddress_tokens;
        }
        if overlay.self_senders.is_some() {
            self.self_senders = overlay.self_senders;
        }
        if overlay.security_senders.is_some() {
            self.security_senders = overlay.security_senders;
        }
        if overlay.security_alert_labels.is_some() {
            self.security_alert_labels = overlay.security_alert_labels;
        }
        if overlay.timeout.is_some() {
            self.timeout = overlay.timeout;
        }
    }

    fn lower(self) -> Result<ResolverSpec, DomainError> {
        if self.name.trim().is_empty() {
            return Err(DomainError::InvalidConfig(
                "resolver `name` must not be empty".to_owned(),
            ));
        }
        let argv = self.argv.unwrap_or_default();
        if argv.is_empty() {
            return Err(DomainError::InvalidConfig(format!(
                "resolver `{}` must declare a non-empty argv",
                self.name
            )));
        }
        let query = self.query.ok_or_else(|| {
            DomainError::InvalidConfig(format!(
                "resolver `{}` is missing required `query`",
                self.name
            ))
        })?;
        let id_pattern_raw = self.id_pattern.ok_or_else(|| {
            DomainError::InvalidConfig(format!(
                "resolver `{}` is missing required `id_pattern`",
                self.name
            ))
        })?;
        let timeout = match self.timeout {
            Some(0) => {
                return Err(DomainError::InvalidConfig(format!(
                    "resolver `{}` `timeout_secs` must be >= 1",
                    self.name
                )));
            }
            Some(value) => Duration::from_secs(value),
            None => DEFAULT_RESOLVER_TIMEOUT,
        };
        Ok(ResolverSpec {
            name: self.name,
            argv,
            query,
            id_pattern: CompiledPattern::new(&id_pattern_raw)?,
            comment_header_pattern: self
                .comment_header_pattern
                .as_deref()
                .map(CompiledPattern::new)
                .transpose()?,
            footer_markers: self.footer_markers.unwrap_or_default(),
            muted_senders: parse_emails(&self.muted_senders.unwrap_or_default())?,
            muted_subaddress_tokens: self.muted_subaddress_tokens.unwrap_or_default(),
            self_senders: parse_emails(&self.self_senders.unwrap_or_default())?,
            security_senders: parse_emails(&self.security_senders.unwrap_or_default())?,
            security_alert_labels: self
                .security_alert_labels
                .unwrap_or_default()
                .iter()
                .map(|raw| LabelName::parse(raw))
                .collect::<Result<Vec<_>, _>>()?,
            timeout,
        })
    }
}

fn merge_resolvers(
    target: &mut Vec<RawResolver>,
    incoming: Vec<RawResolver>,
    host: &HostPaths,
    layer_dir: Option<&Path>,
) {
    for mut item in incoming {
        item.resolve_argv_paths(host, layer_dir);
        if item.remove {
            target.retain(|existing| existing.name != item.name);
        } else if let Some(slot) = target
            .iter_mut()
            .find(|existing| existing.name == item.name)
        {
            slot.merge(item);
        } else {
            target.push(item);
        }
    }
}

fn reject_same_layer_duplicates<T>(
    items: &[T],
    kind: &str,
    key: fn(&T) -> String,
) -> Result<(), DomainError> {
    let mut seen = BTreeSet::new();
    for item in items {
        let item_key = key(item);
        if !seen.insert(item_key.clone()) {
            return Err(DomainError::InvalidConfig(format!(
                "duplicate {kind} id `{item_key}` within the same config file"
            )));
        }
    }
    Ok(())
}

fn merge_keyed_vec<T>(target: &mut Vec<T>, incoming: Vec<T>, key: fn(&T) -> String) {
    for item in incoming {
        let incoming_key = key(&item);
        if let Some(slot) = target
            .iter_mut()
            .find(|existing| key(existing) == incoming_key)
        {
            *slot = item;
        } else {
            target.push(item);
        }
    }
}

fn merge_removable_rules(target: &mut Vec<RawRule>, incoming: Vec<RawRule>) {
    for item in incoming {
        if item.remove {
            target.retain(|existing| existing.id != item.id);
        } else if let Some(slot) = target.iter_mut().find(|existing| existing.id == item.id) {
            *slot = item;
        } else {
            target.push(item);
        }
    }
}

fn merge_label(
    labels: &mut BTreeMap<LabelName, LabelSpec>,
    raw: RawLabel,
) -> Result<(), DomainError> {
    let name = LabelName::parse(&raw.name)?;
    if raw.remove {
        labels.remove(&name);
        return Ok(());
    }
    let existing = labels.get(&name).cloned();
    let scope_note = raw
        .scope_note
        .or_else(|| existing.as_ref().map(|spec| spec.scope_note.clone()))
        .unwrap_or_default();
    let color = match raw.color {
        Some(raw_color) => Some(LabelColor::new(&raw_color.background, &raw_color.text)?),
        None => existing.as_ref().and_then(|spec| spec.color.clone()),
    };
    let label_list_visibility = raw
        .label_list_visibility
        .map(RawLabelListVisibility::into_domain)
        .or_else(|| {
            existing
                .as_ref()
                .and_then(|spec| spec.label_list_visibility)
        });
    let message_list_visibility = raw
        .message_list_visibility
        .map(RawMessageListVisibility::into_domain)
        .or_else(|| {
            existing
                .as_ref()
                .and_then(|spec| spec.message_list_visibility)
        });
    let implies = match raw.implies {
        Some(entries) => entries
            .iter()
            .map(|entry| LabelName::parse(entry))
            .collect::<Result<Vec<_>, _>>()?,
        None => existing
            .as_ref()
            .map_or_default(|spec| spec.implies.clone()),
    };
    let renamed_from = match raw.renamed_from {
        Some(old) => Some(LabelName::parse(&old)?),
        None => existing.as_ref().and_then(|spec| spec.renamed_from.clone()),
    };
    let lazy = raw
        .lazy
        .or_else(|| existing.as_ref().map(|spec| spec.lazy))
        .unwrap_or(true);
    let spec = LabelSpec {
        name: name.clone(),
        scope_note,
        color,
        label_list_visibility,
        message_list_visibility,
        implies,
        renamed_from,
        lazy,
    };
    spec.validate()?;
    labels.insert(name, spec);
    Ok(())
}

fn push_or_atoms(
    out: &mut Vec<FilterExpr>,
    input: Option<StringOrList>,
    field: &str,
    rule_id: &str,
    ctor: fn(String) -> FilterAtom,
) -> Result<(), DomainError> {
    let Some(values) = input.map(StringOrList::into_vec) else {
        return Ok(());
    };
    if values.is_empty() {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` contains an empty `{field} = []` match list"
        )));
    }
    let atoms: Vec<FilterExpr> = values
        .into_iter()
        .map(|val| FilterExpr::Atom(ctor(val)))
        .collect();
    if atoms.len() == 1 {
        out.extend(atoms);
    } else {
        out.push(FilterExpr::Or(atoms));
    }
    Ok(())
}

fn push_categories(
    out: &mut Vec<FilterExpr>,
    input: Option<StringOrList>,
    rule_id: &str,
) -> Result<(), DomainError> {
    let Some(values) = input.map(StringOrList::into_vec) else {
        return Ok(());
    };
    if values.is_empty() {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` contains an empty `category = []` match list"
        )));
    }
    let mut atoms = Vec::with_capacity(values.len());
    for raw in values {
        let category = GmailCategory::parse(&raw)?;
        atoms.push(FilterExpr::Atom(FilterAtom::Category(category)));
    }
    if atoms.len() == 1 {
        out.extend(atoms);
    } else {
        out.push(FilterExpr::Or(atoms));
    }
    Ok(())
}

fn push_list_ref(
    out: &mut Vec<FilterExpr>,
    list_name: Option<&str>,
    lists: &BTreeMap<String, Vec<String>>,
    rule_id: &str,
    ctor: fn(String) -> FilterAtom,
) -> Result<(), DomainError> {
    let Some(name) = list_name else {
        return Ok(());
    };
    let entries = lists.get(name).ok_or_else(|| {
        DomainError::InvalidConfig(format!(
            "rule `{rule_id}` references unknown `[lists]` entry `{name}`"
        ))
    })?;
    if entries.is_empty() {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` references empty `[lists]` entry `{name}`"
        )));
    }
    let atoms: Vec<FilterExpr> = entries
        .iter()
        .cloned()
        .map(|val| FilterExpr::Atom(ctor(val)))
        .collect();
    if atoms.len() == 1 {
        out.extend(atoms);
    } else {
        out.push(FilterExpr::Or(atoms));
    }
    Ok(())
}

fn push_calendar_tokens(
    out: &mut Vec<FilterExpr>,
    input: Option<StringOrList>,
    rule_id: &str,
) -> Result<(), DomainError> {
    let Some(values) = input.map(StringOrList::into_vec) else {
        return Ok(());
    };
    if values.is_empty() {
        return Err(DomainError::InvalidConfig(format!(
            "rule `{rule_id}` contains an empty `calendar = []` match list"
        )));
    }
    let mut atoms = Vec::with_capacity(values.len());
    for raw in values {
        let token = CalendarNotificationToken::parse(&raw).ok_or_else(|| {
            DomainError::InvalidConfig(format!(
                "rule `{rule_id}` uses unknown Calendar notification token `{raw}`"
            ))
        })?;
        atoms.push(FilterExpr::Atom(FilterAtom::CalendarNotification(token)));
    }
    if atoms.len() == 1 {
        out.extend(atoms);
    } else {
        out.push(FilterExpr::Or(atoms));
    }
    Ok(())
}

fn push_scalar_atoms(
    out: &mut Vec<FilterExpr>,
    rule_id: &str,
    has_attachment: Option<bool>,
    exclude_chats: Option<bool>,
    larger_bytes: Option<u64>,
    smaller_bytes: Option<u64>,
    raw_query: Option<String>,
) -> Result<(), DomainError> {
    match has_attachment {
        Some(true) => out.push(FilterExpr::Atom(FilterAtom::HasAttachment)),
        Some(false) => out.push(FilterExpr::Not(Box::new(FilterExpr::Atom(
            FilterAtom::HasAttachment,
        )))),
        None => {}
    }
    match exclude_chats {
        Some(true) => out.push(FilterExpr::Atom(FilterAtom::ExcludeChats)),
        Some(false) => {
            return Err(DomainError::InvalidConfig(format!(
                "rule `{rule_id}` cannot set `exclude_chats = false`; omit the field instead"
            )));
        }
        None => {}
    }
    if let Some(bytes) = larger_bytes {
        out.push(FilterExpr::Atom(FilterAtom::Size {
            bytes,
            comparison: SizeComparison::Larger,
        }));
    }
    if let Some(bytes) = smaller_bytes {
        out.push(FilterExpr::Atom(FilterAtom::Size {
            bytes,
            comparison: SizeComparison::Smaller,
        }));
    }
    if let Some(raw) = raw_query {
        out.push(FilterExpr::Atom(FilterAtom::RawQuery(raw)));
    }
    Ok(())
}

fn push_boolean_combinators(
    out: &mut Vec<FilterExpr>,
    and: Option<Vec<RawMatchExpr>>,
    or: Option<Vec<RawMatchExpr>>,
    not: Option<Box<RawMatchExpr>>,
    lists: &BTreeMap<String, Vec<String>>,
    rule_id: &str,
) -> Result<(), DomainError> {
    if let Some(items) = and {
        if items.is_empty() {
            return Err(DomainError::InvalidConfig(format!(
                "rule `{rule_id}` contains an empty `and = []` combinator"
            )));
        }
        let lowered = items
            .into_iter()
            .map(|item| item.lower(lists, rule_id))
            .collect::<Result<Vec<_>, _>>()?;
        out.push(FilterExpr::And(lowered));
    }
    if let Some(items) = or {
        if items.is_empty() {
            return Err(DomainError::InvalidConfig(format!(
                "rule `{rule_id}` contains an empty `or = []` combinator"
            )));
        }
        let lowered = items
            .into_iter()
            .map(|item| item.lower(lists, rule_id))
            .collect::<Result<Vec<_>, _>>()?;
        out.push(FilterExpr::Or(lowered));
    }
    if let Some(inner) = not {
        out.push(FilterExpr::Not(Box::new(inner.lower(lists, rule_id)?)));
    }
    Ok(())
}

fn apply_sweep_toggle(enabled: &mut BTreeSet<SweepKind>, kind: SweepKind, setting: Option<bool>) {
    match setting {
        Some(true) => {
            enabled.insert(kind);
        }
        Some(false) => {
            enabled.remove(&kind);
        }
        None => {}
    }
}

fn parse_emails(raw_addresses: &[String]) -> Result<Vec<EmailAddress>, DomainError> {
    raw_addresses
        .iter()
        .map(|raw| EmailAddress::parse(raw))
        .collect()
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn test_host(home: &Path) -> HostPaths {
        HostPaths {
            home: home.to_path_buf(),
            xdg_config_home: None,
            xdg_state_home: None,
        }
    }

    #[test]
    fn leaf_extends_base_and_deduplicates_diamond_ancestors() {
        let dir = tempdir().unwrap();
        let common = dir.path().join("common.toml");
        let base_a = dir.path().join("base_a.toml");
        let base_b = dir.path().join("base_b.toml");
        let leaf = dir.path().join("leaf.toml");

        fs::write(
            &common,
            concat!(
                "extends = [\"builtin:default\"]\n",
                "enable_direct_trash = false\n",
                "[lists]\n",
                "news = [\"a@news.example\", \"b@news.example\"]\n",
            ),
        )
        .unwrap();
        fs::write(
            &base_a,
            concat!(
                "extends = [\"common.toml\"]\n",
                "enable_direct_trash = true\n",
                "[transport]\n",
                "kind = \"gog\"\n",
            ),
        )
        .unwrap();
        fs::write(
            &base_b,
            concat!(
                "extends = [\"common.toml\"]\n",
                "[[labels]]\n",
                "name = \"topic/platform\"\n",
                "scope_note = \"Platform umbrella\"\n",
                "[[labels]]\n",
                "name = \"topic/evals\"\n",
                "scope_note = \"Evaluation benchmarks\"\n",
                "implies = [\"topic/platform\"]\n",
            ),
        )
        .unwrap();
        fs::write(
            &leaf,
            concat!(
                "extends = [\"base_a.toml\", \"base_b.toml\"]\n",
                "profile_name = \"personal\"\n",
                "[[accounts]]\n",
                "id = \"main\"\n",
                "email = \"me@example.com\"\n",
                "[[rules]]\n",
                "id = \"news_archive\"\n",
                "[rules.match]\n",
                "from_list = \"news\"\n",
                "[rules.action]\n",
                "add_labels = [\"kind/newsletter\", \"@/fyi\"]\n",
                "archive = true\n",
            ),
        )
        .unwrap();

        let config = load_profile_config(&leaf, &test_host(dir.path())).unwrap();
        assert_eq!(config.profile_name, "personal");
        assert!(config.enable_direct_trash);
        assert!(
            config
                .vocab
                .contains(&LabelName::parse("topic/evals").unwrap())
        );
        assert_eq!(config.rules.len(), 1);
    }

    #[test]
    fn detects_extends_cycles() {
        let dir = tempdir().unwrap();
        let left_path = dir.path().join("left.toml");
        let right_path = dir.path().join("right.toml");
        fs::write(&left_path, "extends = [\"right.toml\"]\n").unwrap();
        fs::write(&right_path, "extends = [\"left.toml\"]\n").unwrap();

        let error = load_profile_config(&left_path, &test_host(dir.path())).unwrap_err();
        assert!(matches!(error, CodecError::ExtendsCycle { .. }));
    }

    #[test]
    fn resolver_overlay_merges_base_argv_with_leaf_policy() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path().join("base");
        let leaf_dir = dir.path().join("leaf");
        fs::create_dir_all(&base_dir).unwrap();
        fs::create_dir_all(&leaf_dir).unwrap();

        let base = base_dir.join("base.toml");
        let leaf = leaf_dir.join("leaf.toml");
        fs::write(
            &base,
            concat!(
                "extends = [\"builtin:default\"]\n",
                "[transport]\n",
                "kind = \"gog\"\n",
                "[[resolvers]]\n",
                "name = \"tracker\"\n",
                "argv = [\"bin/resolver-helper\"]\n",
            ),
        )
        .unwrap();
        fs::write(
            &leaf,
            format!(
                concat!(
                    "extends = [\"{}\"]\n",
                    "profile_name = \"overlay\"\n",
                    "[[accounts]]\n",
                    "id = \"main\"\n",
                    "email = \"me@example.com\"\n",
                    "[[resolvers]]\n",
                    "name = \"tracker\"\n",
                    "query = \"label:kind/alert\"\n",
                    "id_pattern = \"\\\\bIssue\\\\s+(\\\\d+)\\\\b\"\n",
                    "muted_subaddress_tokens = [\"mirror\"]\n",
                ),
                base.display()
            ),
        )
        .unwrap();

        let config = load_profile_config(&leaf, &test_host(dir.path())).unwrap();
        let canonical_base = fs::canonicalize(&base_dir).unwrap();
        assert_eq!(config.resolvers.len(), 1);
        assert_eq!(
            config.resolvers[0].argv,
            vec![
                canonical_base
                    .join("bin/resolver-helper")
                    .to_string_lossy()
                    .into_owned()
            ]
        );
        assert_eq!(config.resolvers[0].query, "label:kind/alert");
        assert_eq!(config.resolvers[0].muted_subaddress_tokens, vec!["mirror"]);
    }
}
