//! Isolated external boundary adapters (`proc`, `gog`, `gmail_cli`, `resolver`, and test-only `fake`).

omnicoach_arch::architecture_component!(Adapter);

#[cfg(test)]
pub mod fake;
mod gmail_cli;
mod gog;
mod proc;
mod resolver;

use crate::domain::{
    AccountConfig, CancelToken, ExternalStateResolver, MailboxTransport, ResolverSpec,
    TransportError, TransportKind,
};

pub use self::gmail_cli::GmailCliTransport;
pub use self::gog::GogTransport;
pub use self::resolver::NdjsonResolver;

/// Instantiates the concrete [`MailboxTransport`] configured for a profile.
#[must_use]
pub fn build_transport(
    kind: &TransportKind,
    accounts: &[AccountConfig],
) -> Box<dyn MailboxTransport> {
    match kind {
        TransportKind::Gog {
            bin,
            disabled_commands,
        } => Box::new(GogTransport::new(
            bin.clone(),
            disabled_commands.clone(),
            accounts,
        )),
        TransportKind::GmailCli { bin, concurrency } => {
            Box::new(GmailCliTransport::new(bin.as_path(), *concurrency))
        }
    }
}

/// Spawns one persistent NDJSON v1 [`ExternalStateResolver`] from `spec`.
///
/// # Errors
///
/// Returns [`TransportError`] if process spawn or `hello` handshake fails.
pub fn spawn_resolver(
    spec: &ResolverSpec,
    cancel: &CancelToken,
) -> Result<Box<dyn ExternalStateResolver>, TransportError> {
    Ok(Box::new(NdjsonResolver::spawn(spec, cancel)?))
}
