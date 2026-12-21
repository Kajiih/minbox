//! Pure host-location precedence for `~/`, XDG config/state paths, and profile roots.

omnicoach_arch::architecture_component!(Locate);

use std::env;
use std::path::{Path, PathBuf};

use crate::domain::DomainError;

/// Host environment snapshot used for pure, testable path discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    /// User home directory (`HOME`).
    pub home: PathBuf,
    /// Optional `XDG_CONFIG_HOME` override.
    pub xdg_config_home: Option<PathBuf>,
    /// Optional `XDG_STATE_HOME` override.
    pub xdg_state_home: Option<PathBuf>,
}

impl HostPaths {
    /// Captures host directories from standard process environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidConfig`] if `HOME` is unset or empty.
    pub fn from_env() -> Result<Self, DomainError> {
        let home = env::var_os("HOME")
            .filter(|val| !val.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                DomainError::InvalidConfig("HOME environment variable is unset or empty".to_owned())
            })?;
        let xdg_config_home = env::var_os("XDG_CONFIG_HOME")
            .filter(|val| !val.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute());
        let xdg_state_home = env::var_os("XDG_STATE_HOME")
            .filter(|val| !val.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute());
        Ok(Self {
            home,
            xdg_config_home,
            xdg_state_home,
        })
    }

    /// Expands a leading `~` or `~/` relative to [`Self::home`]; resolves relative paths against `base_dir`.
    #[must_use]
    pub fn resolve_path(&self, raw: &str, base_dir: Option<&Path>) -> PathBuf {
        if raw == "~" {
            return self.home.clone();
        }
        if let Some(rest) = raw.strip_prefix("~/") {
            return self.home.join(rest);
        }
        let path = PathBuf::from(raw);
        if path.is_absolute() {
            path
        } else if let Some(base) = base_dir {
            base.join(path)
        } else {
            path
        }
    }

    /// Returns the default config file path (`$XDG_CONFIG_HOME/minbox/config.toml` or `~/.config/minbox/config.toml`).
    #[must_use]
    pub fn default_config_path(&self) -> PathBuf {
        let base = self
            .xdg_config_home
            .clone()
            .unwrap_or_else(|| self.home.join(".config"));
        base.join("minbox").join("config.toml")
    }

    /// Resolves the effective profile state directory (`explicit` > `$XDG_STATE_HOME/minbox/<profile>` > `~/.local/state/minbox/<profile>`).
    #[must_use]
    pub fn resolve_state_dir(&self, profile_name: &str, explicit: Option<&Path>) -> PathBuf {
        if let Some(path) = explicit {
            if let Some(raw) = path.to_str() {
                return self.resolve_path(raw, None);
            }
            return path.to_path_buf();
        }
        let base = self
            .xdg_state_home
            .clone()
            .unwrap_or_else(|| self.home.join(".local").join("state"));
        base.join("minbox").join(profile_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_host() -> HostPaths {
        HostPaths {
            home: PathBuf::from("/home/alice"),
            xdg_config_home: Some(PathBuf::from("/custom/cfg")),
            xdg_state_home: None,
        }
    }

    #[test]
    fn resolves_tilde_and_relative_paths() {
        let host = sample_host();
        assert_eq!(
            host.resolve_path("~/.config/minbox/base.toml", None),
            PathBuf::from("/home/alice/.config/minbox/base.toml")
        );
        assert_eq!(
            host.resolve_path("shared/lists.toml", Some(Path::new("/repo/rules"))),
            PathBuf::from("/repo/rules/shared/lists.toml")
        );
    }

    #[test]
    fn resolves_xdg_config_and_state_precedence() {
        let host = sample_host();
        assert_eq!(
            host.default_config_path(),
            PathBuf::from("/custom/cfg/minbox/config.toml")
        );
        assert_eq!(
            host.resolve_state_dir("corp", None),
            PathBuf::from("/home/alice/.local/state/minbox/corp")
        );
        assert_eq!(
            host.resolve_state_dir("corp", Some(Path::new("~/state-corp"))),
            PathBuf::from("/home/alice/state-corp")
        );
    }
}
