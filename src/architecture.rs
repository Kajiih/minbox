//! Architectural component catalog and Directed Acyclic Graph (DAG) contract.
//!
//! Defines [`ArchitectureComponent`] and compile-time topological acyclicity assertions across
//! the declared catalog. `tests/architecture_conformance.rs` enforces root-declaration,
//! module-parity, and `src/lib.rs` visibility invariants, while intra-crate component edges and
//! external crate ownership document the structural contract checked via `omnicoach arch`.

architecture_component!(Architecture);

use std::fmt;

macro_rules! define_submodules {
    ($(
        $sub:ident => [ $( $sub_dep:ident ),* $(,)? ] $( (modules: { $($nested:tt)* }) )?
    ),* $(,)?) => {
        const _: () = {
            struct _SubmoduleOrder {
                $( $sub: usize, )*
            }
            let mut _index = 0usize;
            let _order = _SubmoduleOrder {
                $(
                    $sub: {
                        let current = _index;
                        _index += 1;
                        current
                    },
                )*
            };
            let _ = ( $( _order.$sub, )* );
            $(
                $(
                    assert!(
                        _order.$sub_dep < _order.$sub,
                        concat!(
                            "submodule `",
                            stringify!($sub),
                            "` cannot depend on sibling `",
                            stringify!($sub_dep),
                            "`: dependencies must be declared before their dependents in `modules: {{ ... }}` to guarantee acyclicity",
                        ),
                    );
                )*
                define_submodules!($( $($nested)* )?);
            )*
        };
    };
}

/// Defines `pub enum ArchitectureComponent` and compile-time `const` assertions requiring every
/// component and submodule dependency to be declared before its dependent.
macro_rules! define_architecture {
    ($(
        $(#[$meta:meta])*
        $node:ident => [ $( $dep:ident ),* $(,)? ]
            $( (owns_external: [ $( $ext:literal ),* $(,)? ]) )?
            $( (modules: { $($mods:tt)* }) )?
    ),* $(,)?) => {
        /// Architectural components representing bounded functional units across `minbox`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ArchitectureComponent {
            $(
                $(#[$meta])*
                $node,
            )*
        }

        impl ArchitectureComponent {
            const ALL: &'static [Self] = &[
                $( Self::$node, )*
            ];

            /// Returns every declared [`ArchitectureComponent`] in topological order.
            #[must_use]
            pub const fn all() -> &'static [Self] {
                Self::ALL
            }

            /// Returns the exact `PascalCase` identifier declared for this component.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$node => stringify!($node), )*
                }
            }
        }

        impl AsRef<str> for ArchitectureComponent {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Display for ArchitectureComponent {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        const _: () = {
            $(
                let _ = ( $( $( $ext, )* )? );
                $(
                    assert!(
                        (ArchitectureComponent::$dep as usize) < (ArchitectureComponent::$node as usize),
                        concat!(
                            "ArchitectureComponent::",
                            stringify!($node),
                            " cannot depend on ArchitectureComponent::",
                            stringify!($dep),
                            ": dependencies must be declared before their dependents in define_architecture! to guarantee acyclicity",
                        ),
                    );
                )*
                define_submodules!($( $($mods)* )?);
            )*
        };
    };
}

define_architecture! {
    /// Architectural component catalog and compile-time DAG assertions (`architecture`).
    Architecture => [],
    /// Pure, serialization-free, I/O-free domain values, invariants, and ports (`domain`).
    Domain => [] (owns_external: ["regex", "thiserror"]) (modules: {
        error    => [],
        cancel   => [error],
        pattern  => [error],
        vocab    => [error],
        message  => [error, vocab],
        mutation => [error, vocab, message],
        rule     => [error, vocab, message],
        config   => [error, pattern, vocab, message, rule],
        ports    => [cancel, vocab, message, mutation, rule, config],
    }),
    /// Pure host-location precedence for `~/`, XDG config/state paths, and profile roots (`locate`).
    Locate => [Domain],
    /// Boundary parsing, TOML overlay loading, ICS/MIME decoding, redaction, heartbeat, and NDJSON frames (`codec`).
    Codec => [Domain, Locate] (owns_external: [
        "base64", "jiff", "serde", "serde_json", "thiserror", "toml", "unicode_normalization",
    ]) (modules: {
        redact    => [],
        ics       => [],
        mime      => [redact, ics],
        config    => [],
        heartbeat => [],
        ndjson    => [],
    }),
    /// Pure Layer 1 filter compiler, canonical diff engine, and offline simulator (`compile`).
    Compile => [Domain] (modules: {
        simplify => [],
        split    => [simplify],
        diff     => [],
        simulate => [simplify, split],
    }),
    /// Pure Layer 2A deterministic stateful sweep planners (`sweep`).
    Sweep => [Domain] (modules: {
        calendar  => [],
        docs      => [],
        lifecycle => [],
        thread    => [],
        resolver  => [],
        compose   => [],
    }),
    /// Pure Layer 2B read-only weekly audit and deterministic rule proposer (`audit`).
    Audit => [Domain, Compile] (modules: {
        contact  => [],
        propose  => [contact],
        dead     => [],
        taxonomy => [],
    }),
    /// Capability-split, serde-free SQLite WAL store, confinement, lock, and ledger (`store`).
    Store => [Domain] (owns_external: ["jiff", "rusqlite", "rustix", "sha2", "thiserror"]) (modules: {
        confinement => [],
        lock        => [confinement],
        schema      => [],
        ledger      => [],
        history     => [],
        handle      => [confinement, lock, schema, ledger, history],
    }),
    /// Isolated external boundary adapters (`adapter` — siblings never import each other).
    Adapter => [Domain, Codec] (owns_external: ["serde", "serde_json", "thiserror"]) (modules: {
        proc      => [],
        gog       => [proc],
        gmail_cli => [proc],
        resolver  => [],
    }),
    /// Imperative orchestrator bridging Store, Adapters, Compile, Sweep, and Audit (`engine`).
    Engine => [Domain, Locate, Codec, Compile, Sweep, Audit, Store, Adapter] (modules: {
        tx          => [],
        sync        => [tx],
        curate      => [tx, sync],
        rules_apply => [],
        audit       => [],
    }),
    /// Plain-text and EPIPE-safe structured JSON reporting (`report`).
    Report => [Domain, Compile] (owns_external: ["jiff", "serde", "serde_json"]),
    /// Minimal 6-command CLI parser and exit-code dispatch (`cli`).
    Cli => [Domain, Locate, Codec, Compile, Engine, Report] (owns_external: ["clap"]),
    /// Thin binary executable entrypoint (`src/bin/minbox.rs`).
    Bin => [Cli] (owns_external: ["signal_hook"]),
}
