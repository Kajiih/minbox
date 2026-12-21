//! Architectural component catalog and Directed Acyclic Graph (DAG) contract.
//!
//! Defines [`ArchitectureComponent`] and compile-time topological acyclicity assertions via
//! [`omnicoach_arch::define_architecture!`]. Intra-crate component edges, module completeness, and
//! external crate ownership are enforced by `omnicoach arch`, while
//! `tests/architecture_conformance.rs` verifies `src/lib.rs` visibility and `crates/minbox-py`
//! isolation.

omnicoach_arch::architecture_component!(Architecture);

omnicoach_arch::define_architecture! {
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
