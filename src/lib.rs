//! Deterministic-first Gmail filter compiler, stateful curator, and taxonomy auditor.
//!
//! `minbox` is distributed as a CLI executable and does **not** expose a public Rust
//! library API. The `#[doc(hidden)]` modules below exist solely to support
//! `src/bin/minbox.rs` and `crates/minbox-py`.

#[cfg(test)]
#[macro_use]
extern crate pretty_assertions;

mod adapter;
#[doc(hidden)]
pub mod architecture;
mod audit;
#[doc(hidden)]
pub mod cli;
mod codec;
mod compile;
mod domain;
mod engine;
mod locate;
mod report;
mod store;
mod sweep;
