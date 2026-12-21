//! Standalone `minbox` command-line binary.

omnicoach_arch::architecture_component!(minbox::Bin);

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use signal_hook::consts::{SIGINT, SIGTERM};

fn main() -> ExitCode {
    let interrupted = install_interrupt_flag();
    ExitCode::from(minbox::cli::run_from_args_with_interrupt_flag(
        std::env::args_os(),
        interrupted,
    ))
}

fn install_interrupt_flag() -> Arc<AtomicBool> {
    let interrupted = Arc::new(AtomicBool::new(false));
    // Register conditional default before setting the flag so a first `SIGINT`/`SIGTERM`
    // triggers cooperative cancellation, while a second signal terminates immediately.
    for sig in [SIGINT, SIGTERM] {
        let _ = signal_hook::flag::register_conditional_default(sig, Arc::clone(&interrupted));
        let _ = signal_hook::flag::register(sig, Arc::clone(&interrupted));
    }
    interrupted
}
