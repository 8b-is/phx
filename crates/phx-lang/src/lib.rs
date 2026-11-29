//! # `phx-lang` — 7-Human-Language Polyglot Compiler, Linear Checker, 64B Frame VM & Capsule Sealer

pub mod compiler;
pub mod lexicon;

pub use compiler::{
    compile_and_run_phx, verify_phx_capsule, PhxCapsule, PhxDiagnostic, PhxExecutionResult,
};
pub use lexicon::{
    lookup_keyword, lookup_trit_word, render_frame_all_7_lenses, render_frame_in_lens,
    PolyglotKeyword,
};
