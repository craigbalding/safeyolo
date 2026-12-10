//! Operator command definitions and terminal input.

pub mod cli_spec;
#[cfg(feature = "operator-output")]
pub mod operator_output;
pub mod terminal_input;

type Error = Box<dyn std::error::Error + Send + Sync>;
