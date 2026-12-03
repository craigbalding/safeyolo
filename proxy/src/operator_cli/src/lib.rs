//! Operator command definitions and terminal input.

pub mod cli_spec;
pub mod operator_output;
pub mod terminal_input;

type Error = Box<dyn std::error::Error + Send + Sync>;
