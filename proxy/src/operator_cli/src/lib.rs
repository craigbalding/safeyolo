//! Operator command definitions and terminal input.

pub mod calendar_time;
pub mod cli_spec;
pub mod decision_record;
#[cfg(feature = "operator-output")]
pub mod operator_output;
pub mod terminal_input;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Shared machine output for callers that do not compile the human renderer.
pub fn write_json(value: &serde_json::Value) -> Result<(), Error> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
