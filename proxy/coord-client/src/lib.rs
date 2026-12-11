//! Scoped Coord clients, harness supervision and agent-local setup.
//! The proxy owns host launch authority and policy enforcement.
//! Coord-only CI diagnostic witness.
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub use safeyolo_operator_cli::cli_spec;
pub mod agent_http;
pub mod capability_inputs;
pub mod client_login;
pub mod client_observations;
pub mod client_tls;
pub mod coding_client;
mod completion_notes;
pub mod coord_acp_attention;
mod coord_attention;
pub mod coord_claude_attention;
pub mod coord_codex_attention;
pub mod coord_setup;
pub mod coord_supervisor;
pub mod coord_tools;
pub mod display_text;
pub mod factory_proposals;
pub mod github_reference;
pub mod process_identity;
pub mod repo_map;
pub mod request_ids;
pub mod ssh_proxy;
pub mod state_files;
pub mod work_action;
