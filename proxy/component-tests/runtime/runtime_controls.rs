//! In-process integration tests owned by safeyolo-proxy-runtime.

#[path = "../../tests/admin_budgets.rs"]
mod admin_budgets;
#[path = "../../tests/admin_shield.rs"]
mod admin_shield;
#[path = "../../tests/agent_status.rs"]
mod agent_status;
#[path = "../../tests/budget_reset.rs"]
mod budget_reset;
#[path = "../../tests/budgets.rs"]
mod budgets;
#[path = "../../tests/circuit_api.rs"]
mod circuit_api;
#[path = "../../tests/circuit_json.rs"]
mod circuit_json;
#[path = "../../tests/circuit_numeric.rs"]
mod circuit_numeric;
#[path = "../../tests/circuit_persistence.rs"]
mod circuit_persistence;
#[path = "../../tests/circuits.rs"]
mod circuits;
#[path = "../../tests/contracts.rs"]
mod contracts;
#[path = "../../tests/engine_stats.rs"]
mod engine_stats;
#[path = "../../tests/network_guard.rs"]
mod network_guard;
#[path = "../../tests/policy.rs"]
mod policy;
#[path = "../../tests/tasks.rs"]
mod tasks;
#[path = "../../tests/test_context.rs"]
mod test_context;
