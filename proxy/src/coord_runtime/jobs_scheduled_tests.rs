use crate::{Error, RuntimeState, coord_rooms, host_platform};
use async_nats::jetstream::consumer;
use futures_util::StreamExt;
pub(super) use safeyolo_jobs_signals::jobs::scheduled::*;
pub(super) use safeyolo_proxy::host_lifecycle::scheduled::broker;
use serde_json::{Value, json};
use std::path::Path;

#[path = "../jobs/scheduled/tests.rs"]
mod tests;
