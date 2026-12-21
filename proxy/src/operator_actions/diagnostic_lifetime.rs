use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::approvals::{Result, invalid};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Lifetime {
    Timed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        calls: Option<u32>,
    },
    OneOff {
        calls: u32,
    },
    Standing {
        calls: u32,
    },
}

impl Lifetime {
    pub fn from_request(parameters: &mut Value) -> Result<Self> {
        Self::parse(
            parameters
                .as_object_mut()
                .and_then(|fields| fields.remove("grant"))
                .as_ref()
                .unwrap_or(&Value::Null),
        )
    }

    pub fn parse(value: &Value) -> Result<Self> {
        if value.is_null() {
            return Ok(Self::Timed { calls: None });
        }
        let lifetime: Self = serde_json::from_value(value.clone())
            .map_err(|_| invalid("use a timed, one_off or standing diagnostic grant"))?;
        if lifetime
            .calls()
            .is_some_and(|calls| !(1..=10_000).contains(&calls))
        {
            return Err(invalid(
                "diagnostic call budgets must be between 1 and 10000",
            ));
        }
        Ok(lifetime)
    }

    pub fn option(self) -> &'static str {
        match self {
            Self::Timed { .. } => "once",
            Self::OneOff { .. } => "diagnostic_one_off",
            Self::Standing { .. } => "diagnostic_standing",
        }
    }

    pub fn standing(self) -> bool {
        matches!(self, Self::Standing { .. })
    }

    pub fn calls(self) -> Option<u32> {
        match self {
            Self::Timed { calls } => calls,
            Self::OneOff { calls } | Self::Standing { calls } => Some(calls),
        }
    }

    pub fn effect(self, duration: String) -> String {
        match self {
            Self::Timed { calls: Some(calls) } => format!("{duration} · {calls} calls total"),
            Self::Timed { calls: None } => duration,
            Self::OneOff { calls } => format!("one investigation · {calls} calls · {duration}"),
            Self::Standing { calls } => format!("standing · {calls} calls total"),
        }
    }
}

pub(crate) fn standing_action(action: &Value) -> bool {
    super::diagnostic_action(&action["action_id"])
        && Lifetime::parse(&action["diagnostic_lifetime"]).is_ok_and(Lifetime::standing)
}
