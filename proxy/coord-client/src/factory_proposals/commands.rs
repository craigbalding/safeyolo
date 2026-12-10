//! CLI callers use the existing local operator or scoped Agent API reader.

use super::*;
use crate::coord_tools::Client;
use std::ffi::OsString;

pub const HELP: &str = crate::cli_spec::usage::COORD_PROPOSALS;

pub trait RoomHistory: Sync {
    fn page<'a>(
        &'a self,
        room: &'a str,
        since: u64,
        limit: usize,
    ) -> futures_util::future::BoxFuture<'a, Result<Value, Error>>;
}
impl RoomHistory for Client {
    fn page<'a>(
        &'a self,
        room: &'a str,
        since: u64,
        limit: usize,
    ) -> futures_util::future::BoxFuture<'a, Result<Value, Error>> {
        Box::pin(async move {
            self.call(
                "read_room",
                &json!({"room_name":room,"since_sequence":since,"limit":limit}),
            )
            .await
        })
    }
}
async fn envelope(reader: &dyn RoomHistory, room: &str, sequence: u64) -> Result<Value, Error> {
    let page = reader
        .page(
            room,
            sequence.checked_sub(1).ok_or("sequence must be positive")?,
            1,
        )
        .await?;
    let messages = page["messages"]
        .as_array()
        .ok_or("Coord returned no message page")?;
    let message = messages
        .first()
        .filter(|m| messages.len() == 1 && m["sequence"].as_u64() == Some(sequence))
        .ok_or("requested retained Coord sequence is unavailable; no state was changed")?;
    crate::completion_notes::provenance(message)?;
    Ok(message.clone())
}

#[derive(Default)]
struct Options {
    ledger: Option<PathBuf>,
    verified: Option<PathBuf>,
    candidate: usize,
    since: u64,
    relay: Option<String>,
    positional: Vec<String>,
}
fn options(command: &str, args: &[OsString]) -> Result<Options, Error> {
    let mut parsed = Options::default();
    let mut seen = BTreeSet::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let arg = arg
            .to_str()
            .ok_or("proposal option, room or sequence must be UTF-8 text")?;
        if arg.starts_with("--") {
            if !seen.insert(arg) {
                return Err("duplicate proposal option".into());
            }
            let value = args.next().ok_or("proposal option needs a value")?;
            match arg {
                "--ledger" if command != "completion-notes" => parsed.ledger = Some(value.into()),
                "--verified" if command == "observe" => parsed.verified = Some(value.into()),
                "--candidate" if command == "observe" => {
                    parsed.candidate = value
                        .to_str()
                        .ok_or("candidate index must be nonnegative")?
                        .parse()
                        .map_err(|_| "candidate index must be nonnegative")?
                }
                "--since" if command == "reconcile" => {
                    parsed.since = value
                        .to_str()
                        .ok_or("since sequence must be nonnegative")?
                        .parse()
                        .map_err(|_| "since sequence must be nonnegative")?
                }
                "--relay" if matches!(command, "presented" | "reconcile") => {
                    parsed.relay = Some(bounded(
                        value.to_str().ok_or("Relay name must be UTF-8 text")?,
                        "Relay name",
                        128,
                    )?)
                }
                _ => return Err("unknown option for this proposal command".into()),
            }
        } else {
            parsed.positional.push(arg.to_owned());
        }
    }
    let count = match command {
        "completion-notes" | "observe" | "presented" | "outcome" => 2,
        "reconcile" => 1,
        "pending" | "list" => 0,
        _ => return Err("unknown proposal command; use proposals --help".into()),
    };
    if parsed.positional.len() != count || command == "observe" && parsed.verified.is_none() {
        return Err("invalid proposal arguments; use proposals --help".into());
    }
    Ok(parsed)
}

async fn execute(
    reader: Option<&dyn RoomHistory>,
    command: &str,
    options: Options,
    default_path: PathBuf,
) -> Result<Value, Error> {
    let envelope = if matches!(
        command,
        "completion-notes" | "observe" | "presented" | "outcome"
    ) {
        let sequence = options.positional[1]
            .parse()
            .map_err(|_| "sequence must be positive")?;
        Some(
            envelope(
                reader.ok_or("Coord reader is missing")?,
                &options.positional[0],
                sequence,
            )
            .await?,
        )
    } else {
        None
    };
    if command == "completion-notes" {
        return Ok(serde_json::to_value(crate::completion_notes::parse(
            envelope.as_ref().ok_or("envelope is missing")?,
        )?)?);
    }
    let candidate = if command == "observe" {
        let parsed =
            crate::completion_notes::parse(envelope.as_ref().ok_or("envelope is missing")?)?;
        if parsed.trailer_status != "valid" {
            return Ok(json!([]));
        }
        let candidate = parsed
            .candidates
            .get(options.candidate)
            .ok_or("candidate index is outside the validated trailer")?
            .clone();
        if candidate["type"] != "FACTORY_CANDIDATE" {
            return Ok(json!([]));
        }
        Some(candidate)
    } else {
        None
    };
    // Validate verified input and coverage before opening or writing a ledger.
    let verified = if command == "observe" {
        let value = read_json(
            options
                .verified
                .as_deref()
                .ok_or("verified input is missing")?,
        )?;
        shape(&value, &["observation", "coverage"])?;
        let mut observation: Observation = serde_json::from_value(value["observation"].clone())?;
        observation.normalize()?;
        let coverage: Option<String> = serde_json::from_value(value["coverage"].clone())?;
        optional(&coverage, "existing issue ref", MAX_REF_BYTES)?;
        Some((observation, coverage))
    } else {
        None
    };
    let mut ledger = Ledger::open(options.ledger.as_deref().unwrap_or(&default_path))?;
    let relay = options.relay.as_deref().unwrap_or("relay");
    match command {
        "observe" => {
            let (observation, coverage) = verified.ok_or("verified input is missing")?;
            Ok(json!([ledger.observe(candidate.as_ref().ok_or("candidate is missing")?, observation, coverage)?.wire()?]))
        }
        "pending" => Ok(json!(ledger.pending()?)),
        "list" => Ok(json!(ledger.records.values().map(Record::wire).collect::<Result<Vec<_>,_>>()?)),
        "presented" => Ok(ledger.presented(envelope.as_ref().ok_or("envelope is missing")?, relay)?
            .ok_or("presentation must be an exact canonical Relay send of a currently pending revision")?.wire()?),
        "outcome" => ledger.outcome(envelope.as_ref().ok_or("envelope is missing")?)?.wire(),
        "reconcile" => {
            let reader = reader.ok_or("Coord reader is missing")?;
            let mut since = options.since;
            let mut reconciled = Vec::new();
            loop {
                if ledger.pending()?.is_empty() {
                    break;
                }
                let page = reader.page(&options.positional[0], since, 100).await?;
                if page["history_truncated"] == true {
                    return Err("retained history is truncated; prior publication remains unknown. Inspect surviving messages before deciding whether to send again".into());
                }
                let messages = page["messages"].as_array().filter(|m| m.len() <= 100).ok_or("invalid retained Coord page")?;
                if messages.is_empty() { break }
                for message in messages {
                    let sequence = message["sequence"].as_u64().filter(|s| *s > since).ok_or("invalid retained Coord sequence order")?;
                    if let Some(record) = ledger.presented(message, relay)? { reconciled.push(record.wire()?); }
                    since = sequence;
                }
                if page["has_more"] == false {
                    break;
                }
            }
            Ok(json!(reconciled))
        }
        _ => Err("unknown proposal operation".into()),
    }
}

pub struct Command {
    name: String,
    options: Options,
}
impl Command {
    pub fn needs_history(&self) -> bool {
        !matches!(self.name.as_str(), "list" | "pending")
    }
    pub async fn execute(
        self,
        reader: Option<&dyn RoomHistory>,
        default_path: PathBuf,
    ) -> Result<Value, Error> {
        execute(reader, &self.name, self.options, default_path).await
    }
}
pub fn parse(args: &[OsString]) -> Result<Option<Command>, Error> {
    if args.is_empty()
        || matches!(args, [help] if help == "--help")
        || matches!(args, [kind, help] if (kind == "proposals" || kind == "completion-notes") && help == "--help")
    {
        println!("{HELP}");
        return Ok(None);
    }
    let (command, rest) = match args {
        [kind, command, rest @ ..] if kind == "proposals" => (
            command
                .to_str()
                .ok_or("proposal command must be UTF-8 text")?,
            rest,
        ),
        [kind, rest @ ..] if kind == "completion-notes" => ("completion-notes", rest),
        _ => return Err(crate::cli_spec::usage::COORD_PROPOSALS.into()),
    };
    Ok(Some(Command {
        name: command.to_owned(),
        options: options(command, rest)?,
    }))
}

pub async fn run_agent(args: &[OsString]) -> Result<(), Error> {
    let Some(command) = parse(args)? else {
        return Ok(());
    };
    let path = std::env::var_os("SAFEYOLO_COORD_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".safeyolo/data/coord")
        })
        .join(LEDGER_NAME);
    safeyolo_operator_cli::operator_output::json(
        &command.execute(Some(&Client::default()), path).await?,
    )?;
    Ok(())
}
