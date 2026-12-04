//! Read-only navigation, before any instance or agent lookup.

use safeyolo_proxy as sy;
use std::ffi::OsString;

const CONFIG: &str = "safeyolo config check FILE\nValidate a TOML configuration without activating it.\nExample: safeyolo config check ./config.toml";

const CORE_USAGE: &str =
    "safeyolo [--instance-dir PATH | --config FILE] [--json] start|stop|status|doctor";
const POLICY_REFERENCE: &str = "safeyolo policy show [--json]
safeyolo policy check FILE
safeyolo policy evaluate FILE REQUEST_JSON [--json]
safeyolo policy apply FILE [--json]
safeyolo policy capabilities [--json]
safeyolo policy assess SNAPSHOT_REQUEST_ID FILE [--json]
safeyolo policy restore APPROVAL_ID --operation-id req-ID [--json]
check and evaluate are read-only. apply activates a validated policy. show distinguishes saved and active policy. assess and restore use retained snapshot authority; restore prepares a separate operator decision.";

const COORD: &str = "Coord — collaboration and canonical work

  start / stop              Control this instance's managed NATS
  status [ROOM]             Inspect NATS or a selected room's observations
  room create NAME / list   Manage rooms
  grant / revoke            Set agent room permissions
  send / chat / history     Read and send messages
  work --help               Native assignments, checks and acceptance
  signal --help             Attention signals and timed events
  brief --help              Read or change standing context
  state ROOM               Read room inventory
  inventory --help          Advertise capabilities and resources
  catch-up --help           Summarize retained room activity
  federation --help         Configure inter-instance collaboration
  completion-notes --help   Inspect retained completion candidates
  proposals --help          Review verified factory proposals
  mattermost --help         External conversation adapter
  dispatch-trigger --help   Prepare an approved publication trigger

Use coord ACTION --help for options. Select --json for structured results.
Custom NATS ports are selected on coord start; repeat them after stopping NATS.";

/// Return true only for an intentional, state-free help journey. Guided bare
/// commands (launch, upgrade, inspect, lab and demo) retain their behavior.
pub fn show(arguments: &[OsString]) -> bool {
    let mut words: Vec<_> = arguments
        .iter()
        .take_while(|v| *v != "--")
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    let explicit = words.iter().any(|v| v == "--help" || v == "-h")
        || words.first().is_some_and(|v| v == "help");
    words.retain(|v| !matches!(v.as_str(), "--help" | "-h" | "help" | "--json"));
    if words.is_empty() {
        print!(
            "{}",
            sy::cli_spec::output("help")[if explicit { "--help" } else { "" }]
                .as_str()
                .unwrap()
        );
        return true;
    }
    let group = words[0].as_str();
    let bare_group = words.len() == 1
        && matches!(
            group,
            "agent"
                | "mount"
                | "policy"
                | "config"
                | "cli"
                | "coord"
                | "job"
                | "guest"
                | "credentials"
                | "services"
                | "approvals"
                | "traffic"
                | "support"
                | "helpers"
                | "tls"
                | "signals"
                | "codex"
                | "instance"
                | "factory"
                | "configure"
                | "project"
        );
    if !explicit && !bare_group {
        return false;
    }
    let page = format!(
        "{}{}",
        words.join(" "),
        if explicit { " --help" } else { "" }
    );
    if let Some(page) = sy::cli_spec::output("help")[page].as_str() {
        print!("{page}");
        return true;
    }
    if let Some(help) = sy::cli_spec::help(&words) {
        print!("{help}");
        return true;
    }
    let path = words.join(" ");
    let reference = match group {
        "project" => {
            "safeyolo project check [MANIFEST] [--bindings FILE] [--against CANDIDATE] [--json]\nsafeyolo project schema\nsafeyolo [--instance-dir PATH] project review [MANIFEST] --agent LOGICAL=EXISTING [--room LOGICAL=LOCAL ...] [--bindings FILE] [--name NAME] [--scope agents|instance] [--operation-id req-ID] [--json]\nsafeyolo [--instance-dir PATH] project adopt APPROVAL_ID [--json]\nsafeyolo [--instance-dir PATH] project show NAME [--json]\nsafeyolo [--instance-dir PATH] project prepare NAME [--json]\nsafeyolo [--instance-dir PATH] project run NAME [--confirm-fresh-identity] [--json]\nsafeyolo [--instance-dir PATH] project brief NAME DEFINITION --expected-revision REVISION [--json]\n\nPrepare uses retained adopted controls and existing agent setup, Factory snapshots and Coord brief revisions. Run prepares, then starts through those same owners and reports actual readiness. Healthy roles, identities, authentication choices and in-flight work are reused. Fixed model arguments are preserved. Changed running settings require an explicit stop/start; preparation does not restart them. --confirm-fresh-identity retains the existing Factory checkpoint meaning. Bind Factory room names or committed brief definition names during review with --room LOGICAL=LOCAL. Preparation seeds a missing brief and preserves later live edits. Brief explicitly replaces its adopted seed only at the expected current revision. No brief is required. JSON distinguishes configuration, staging, running state and readiness; unverified authentication or resources never report ready.\n\nReview prepares an exact canonical policy approval for the selected deployment. Adopt uses the existing human policy owner; it neither starts an agent nor installs a dependency. Host requests affect bound agents by default; instance changes require explicit --scope instance. Inspect inherited authority, material changes and the full diff before adoption. Recover a lost reply with approvals show and the original operation ID. Unchanged current adoptions are reused without a new prompt.\n\nCheck available project definitions before selecting a deployment. The default manifest is .safeyolo/project.toml in the current directory. Source paths are relative to the project root (the parent of .safeyolo), or the selected manifest's directory. Private --bindings selects host source roots and local values. External fixed dependencies need explicit content pins. Checks neither fetch inputs nor adopt authority. Exit 0 means resolved local definitions, 1 invalid input, and 2 unresolved input; target-dependent authority and readiness checks remain explicit. JSON includes exact retained control bytes and private selections; keep it outside committed source. --against reads a previously saved candidate object and describes declared changes.\n\nExample: safeyolo project check --json"
        }
        "agent" if words.get(1).is_some_and(|v| v == "list") => {
            println!(
                "safeyolo agent list [--json]\nList saved agents and current observations. No agent is started.\nExample: safeyolo agent list"
            );
            return true;
        }
        "agent"
            if words.get(1).is_some_and(|word| {
                matches!(word.as_str(), "publish" | "unpublish" | "publications")
            }) =>
        {
            sy::host_commands::WEB_HELP
        }
        "agent" if words.get(1).is_some_and(|word| word == "lifecycle") => {
            println!(
                "{}\nExample: safeyolo agent lifecycle builder status",
                sy::host_commands::AGENT_LIFECYCLE_HELP
            );
            return true;
        }
        "agent" => "Use safeyolo agent --help to choose a supported action.",
        "policy" if words.len() == 1 => {
            print!(
                "{}",
                sy::cli_spec::output("help")["policy"].as_str().unwrap()
            );
            return true;
        }
        "policy" if words.get(1).is_some_and(|v| v == "feeds") => sy::policy_feeds::HELP,
        "policy" => POLICY_REFERENCE,
        "init" => {
            "safeyolo init\nCreate configuration, a fresh instance identity and local TLS CA. Existing configuration is preserved and refused; the installer supplies packaged runtime inputs.\nExample: safeyolo init"
        }
        "config" => CONFIG,
        "cli" => {
            "safeyolo cli spec\nsafeyolo cli reference\nsafeyolo cli rust\nPrint the operator specification, its HTML reference, or the compiled Rust definitions."
        }
        "coord" if words.len() == 1 => {
            println!("{COORD}");
            return true;
        }
        "coord"
            if words.get(1).is_some_and(|word| {
                matches!(
                    word.as_str(),
                    "start" | "stop" | "status" | "state" | "room" | "grant" | "revoke"
                )
            }) =>
        {
            sy::coord_rooms::LIFECYCLE_HELP
        }
        // Remaining nested Coord references are owned by their native parsers.
        "coord" => return false,
        "credentials" => super::credential_commands::CREDENTIAL_HELP,
        "services" => super::credential_commands::SERVICE_HELP,
        "factory" => sy::factory::HELP,
        "guest" if words.get(1).is_some_and(|v| v == "kernel-assets") => {
            sy::guest_acquisition::KERNEL_ASSETS_HELP
        }
        "guest" => sy::guest_acquisition::HELP,
        "upgrade" => sy::guest_acquisition::COMPONENT_UPGRADE_HELP,
        "job" => sy::jobs::HELP,
        "lab" => sy::lab::HELP,
        "demo" => sy::demo::HELP,
        "instance" => {
            println!(
                "{}\nExample: safeyolo instance run --ephemeral -- safeyolo status",
                sy::instance::HELP
            );
            return true;
        }
        "signals" => sy::signals::HELP,
        "configure" => return false,
        "approvals" | "traffic" | "support" | "logs" if words.len() == 1 => {
            println!(
                "{}",
                match group {
                    "logs" =>
                        "Logs — read retained audit events and recorded links\n\n  logs [--agent NAME]        Read recent events\n  list                      Discover retained namespaces and pivots\n  connection ID             Follow a recorded connection\n  request ID                Follow a recorded request\n\nOrdinary views summarize retained evidence. Select --file PATH for offline input or --lines NUMBER for retention. Select --json for complete listing metadata; recent events and pivots include original records.\nUse logs ACTION --help for required instance/runtime selection and evidence limits. Reads enable no capture.",
                    "approvals" =>
                        "Approvals — review and decide requested access\n\n  list                      List pending requests\n  show ID                   Read the permission and offered options\n  explain ID                Explain the selected option without deciding\n  approve / reject ID       Decide through the existing resolver\n  ask / context ID          Request or read agent context\n  review --agent NAME       Review a selected agent's requests\n  delegations               Inspect saved reviewers\n  delegation --help         Check, apply or revoke a named delegation\n  share ID --helper NAME    Share selected diagnostic/approval reads\n  narrow-diagnostics --help Narrow a diagnostic disclosure proposal\n\nUse approvals ACTION --help for syntax and effects. Decide directly: safeyolo watch",
                    "traffic" =>
                        "Traffic — inspect retained requests and responses\n\n  list                      List matching flows\n  show ID                   Read one flow\n  body ID request|response  Read a retained body\n  websocket ID              Read WebSocket metadata\n  message ID NUMBER         Read a retained message\n  export ID FORMAT FILE     Save selected evidence\n\nUse traffic ACTION --help for syntax and evidence limits. No capture is enabled by reading.",
                    _ =>
                        "Support — inspect scoped grants and retained operations\n\n  grants                    Inspect saved support access\n  verify GRANT TARGET       Verify current access as the selected supporter\n  notices                   Read support notices\n  result OPERATION_ID       Read a retained support result\n  receipts                  List operation receipts\n  receipt / recover ID      Read a receipt or compare current state\n  preview / apply NAME      Review or apply an authored proposal\n  revoke / report NAME      Revoke or inspect named access\n\nUse support ACTION --help for required agent/owner selection and authority limits.",
                }
            );
            return true;
        }
        "resources" | "approvals" | "traffic" | "logs" | "diagnose" | "observations"
        | "support" | "inspect" | "helper" => sy::operator_commands::help(group),
        "mount" => {
            "safeyolo mount list [--json]\nsafeyolo mount protect PATH\nsafeyolo mount unprotect PATH\nProtect a path and descendants against writable extra mounts. Existing shares and workspaces stay unchanged. Explicit :ro permits a protected source.\nExample: safeyolo mount protect ~/private"
        }
        "start" | "stop" | "status" | "doctor" => {
            println!(
                "{}\n{}\nExample: safeyolo {group}",
                CORE_USAGE
                    .replace(" [--instance-dir PATH | --config FILE]", "")
                    .replace("start|stop|status|doctor", group),
                match group {
                    "start" =>
                        "Start the host proxy and its optional Coord service. Agent runtimes start separately.",
                    "stop" =>
                        "Stop the host proxy and managed Coord. Agent runtimes remain intact.",
                    "doctor" =>
                        "Run ordered prerequisite and request-pipeline checks. Exit 0: pass/warnings; exit 1: failed or unknown required checks. Skipped checks never count as passes. No service is started or repaired.",
                    _ =>
                        "Read this instance's proxy and agent observations. A running proxy does not establish coding-agent readiness.",
                }
            );
            return true;
        }
        "tls" => sy::tls_commands::HELP,
        "helpers" => {
            "Automation and authoring helpers\n\n  host --help           Linux host preparation and installer operations\n  host-package --help   Verify and unpack host archives\n  codex --help          Prefetch or import native Codex packages\n  guest-command stage   Stage a guest command from explicit input files\n  ssh-proxy --help       Proxy a supported SSH transport\n  test-context --help    Format or declare test attribution\n  helper --help          Agent API machine interface\n  dispatch --help        Generate/check publication artifacts\n\nTransport and artifact commands deliberately emit their requested payload."
        }
        "host" => sy::linux_host::HELP,
        "host-package" => sy::host_package::HELP,
        "codex" => sy::codex_package::HELP,
        "ssh-proxy" => sy::ssh_proxy::HELP,
        "dispatch" => sy::dispatch::HELP,
        _ => return false,
    };
    // Remove repeated global selectors from references; selection is explained
    // once in the overview. Keep the authoritative options and effects.
    let reference = reference
        .replace(" [--instance-dir PATH | --config FILE]", "")
        .replace(" [--instance-dir PATH]", "");
    let mut printed = false;
    for line in reference.lines() {
        if !line.starts_with("safeyolo ") || words.len() == 1 || command_matches(line, &path) {
            print_wrapped(line);
            printed = true;
        }
    }
    if !printed {
        println!("Use safeyolo {group} --help to choose a supported action.");
    }
    println!(
        "\nExample: safeyolo {}{}",
        path,
        match path.as_str() {
            "agent launch" => " ./project --name builder",
            "agent create" | "agent configure" => " builder --workspace ./project",
            "agent status" | "agent stop" | "agent start" | "agent diagnostics" | "agent auth"
            | "agent attach" | "agent shell" | "agent retire" => " builder",
            "coord room" => " list",
            "coord start" | "coord stop" | "coord status" => "",
            "coord state" => " team",
            _ => return true,
        }
    );
    true
}

pub fn usage_error(arguments: &[String]) -> String {
    let family = arguments.first().map(String::as_str).unwrap_or("CLI");
    if let Some(command) = sy::cli_spec::find(arguments) {
        let help = command.help();
        let usage = help
            .lines()
            .find(|line| line.starts_with("Usage:"))
            .unwrap_or("Use safeyolo --help.");
        sy::cli_spec::template(
            "errors",
            "incomplete",
            &[("family", family), ("usage", usage), ("path", command.path)],
        )
    } else {
        sy::cli_spec::template("errors", "unknown_command", &[("family", family)])
    }
}

fn print_wrapped(line: &str) {
    let continuation = if line.starts_with("safeyolo ") {
        "  "
    } else {
        ""
    };
    let mut width = 0;
    for word in line.split_whitespace() {
        let length = word.chars().count();
        if width > 0 && width + 1 + length > 88 {
            print!("\n{continuation}");
            width = continuation.len();
        } else if width > 0 {
            print!(" ");
            width += 1;
        }
        print!("{word}");
        width += length;
    }
    println!();
}

fn command_matches(line: &str, path: &str) -> bool {
    let words: Vec<_> = line.split_whitespace().skip(1).collect();
    words.len() >= path.split_whitespace().count()
        && path
            .split_whitespace()
            .zip(words)
            .all(|(wanted, offered)| offered.split('|').any(|word| word == wanted))
}
