//! Operator-owned Factory setup, role orchestration, doctor, and CLI layered
//! above `safeyolo_proxy::factory`.

pub use safeyolo_proxy::factory::*;

#[path = "../factory/setup.rs"]
mod setup;

use crate::{
    Error, agent_api::coord::OperatorCoord, coord_setup, coord_supervisor, host_agents, host_boot,
    host_lifecycle, host_platform,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

pub async fn management_state(root: &Path, snapshot: &Snapshot) -> Result<Value, Error> {
    let agents = host_agents::list()?;
    let mut roles = Vec::new();
    for (role, configured) in &snapshot.roles {
        let agent = agents.iter().find(|agent| agent.name == configured.agent);
        let observed = crate::host_runs::observe(&configured.agent).await;
        roles.push(json!({"role":role,"agent":configured.agent,"agent_id":agent.map(|agent| &agent.id),
            "run_id":observed["run_id"],"runtime_state":observed["runtime_state"],"control_state":observed["control_state"]}));
    }
    // Room access and native-work reads retain their separate membership and
    // actor checks. No checkpoint bodies, contracts or private logs are copied.
    Ok(
        json!({"factory":snapshot.name,"snapshot_id":snapshot.id()?,"instance_id":crate::peer_support::events::instance(root)?,
        "room_name":snapshot.room,"operator_agent":snapshot.operator_agent(),"direction_types":snapshot.operator_input.types,"roles":roles}),
    )
}

pub async fn prepare_project(root: &Path, snapshot: &Snapshot) -> Result<Value, Error> {
    let same = approved(root, &snapshot.name)
        .is_ok_and(|(current, _)| current.id().ok() == snapshot.id().ok());
    let path = if same {
        approved(root, &snapshot.name)?.1
    } else {
        approve(root, snapshot)?
    };
    let choices = Preparation {
        workspaces: BTreeMap::new(),
        allow_unowned: false,
    };
    prepare_roles(root, snapshot, &path, &choices, false, true).await?;
    Ok(
        json!({"factory":snapshot.name,"room":snapshot.room,"snapshot":snapshot.id()?,
        "approved":true,"prepared":true,"readiness":doctor(root,snapshot).await?}),
    )
}

pub async fn run_project(root: &Path, snapshot: &Snapshot, fresh: bool) -> Result<Value, Error> {
    if approved(root, &snapshot.name)?.0.id()? != snapshot.id()? {
        return Err("Factory approval changed; inspect factory doctor before starting".into());
    }
    start_roles(root, snapshot, fresh, false).await
}

fn describe(snapshot: &Snapshot) -> Result<String, Error> {
    use std::fmt::Write as _;
    let mut description = format!(
        "factory={} room={} snapshot={}\n",
        snapshot.name,
        snapshot.room,
        snapshot.id()?
    );
    for (name, role) in &snapshot.roles {
        writeln!(
            description,
            "role={name} agent={} harness={} args={} contract={} bytes={} sha256={}",
            role.agent,
            role.harness,
            serde_json::to_string(&role.args)?,
            serde_json::to_string(&role.contract)?,
            role.contract_bytes,
            role.contract_sha256
        )?;
    }
    writeln!(
        description,
        "operator_input=operator to={} types={}",
        snapshot.operator_input.to,
        snapshot.operator_input.types.join(",")
    )?;
    Ok(description)
}

#[derive(Default)]
struct Preparation {
    workspaces: BTreeMap<String, PathBuf>,
    allow_unowned: bool,
}

fn preparation(snapshot: &Snapshot, options: &[String]) -> Result<Preparation, Error> {
    let mut result = Preparation::default();
    let mut options = options.iter();
    while let Some(option) = options.next() {
        match option.as_str() {
            "--dangerously-allow-unowned" => result.allow_unowned = true,
            "--workspace" => {
                let value = options.next().ok_or("--workspace requires ROLE=PATH")?;
                let (role, path) = value
                    .split_once('=')
                    .ok_or("--workspace requires ROLE=PATH")?;
                if !snapshot.roles.contains_key(role) || result.workspaces.contains_key(role) {
                    return Err(format!("unknown or repeated workspace role: {role}").into());
                }
                result.workspaces.insert(role.into(), PathBuf::from(path));
            }
            _ => return Err(format!("unknown Factory preparation option: {option}").into()),
        }
    }
    for path in result.workspaces.values_mut() {
        *path = host_boot::workspace(path, result.allow_unowned)?;
    }
    Ok(result)
}

async fn prepare_roles(
    root: &Path,
    snapshot: &Snapshot,
    path: &Path,
    options: &Preparation,
    require_login: bool,
    reuse_prepared: bool,
) -> Result<(), Error> {
    let configured = host_agents::list()?;
    let mut retained = BTreeSet::new();
    // Check all inputs before setup mutates the first role. Unknown live
    // ownership is preserved and never treated as a stopped role.
    for (name, role) in &snapshot.roles {
        setup_script(root, &role.harness)?;
        if let Some(agent) = configured.iter().find(|agent| agent.name == role.agent) {
            host_agents::by_id(&configured, &agent.id)?;
            if reuse_prepared && setup::prepared(root, snapshot, name, role, agent, options)? {
                retained.insert(name.clone());
                continue;
            }
            let observed = host_lifecycle::runtime(agent).await?;
            if observed["runtime_state"] != "stopped" {
                return Err(format!(
                    "role {name} agent {} runtime={}; stop this role before staging",
                    role.agent, observed["runtime_state"]
                )
                .into());
            }
            let folder = options
                .workspaces
                .get(name)
                .cloned()
                .or_else(|| agent.folder.as_ref().map(PathBuf::from))
                .ok_or_else(|| format!("role {name}: supply --workspace {name}=PATH"))?;
            host_boot::workspace(
                &folder,
                options.allow_unowned || agent.dangerously_allow_unowned,
            )?;
        } else if !options.workspaces.contains_key(name) {
            return Err(format!(
                "role {name}: supply --workspace {name}=PATH to provision agent {}",
                role.agent
            )
            .into());
        }
    }
    for (name, role) in &snapshot.roles {
        if retained.contains(name) {
            continue;
        }
        let existing = configured.iter().find(|agent| agent.name == role.agent);
        let mut fields: Vec<_> = role_settings(root, role)?
            .into_iter()
            .map(|(field, value)| {
                let value = value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| value.to_string());
                (field, value)
            })
            .collect();
        if let Some(folder) = options.workspaces.get(name) {
            fields.push((
                "folder".into(),
                folder
                    .to_str()
                    .ok_or("workspace path must be UTF-8")?
                    .into(),
            ));
        }
        if options.allow_unowned {
            fields.push(("dangerously_allow_unowned".into(), "true".into()));
        }
        host_agents::configure(&role.agent, &fields, existing.is_none(), Some((path, name.as_str(), !require_login))).await.map_err(|error| format!("role {name} agent {} setup failed: {error}; use factory prepare and factory login for agent-local authentication", role.agent))?;
    }
    crate::coord_rooms::start(root, None, None, None).await?;
    for (name, role) in &snapshot.roles {
        let config = coord_setup::factory_config(
            &serde_json::to_value(snapshot)?,
            &role.agent,
            name,
            &role.harness,
        )?;
        coord_supervisor::host::retain_checkpoint(root, &role.agent)?;
        coord_supervisor::atomic_write(
            &root
                .join("agents")
                .join(&role.agent)
                .join("coord-supervisor-config.json"),
            &serde_json::to_vec(&config)?,
            0o600,
        )?;
    }
    crate::coord_rooms::ensure_factory_rooms(
        &host_platform::config_path(),
        &snapshot.room,
        &snapshot.agents(),
    )
    .await?;
    Ok(())
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

async fn guest_preflight(role: &Role, args: &[String]) -> Result<(), Error> {
    let command = format!(
        "export CODEX_HOME=/home/agent/.codex; /home/agent/.safeyolo/safeyolo-coord preflight -- {}",
        args.iter()
            .map(|arg| shell_quote(arg))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let child =
        host_platform::spawn_guest_command_with_output(&role.agent, &command, true, false).await?;
    let result = tokio::time::timeout(Duration::from_secs(40), child.wait_with_output())
        .await
        .map_err(|_| "role preflight did not finish; inspect agent diagnostics")??;
    if !result.status.success() {
        return Err(format!(
            "guest harness executable, login or Coord preflight failed: {}",
            String::from_utf8_lossy(&result.stderr)
        )
        .into());
    }
    Ok(())
}

pub async fn doctor(root: &Path, snapshot: &Snapshot) -> Result<Value, Error> {
    let mut checks = Vec::new();
    checks.push(json!({"component":"snapshot","status":"PASS","snapshot":snapshot.id()?}));
    checks.push(json!({"component":"proxy","status":if crate::host_commands::proxy_live() {"PASS"} else {"FAIL"},"recovery":"safeyolo start"}));
    let nats = crate::coord_rooms::status(root).await;
    checks.push(match nats { Ok(value) => json!({"component":"coord-nats","status":if value["state"]=="running" {"PASS"} else {"FAIL"},"observation":value}), Err(error) => json!({"component":"coord-nats","status":"FAIL","error":error.to_string()}) });
    checks.push(match crate::coord_rooms::brief::read(root, &snapshot.room) {
        Ok(brief) if brief["revision"] == 0 => json!({"component":"room-brief","room":snapshot.room,"status":"PASS","observation":{"state":"none"}}),
        Ok(brief) => json!({"component":"room-brief","room":snapshot.room,"status":"PASS","observation":{"state":"present","revision":brief["revision"],"content_hash":brief["content_hash"]}}),
        Err(error) => json!({"component":"room-brief","room":snapshot.room,"status":"WARN","observation":{"state":"unavailable"},"error":error.to_string()}),
    });
    let configured = host_agents::list()?;
    let approvals = crate::native_client::admin(
        &host_platform::config_path(),
        "/admin/approvals",
        hyper::Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await;
    checks.push(match approvals {
        Ok(value) if value["approvals"].is_array() => {
            let count = value["approvals"].as_array().unwrap().iter().filter(|approval| snapshot.roles.values().any(|role| approval["agent"] == role.agent)).count();
            json!({"component":"operator-approvals","status":if count == 0 {"PASS"} else {"WARN"},"pending_count":count,"recovery":"Inspect approvals pending for the named Factory agents. A pending decision is not an instruction to approve and does not block Factory readiness."})
        },
        Ok(_) => json!({"component":"operator-approvals","status":"WARN","error":"pending approvals response is malformed; current decisions are unverified"}),
        Err(error) => json!({"component":"operator-approvals","status":"WARN","error":error.to_string(),"recovery":"Pending decisions are unverified; use the approval commands when the Admin route is available."}),
    });
    let mut inventory = host_lifecycle::Inventory::new();
    for (name, role) in &snapshot.roles {
        let binding = staged_binding(root, role);
        let runtime = match configured.iter().find(|agent| agent.name == role.agent) {
            Some(agent) => inventory.observe(agent).await.unwrap_or_else(
                |error| json!({"runtime_state":"unknown","error":error.to_string()}),
            ),
            None => json!({"runtime_state":"missing"}),
        };
        let observation = async {
            let agent = configured.iter().find(|agent| agent.name==role.agent).ok_or("required role agent is missing")?;
            host_agents::by_id(&configured, &agent.id)?;
            let staged = binding.as_ref().map_err(|error| error.to_string())?;
            if staged["snapshot"] != snapshot.id()? || staged["role"] != *name || staged["agent"] != role.agent || staged["harness"] != role.harness {
                return Err("staged role configuration differs from the approved contract; stop the roles before staging that selection".into());
            }
            crate::coord_rooms::factory_access(root, &snapshot.room, &agent.id)?;
            crate::coord_rooms::factory_access(root, &format!("{}-agent", role.agent), &agent.id)?;
            if runtime["runtime_state"]=="stopped"
                && matches!(runtime["lifecycle"]["state"].as_str(),Some("dormant"|"paused")) {
                let path=coord_supervisor::host::state_path(root,&role.agent);
                let checkpoint=if path.try_exists()? {coord_supervisor::inspect(&path)?}
                    else {
                        let prior:i64=crate::coord_rooms::open(root)?.query_row(
                            "SELECT COALESCE(MAX(last_sequence),0) FROM coord_attention_feeds WHERE recipient_agent_id=?1",
                            [&agent.id],|row|row.get(0))?;
                        if prior>0 {return Err("dormant role has prior targeted attention but no supervisor checkpoint; recover its checkpoint before starting".into());}
                        json!({"state":"not_yet_supervised","meaning":"No prior targeted attention was recorded. Explicit fresh-identity checks still apply on first supervision."})
                    };
                return Ok(json!({"agent_id":agent.id,"runtime":runtime,"checkpoint":checkpoint,
                    "operating_state":runtime["lifecycle"]["state"],"running_ready":false}));
            }
            if runtime["runtime_state"] != "running" || runtime["agent_state"] != "running" || runtime["proxy_attachment"]["state"] != "ready" { return Err(format!("role runtime is not ready: {runtime}").into()); }
            let state = coord_supervisor::host::state_path(root, &role.agent);
            let checkpoint = coord_supervisor::inspect(&state)?;
            if role.harness == "claude" && checkpoint["phase"] == "uncertain" {
                return Err("Claude's last turn is uncertain; inspect agent watch and retained native Work before retrying".into());
            }
            guest_preflight(role, role.args.as_deref().unwrap_or(&agent.user_default_args)).await?;
            Ok::<_, Error>(json!({"agent_id":agent.id,"runtime":runtime,"checkpoint":coord_supervisor::inspect(&state)?}))
        }.await;
        checks.push(match observation { Ok(value) => json!({"component":"role","role":name,"agent":role.agent,"status":"PASS","staged_binding":binding.as_ref().ok(),"observation":value}), Err(error) => json!({"component":"role","role":name,"agent":role.agent,"runtime":runtime,"staged_binding":binding.as_ref().ok(),"status":"FAIL","error":error.to_string(),"recovery":format!("inspect agent diagnostics {}; correct the named input, then factory run {}",role.agent,snapshot.name)}) });
    }
    let ready = checks.iter().all(|check| check["status"] != "FAIL");
    Ok(
        json!({"factory":snapshot.name,"status":if ready {"ready"} else {"not-ready"},"checks":checks}),
    )
}

fn role_lifecycle_error(observation: &Value) -> Option<&Value> {
    observation
        .get("error")
        .filter(|error| !error.is_null() && error.as_str() != Some(""))
}

fn role_start_error(observation: &Value) -> Option<&Value> {
    // A live launch can report ordinary supervisor stderr. Runtime observation
    // checks its identity; doctor still owns the final readiness decision.
    if host_lifecycle::reuses_current_launch(observation) {
        return None;
    }
    role_lifecycle_error(observation)
}

async fn start_roles(
    root: &Path,
    snapshot: &Snapshot,
    confirm_fresh_identity: bool,
    print_failure: bool,
) -> Result<Value, Error> {
    let agents = host_agents::list()?;
    for (name, role) in &snapshot.roles {
        let agent = agents
            .iter()
            .find(|a| a.name == role.agent)
            .ok_or("required role is missing")?;
        staged(root, snapshot, name, role)?;
        crate::coord_rooms::factory_access(root, &snapshot.room, &agent.id)?;
        crate::coord_rooms::factory_access(root, &format!("{}-agent", role.agent), &agent.id)?;
        coord_supervisor::State::load_for_start(
            &coord_supervisor::host::state_path(root, &role.agent),
            confirm_fresh_identity,
        )
        .map_err(|error| format!("role {name}: {error}; for fresh roles, use factory run {} --confirm-fresh-identity", snapshot.name))?;
    }
    for (name, role) in &snapshot.roles {
        let agent = agents
            .iter()
            .find(|a| a.name == role.agent)
            .ok_or("required role is missing")?;
        let mut args = role
            .args
            .as_deref()
            .unwrap_or(&agent.user_default_args)
            .to_vec();
        if agent
            .lifecycle
            .as_ref()
            .is_some_and(|c| c.paused || c.mode == host_lifecycle::scheduled::Mode::Scheduled)
            && crate::host_runs::observe(&agent.name).await["runtime_state"] == "stopped"
        {
            continue;
        }
        if confirm_fresh_identity {
            args.insert(0, "--confirm-fresh-identity".into());
        }
        let observation = host_lifecycle::start(agent, "start", None, Some(&args), false).await?;
        if let Some(error) = role_start_error(&observation) {
            return Err(
                format!("role {name} start failed: {error}; existing role state retained").into(),
            );
        }
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let report = doctor(root, snapshot).await?;
        if report["status"] == "ready" {
            return Ok(report);
        }
        if tokio::time::Instant::now() >= deadline {
            if print_failure {
                show_report(&report)?;
            }
            return Err("Factory did not become ready; inspect factory doctor. Started roles and checkpoints are preserved".into());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn stop_roles(snapshot: &Snapshot) -> Result<(), Error> {
    let agents = host_agents::list()?;
    let mut errors = Vec::new();
    for (name, role) in &snapshot.roles {
        if let Some(agent) = agents.iter().find(|a| a.name == role.agent) {
            match host_lifecycle::stop(agent, None).await {
                Ok(value) if role_lifecycle_error(&value).is_none() => {}
                Ok(value) => errors.push(format!("role {name}: {value}")),
                Err(error) => errors.push(format!("role {name}: {error}")),
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("; ").into());
    }
    if crate::operator_output::json_requested() {
        crate::operator_output::json(
            &json!({"factory":snapshot.name,"state":"stopped","identities_retained":true,"checkpoints_retained":true,"messages_retained":true}),
        )?;
    } else {
        println!(
            "{}",
            crate::cli_spec::template("factory", "stopped", &[("factory", &snapshot.name)])
        );
    }
    Ok(())
}

async fn login(snapshot: &Snapshot, name: &str) -> Result<(), Error> {
    let role = snapshot.roles.get(name).ok_or("unknown Factory role")?;
    let agents = host_agents::list()?;
    let agent = agents
        .iter()
        .find(|agent| agent.name == role.agent)
        .ok_or("role is not prepared; run factory prepare first")?;
    if host_lifecycle::runtime(agent).await?["runtime_state"] != "stopped" {
        return Err("stop this role before Factory login; its current work is preserved".into());
    }
    let started = host_lifecycle::start(agent, "sandbox-start", None, None, false).await?;
    if started.get("error").is_some_and(|value| !value.is_null()) {
        return Err(format!("login sandbox failed: {started}").into());
    }
    let result = async {
        let command = if role.harness == "codex" {
            "/home/agent/.safeyolo-interactive-command login --device-auth && /home/agent/.safeyolo/safeyolo-coord codex-state adopt".into()
        } else if role.harness == "claude" {
            "/home/agent/.safeyolo-interactive-command auth login".into()
        } else {
            println!("Use Pi /login for the selected provider, then exit. Only this role's home is used.");
            format!("/home/agent/.safeyolo-interactive-command {}", role.args.as_deref().unwrap_or(&agent.user_default_args).iter().map(|arg| shell_quote(arg)).collect::<Vec<_>>().join(" "))
        };
        let mut child = host_platform::spawn_guest_command(&role.agent, &command, true).await?;
        if !child.wait().await?.success() { return Err("role login or adoption failed; agent-local files retained".into()); }
        Ok::<_,Error>(())
    }.await;
    host_lifecycle::stop(agent, None).await?;
    result
}

async fn release(
    root: &Path,
    snapshot: &Snapshot,
    room: &str,
    targets: &[String],
    yes: bool,
) -> Result<(), Error> {
    // Validate the selection even when every checkpoint is empty.
    coord_supervisor::release_preview(
        serde_json::to_value(coord_supervisor::State::default())?,
        room,
        targets,
    )?;
    let mut plans = Vec::new();
    let mut locks = Vec::new();
    let agents = host_agents::list()?;
    for role in snapshot.roles.values() {
        let agent = agents
            .iter()
            .find(|agent| agent.name == role.agent)
            .ok_or("required Factory agent is not registered")?;
        let path = coord_supervisor::host::state_path(root, &role.agent);
        coord_setup::safe(&root.join("agents").join(&role.agent), true, None)?;
        if !coord_setup::safe(&path, false, None)? {
            continue;
        }
        coord_setup::safe(
            &path.with_file_name("coord-supervisor-state.json.lock"),
            false,
            None,
        )?;
        locks.push(coord_supervisor::lock_state(&path)?);
        let state = coord_supervisor::State::load(&path)?;
        let before = serde_json::to_value(&state)?;
        let next = coord_supervisor::release_preview(before.clone(), room, targets)?;
        if serde_json::to_value(&next)? == before {
            continue;
        }
        if host_lifecycle::runtime(agent).await?["runtime_state"] != "stopped" {
            return Err(format!(
                "agent {} has selected work and is running; stop it before release",
                role.agent
            )
            .into());
        }
        println!(
            "agent={} in_flight={} awaiting_handoffs={}",
            role.agent,
            state.in_flight.len() - next.in_flight.len(),
            state.awaiting_handoffs.len() - next.awaiting_handoffs.len()
        );
        plans.push((role.agent.clone(), path.clone(), read(&path)?, next));
    }
    if plans.is_empty() {
        println!("No matching checkpointed work; nothing changed");
        return Ok(());
    }
    for target in targets {
        println!("target={target}");
    }
    if !yes {
        confirm("Release only these stopped-work records? [y/N] ")?;
    }
    let operation = uuid::Uuid::new_v4().simple().to_string();
    let mut backups = Vec::new();
    for (_, path, original, _) in &plans {
        let backup = path.with_file_name(format!(
            "coord-supervisor-state.before-release-{operation}.json"
        ));
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&backup)?;
        file.write_all(original)?;
        file.sync_all()?;
        backups.push(backup);
    }
    let mut changed = Vec::new();
    let operator = OperatorCoord::open(&host_platform::config_path())?;
    let result = async {
        operator.send(
            room,
            &format!(
                "Factory work release requested. operation_id={operation}\nfactory={} targets={}",
                snapshot.name,
                targets.join(",")
            ),
            "text/plain",
            json!([]),
        )
        .await?;
        for (agent, path, original, next) in &plans {
            if read(path)? != *original {
                return Err(format!("checkpoint changed for {agent}; inspect and retry").into());
            }
            next.save(path)?;
            changed.push(agent.clone());
        }
        operator.send(
            room,
            &format!(
                "Factory work release completed. operation_id={operation}\nfactory={} targets={}",
                snapshot.name,
                targets.join(",")
            ),
            "text/plain",
            json!([]),
        )
        .await?;
        Ok::<_, Error>(())
    }
    .await;
    operator.shutdown().await;
    if let Err(error) = result {
        return Err(format!("release {operation} did not finish: {error}; changed agents={}; keep affected agents stopped and inspect checkpoints. Backups: {}", changed.join(","), backups.iter().map(|path| path.display().to_string()).collect::<Vec<_>>().join(", ")).into());
    }
    println!(
        "Released checkpointed work for {}; files, duplicate detection and Coord history retained. operation_id={operation}",
        changed.join(",")
    );
    for backup in backups {
        println!("backup={}", backup.display());
    }
    Ok(())
}

fn confirm(prompt: &str) -> Result<(), Error> {
    let mut input = String::new();
    crate::terminal_input::read_line(&mut input, || {
        eprint!("{prompt}");
        std::io::stderr().flush()
    })?;
    if !["y", "yes"].contains(&input.trim().to_ascii_lowercase().as_str()) {
        return Err("Factory operation cancelled".into());
    }
    Ok(())
}

pub async fn run(config: &Path, args: &[String]) -> Result<(), Error> {
    let selected_arguments = crate::operator_output::without_json(args);
    let args = selected_arguments.as_slice();
    if args.is_empty() || args == ["--help"] {
        println!("{HELP}");
        return Ok(());
    }
    let parent = config
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()?;
    let config = parent.join(config.file_name().ok_or("configuration has no filename")?);
    host_platform::in_config(config, async {
        let root = host_platform::config_dir();
        match args {
            [kind,name,options @ ..] if kind=="report" => crate::coord_rooms::timeline_cli::factory_report(&root,name,options).await,
            [kind,file,options @ ..] if kind=="setup" => setup::run(&root,Path::new(file),options).await,
            [kind,file,rest @ ..] if kind=="check" || kind=="approve" => {
                if kind=="check" && !rest.is_empty() || kind=="approve" && !rest.is_empty() && rest!=["--yes"] { return Err(crate::cli_spec::usage::FACTORY_CHECK.into()); }
                let snapshot = load_file(Path::new(file))?;
                let json = crate::operator_output::json_requested();
                if !json { print!("{}", describe(&snapshot)?); }
                if kind=="approve" {
                    if rest.is_empty() {
                        if json { eprint!("{}", describe(&snapshot)?); }
                        confirm("Approve this exact Factory contract? [y/N] ")?;
                    }
                    let path=approve(&root,&snapshot)?;
                    if json { crate::operator_output::json(&json!({"approved":true,"snapshot_id":snapshot.id()?,"path":path,"contract":snapshot,"roles_started":false}))?; }
                    else { println!("Approved snapshot={}.json at {}; roles have not been started",snapshot.id()?,path.display()); }
                } else if json { crate::operator_output::json(&json!({"valid":true,"snapshot_id":snapshot.id()?,"contract":snapshot}))?; }
                Ok(())
            }
            [kind,name,options @ ..] if kind=="prepare" || kind=="run" => {
                let (snapshot,path) = approved(&root,name)?;
                let confirm_fresh_identity = kind=="run" && options.iter().any(|option| option=="--confirm-fresh-identity");
                let options:Vec<_> = options.iter().filter(|option| !confirm_fresh_identity || *option!="--confirm-fresh-identity").cloned().collect();
                let choices = preparation(&snapshot,&options)?;
                if kind=="prepare" {
                    prepare_roles(&root,&snapshot,&path,&choices,false,false).await?;
                    println!("Prepared Factory {}; no models started. Establish each role's own authentication: factory login {} ROLE. Then factory run {}",name,name,name);
                } else {
                    let configured=host_agents::list()?;
                    let any_live = futures_util::future::join_all(configured.iter().filter(|agent| snapshot.roles.values().any(|role| role.agent==agent.name)).map(host_lifecycle::runtime)).await.into_iter().any(|r| r.is_ok_and(|v| v["runtime_state"]!="stopped"));
                    if any_live {
                        if !options.is_empty() { return Err("stop the Factory roles before changing preparation choices".into()); }
                        for (role_name,role) in &snapshot.roles { staged(&root,&snapshot,role_name,role)?; }
                    } else { prepare_roles(&root,&snapshot,&path,&choices,true,false).await?; }
                    let report=start_roles(&root,&snapshot,confirm_fresh_identity,true).await?;
                    if crate::operator_output::json_requested() { show_report(&report)?; }
                    else { println!("{}", crate::cli_spec::template("factory", "running", &[("factory", name)])); }
                }
                Ok(())
            }
            [kind,name] if kind=="doctor" || kind=="stop" => {
                let (snapshot,_) = approved(&root,name)?;
                if kind=="stop" { return stop_roles(&snapshot).await; }
                let report=doctor(&root,&snapshot).await?;
                show_report(&report)?;
                if report["status"]!="ready" { return Err("Factory is not ready; correct the named component".into()); }
                Ok(())
            }
            [kind,name,role] if kind=="login" => { let(snapshot,_)=approved(&root,name)?; login(&snapshot,role).await }
            [kind,name,text] if kind=="send" => {
                let(snapshot,_)=approved(&root,name)?;
                let operator = OperatorCoord::open(&host_platform::config_path())?;
                let result = operator.send(&snapshot.room, text, "text/plain", json!([snapshot.operator_agent()])).await;
                operator.shutdown().await;
                crate::operator_output::coord(&result?)?; Ok(())
            }
            [kind,name,options @ ..] if kind=="history" => {
                let(snapshot,_)=approved(&root,name)?;
                let since=match options { []=>0, [flag,sequence] if flag=="--since"=>sequence.parse()?, _=>return Err(crate::cli_spec::usage::FACTORY_HISTORY.into()) };
                let operator = OperatorCoord::open(&host_platform::config_path())?;
                let (_cancel, cancellation) = tokio::sync::watch::channel(false);
                let result = operator.read(&snapshot.room, since, 200, false, cancellation).await;
                operator.shutdown().await;
                crate::operator_output::coord(&result?)?; Ok(())
            }
            [kind,name,options @ ..] if kind=="release" => {
                let(snapshot,_)=approved(&root,name)?;
                let mut targets=Vec::new(); let mut yes=false; let mut room=snapshot.room.clone(); let mut options=options.iter();
                while let Some(option)=options.next() { match option.as_str() { "--yes"=>yes=true,"--room"=>room=options.next().ok_or("--room requires a name")?.clone(),"--target"=>targets.push(options.next().ok_or("--target requires a URL")?.clone()),_=>return Err(crate::cli_spec::usage::FACTORY_RELEASE.into()) } }
                named(&room)?;
                let agents=host_agents::list()?;
                // Hold every role's existing setup lock in sorted name order,
                // then prove stopped before editing any checkpoint.
                let mut selected:Vec<_>=agents.iter().filter(|a|snapshot.roles.values().any(|r|r.agent==a.name)).collect(); selected.sort_by(|a,b|a.name.cmp(&b.name));
                if selected.len()!=snapshot.roles.len() { return Err("required Factory agent is not registered".into()); }
                let mut locks=Vec::new();
                for agent in &selected { let directory=root.join("agents").join(&agent.name); locks.push(tokio::task::spawn_blocking(move||host_lifecycle::SetupLock::acquire_in(&directory,None)).await??); }
                release(&root,&snapshot,&room,&targets,yes).await
            }
            _=>Err(crate::cli_spec::usage::FACTORY.into()),
        }
    }).await
}

#[cfg(all(test, feature = "coord-runtime-tests"))]
#[path = "../factory/tests.rs"]
mod tests;

fn show_report(report: &Value) -> Result<(), Error> {
    if crate::operator_output::json_requested() {
        return crate::operator_output::json(report);
    }
    if report["status"] == "ready" {
        println!(
            "{}",
            crate::cli_spec::template(
                "factory",
                "ready",
                &[("factory", &crate::operator_output::text(&report["factory"]))]
            )
        );
        for check in report["checks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|check| check["status"] == "WARN")
        {
            crate::operator_output::field("  Observation", &check["error"]);
            crate::operator_output::field("  Next action", &check["recovery"]);
        }
        return Ok(());
    }
    crate::operator_output::field("Factory", &report["factory"]);
    crate::operator_output::field("Status", &report["status"]);
    if let Some(checks) = report["checks"].as_array() {
        for check in checks {
            println!(
                "{:<5} {}",
                crate::operator_output::text(&check["status"]),
                crate::operator_output::text(&check["component"])
            );
            crate::operator_output::field("  Observation", &check["error"]);
            if check["status"] != "PASS" {
                crate::operator_output::field("  Next action", &check["recovery"]);
            }
        }
    }
    println!(
        "{}",
        crate::cli_spec::template("factory", "readiness_detail", &[])
    );
    Ok(())
}
