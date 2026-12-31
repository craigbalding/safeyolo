//! Operator-owned fresh Coord rooms and the existing private NATS runtime.
//! Agents reach only the Agent API. These mutations have no remote route.

use crate::{
    Error,
    coord_supervisor::atomic_write,
    host_lifecycle::service_process::{self, identity, same_process},
};
pub(crate) mod timeline_cli;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const LIFECYCLE_HELP: &str = crate::cli_spec::usage::COORD;

const NATS_VERSION: &str = "2.14.5";
pub(crate) const SCHEMA_VERSION: u32 = 15;
pub(crate) const COLLABORATION_MAX_ENVELOPE_BYTES: usize = 8 * 1024 * 1024;
pub mod brief;
mod inventory;
pub(crate) mod records;
mod records_cli;
pub mod room_status;
pub mod signals;
mod signals_cli;
pub(crate) mod watch_cli;
pub mod work;
mod work_cli;
pub use inventory::HELP as INVENTORY_HELP;
pub(crate) mod collaboration;
pub mod federation;
pub(crate) mod membership;
fn read_config(root: &Path) -> Result<crate::Config, Error> {
    let config_path = if root == crate::host_platform::config_dir() {
        crate::host_platform::config_path()
    } else {
        root.join("config.toml")
    };
    crate::native_config::read(&config_path)
}
pub(crate) fn directory(root: &Path) -> Result<PathBuf, Error> {
    Ok(read_config(root)?
        .data_dir
        .ok_or("data directory is missing")?
        .join("coord"))
}

/// Exercise the prior writer on a private snapshot, keeping schema changes
/// serialized with bootstrap until the caller has changed component selection.
pub fn check_rollback_store(
    root: &Path,
    prior: &Path,
) -> Result<crate::host_platform::HostStateLock, Error> {
    let data = directory(root)?;
    let lock = crate::host_platform::lock_host_state(&data.join("bootstrap.lock"))?;
    let store = data.join("v0.db");
    match fs::symlink_metadata(&store) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(lock),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let check = || -> Result<(), Error> {
        let snapshot = tempfile::Builder::new()
            .prefix("rollback-coord-")
            .tempdir_in(root)?;
        let snapshot_data = snapshot.path().join("data/coord");
        fs::create_dir_all(&snapshot_data)?;
        // Configuration was already checked by the prior CLI. Give its Coord
        // command only private default paths; never point it at live state.
        fs::write(snapshot.path().join("config.toml"), "")?;
        fs::copy(
            root.join("data/instance_id"),
            snapshot.path().join("data/instance_id"),
        )?;
        let connection =
            Connection::open_with_flags(&store, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        // SQLite includes committed WAL contents in this consistent snapshot.
        // Copying v0.db alone could miss the schema fence or retained work.
        connection.execute(
            "VACUUM main INTO ?1",
            [snapshot_data
                .join("v0.db")
                .to_str()
                .ok_or("Coord snapshot path must be UTF-8")?],
        )?;
        let output = std::process::Command::new(prior)
            .arg("--instance-dir")
            .arg(snapshot.path())
            .args(["coord", "room", "list", "--json"])
            .output()?;
        if !output.status.success() {
            return Err(format!(
                "previous host Coord check failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(4096)]),
            )
            .into());
        }
        let result: Value = serde_json::from_slice(&output.stdout)?;
        if !result["rooms"].is_array() {
            return Err("previous host did not return a Coord room list".into());
        }
        Ok(())
    };
    check().map_err(|error| -> Error {
        format!(
            "rollback refused before changing selection for {}: {error}. The selected pair and retained state are unchanged. Keep the selected host and Coord store at {}; if stopped, restart this instance with {} --instance-dir {} start, or select a newer compatible host bundle",
            root.display(), store.display(), root.join("bin/safeyolo").display(), root.display(),
        ).into()
    })?;
    Ok(lock)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_millis() as i64)
}

pub fn bootstrap(root: &Path) -> Result<(), Error> {
    let data = directory(root)?;
    fs::create_dir_all(&data)?;
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700))?;
    let _lock = crate::host_platform::lock_host_state(&data.join("bootstrap.lock"))?;
    let id = fs::read_to_string(root.join("data/instance_id"))?;
    let mut connection = Connection::open(data.join("v0.db"))?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
    let transaction =
        connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let version: u32 = transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version == 0 {
        let tables: u32 = transaction.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )?;
        if tables != 0 {
            return Err("Coord requires fresh state; old-store conversion is unsupported".into());
        }
        transaction.execute_batch(include_str!("coord_schema.sql"))?;
        transaction.execute("INSERT INTO instance(id) VALUES (?1)", [id.trim()])?;
    } else if ![5, 6, 7, 8, 9, 10, 11, 12, 13, 14, SCHEMA_VERSION].contains(&version) {
        return Err(format!(
            "Coord schema {version} is not operational; expected version {SCHEMA_VERSION}"
        )
        .into());
    }
    if version == 5 {
        // This migration replaces coord_work. Install the current indexes only
        // after the old projection and its indexes have been dropped.
        transaction.execute_batch(include_str!("coord_work_upgrade_6.sql"))?;
    }
    transaction.execute_batch(include_str!("coord_work_schema.sql"))?;
    if (5..=14).contains(&version) {
        transaction.execute_batch(
            "INSERT OR IGNORE INTO coord_work_watch_events
                (room_id, work_id, version, state, operation_type, actor_kind, actor_id, created_at)
             SELECT
                r.room_id,
                r.work_id,
                r.version,
                CASE WHEN json_extract(r.document_json, '$.state') IN ('open','claimed','done','cancelled')
                     THEN json_extract(r.document_json, '$.state')
                     ELSE 'open' END,
                COALESCE(
                    (SELECT o.operation_type FROM coord_operations o
                     WHERE o.principal_kind = r.actor_kind
                       AND o.principal_id = r.actor_id
                       AND o.operation_id = r.operation_id
                       AND o.operation_type LIKE 'coord.work.%'
                       AND json_extract(o.outcome_json, '$.work.work_id') = r.work_id
                       AND json_extract(o.outcome_json, '$.work.version') = r.version
                     LIMIT 1),
                    'coord.work.revision'
                ),
                r.actor_kind,
                r.actor_id,
                r.created_at
             FROM coord_work_revisions r
             ORDER BY r.created_at ASC, r.rowid ASC;",
        )?;
    }
    transaction.execute_batch(safeyolo_records::SCHEMA)?;
    transaction.execute_batch(safeyolo_coord_timeline::SCHEMA)?;
    transaction.execute_batch(include_str!("coord_signal_schema.sql"))?;
    transaction.execute_batch(include_str!("coord_operational_schema.sql"))?;
    transaction.execute_batch(include_str!("coord_lifecycle_schema.sql"))?;
    if (5..=10).contains(&version) {
        transaction.execute_batch(
            "ALTER TABLE coord_outbox ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    transaction.execute_batch(include_str!("coord_federation_schema.sql"))?;
    if !transaction
        .prepare("PRAGMA table_info(coord_federation_homes)")?
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .any(|name| name == "mode")
    {
        transaction.execute_batch(
            "ALTER TABLE coord_federation_homes ADD COLUMN mode TEXT NOT NULL DEFAULT 'tls';
            ALTER TABLE coord_federation_homes ADD COLUMN tailscale_node TEXT;
            ALTER TABLE coord_federation_homes ADD COLUMN trust_hash TEXT;",
        )?;
        let previous = transaction
            .prepare("SELECT name,ca_file FROM coord_federation_homes")?
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (name, ca) in previous {
            if let Ok(trust_hash) = federation::tls_material::trust_hash(Path::new(&ca)) {
                transaction.execute(
                    "UPDATE coord_federation_homes SET trust_hash=?2 WHERE name=?1",
                    params![name, trust_hash],
                )?;
            }
        }
    }
    transaction.execute_batch(include_str!("coord_membership_grants.sql"))?;
    // Earlier writers drop assignment and selected authority on rewrite.
    // Fence them before accepting work with that authority context.
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    let stored: String = transaction.query_row("SELECT id FROM instance", [], |row| row.get(0))?;
    if stored != id.trim() {
        return Err("Coord identity differs from this SafeYolo instance; preserve the store and select its owning root".into());
    }
    // The operation ledger is also the canonical immutable transition history.
    transaction.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS coord_operations_immutable_update
         BEFORE UPDATE ON coord_operations BEGIN SELECT RAISE(ABORT, 'coord operations are immutable'); END;
         CREATE TRIGGER IF NOT EXISTS coord_operations_immutable_delete
         BEFORE DELETE ON coord_operations BEGIN SELECT RAISE(ABORT, 'coord operations are immutable'); END;",
    )?;
    transaction.commit()?;
    fs::set_permissions(data.join("v0.db"), fs::Permissions::from_mode(0o600))?;
    if !data.join("instance_id").exists() {
        atomic_write(&data.join("instance_id"), id.trim().as_bytes(), 0o600)?;
    }
    Ok(())
}

pub fn open(root: &Path) -> Result<Connection, Error> {
    open_with_flags(root, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
}

/// Open an already-resolved Coord SQLite store path read-only without re-reading config.toml.
pub fn open_read_only_db(db_path: &Path) -> Result<Connection, Error> {
    let connection =
        Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA foreign_keys=ON;")?;
    if connection.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?
        != SCHEMA_VERSION
    {
        return Err("Coord store is not operational".into());
    }
    Ok(connection)
}

/// Retirement inspects existing records without bootstrapping or mutating Coord.
pub(crate) fn agent_references(root: &Path, agent_id: &str) -> Result<Value, Error> {
    let connection = open_with_flags(root, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let rooms = connection
        .prepare(
            "SELECT r.name FROM memberships m JOIN rooms r USING(room_id)
             WHERE m.principal_kind='agent' AND m.principal_id=?1
             UNION SELECT r.name FROM coord_membership_grants g JOIN rooms r USING(room_id)
             WHERE g.agent_id=?1
             UNION SELECT r.name FROM coord_collaboration_grants g JOIN rooms r USING(room_id)
             WHERE g.agent_id=?1 ORDER BY 1",
        )?
        .query_map([agent_id], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let claims = connection.prepare("SELECT work_id, room_id FROM coord_work WHERE state='claimed' AND json_extract(document_json,'$.claim_agent_id')=?1 ORDER BY work_id")?
        .query_map([agent_id], |row| Ok(json!({"work_id":row.get::<_, String>(0)?,"room_id":row.get::<_, String>(1)?})))?.collect::<Result<Vec<_>, _>>()?;
    Ok(
        json!({"state":"observed","membership_records":rooms,"claimed_work":claims,
        "scope":"Retained local records, not effective access. Membership, attention, work and history remain; reconcile work through Coord."}),
    )
}
fn open_with_flags(root: &Path, flags: rusqlite::OpenFlags) -> Result<Connection, Error> {
    let connection = Connection::open_with_flags(directory(root)?.join("v0.db"), flags)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA foreign_keys=ON;")?;
    if connection.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?
        != SCHEMA_VERSION
    {
        return Err("Coord store is not operational".into());
    }
    Ok(connection)
}
fn hash(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn pin() -> Result<(&'static str, &'static str, &'static str), Error> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok((
            "linux-amd64",
            "5e3b603d47c447bda1f77f9ac16dbf91c90aac4ff3681f8fbbc7201e4ed99355",
            "e1a2f9ba25077f4cf753bee829483bd68fbf0a4eec9b6645a1e5785a6de0c0d1",
        )),
        ("linux", "aarch64") => Ok((
            "linux-arm64",
            "673a98d3faa79dde3f9ebf16d6dfac36a5f694e7ad2015e4954dd7939c85cd4c",
            "ebccb25ba4f364dd8878630f1985d8b24d9e0a6e35aa4d8e1a7ecab38c881419",
        )),
        ("macos", "x86_64") => Ok((
            "darwin-amd64",
            "f95c98d6b6ed2b63c5681b46b092c9585c99767d547cf495730c329234625e96",
            "5df71e798cab833b99514f42d65123bcbd60ef64673b4c543bfd00e6482a22a7",
        )),
        ("macos", "aarch64") => Ok((
            "darwin-arm64",
            "ddd907854d9a2de834af133fa396915fe6442fe6d8909ae31390d1ea7a0fea50",
            "0a8beaf990916185fa8a4e2236f1c6525a8be8f5f1c1d83225458b4baa822e0e",
        )),
        _ => Err("no reviewed NATS binary pin for this host platform".into()),
    }
}
async fn binary(root: &Path, supplied: Option<&Path>) -> Result<PathBuf, Error> {
    let (platform, archive_hash, binary_hash) = pin()?;
    let destination = directory(root)?.join(format!("nats/bin/{NATS_VERSION}/nats-server"));
    let verify = |path: &Path| -> Result<(), Error> {
        if hash(&fs::read(path)?) != binary_hash {
            return Err("NATS executable differs from its reviewed platform pin".into());
        }
        Ok(())
    };
    if destination.try_exists()? {
        verify(&destination)?;
        return Ok(destination);
    }
    fs::create_dir_all(destination.parent().ok_or("NATS path has no parent")?)?;
    if let Some(source) = supplied {
        verify(source)?;
        fs::copy(source, &destination)?;
    } else {
        let archive = tempfile::NamedTempFile::new_in(destination.parent().unwrap())?;
        let url = format!(
            "https://github.com/nats-io/nats-server/releases/download/v{NATS_VERSION}/nats-server-v{NATS_VERSION}-{platform}.tar.gz"
        );
        let status = tokio::process::Command::new("curl")
            .args([
                "--fail",
                "--show-error",
                "--silent",
                "--location",
                "--max-time",
                "120",
                "--output",
            ])
            .arg(archive.path())
            .arg(url)
            .status()
            .await?;
        if !status.success() {
            return Err("cannot acquire reviewed NATS artifact through the configured network route; use coord start --binary PATH with the pinned binary".into());
        }
        if hash(&fs::read(archive.path())?) != archive_hash {
            return Err("NATS download differs from its reviewed archive pin".into());
        }
        let output = tokio::process::Command::new("tar")
            .arg("-xOf")
            .arg(archive.path())
            .arg(format!(
                "nats-server-v{NATS_VERSION}-{platform}/nats-server"
            ))
            .output()
            .await?;
        if !output.status.success() || hash(&output.stdout) != binary_hash {
            return Err("cannot extract the pinned NATS executable".into());
        }
        fs::write(&destination, &output.stdout)?;
    }
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
    verify(&destination)?;
    Ok(destination)
}

pub fn record(root: &Path) -> Result<Option<Value>, Error> {
    crate::guest_commands::read_state(&directory(root)?.join("nats/process.json"))
}
async fn monitor(port: u16) -> Result<Value, Error> {
    monitor_path(port, "/varz").await
}

async fn monitor_path(port: u16, path: &str) -> Result<Value, Error> {
    let stream = tokio::time::timeout(
        Duration::from_secs(1),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await??;
    crate::native_client::send_json(
        stream,
        &format!("127.0.0.1:{port}"),
        path,
        "",
        hyper::Method::GET,
        Value::Null,
        Duration::from_secs(1),
    )
    .await
}
fn observed_ports(nats: &Path, pid: u32) -> Result<(u16, u16), Error> {
    let ports: Value =
        serde_json::from_slice(&fs::read(nats.join(format!("nats-server_{pid}.ports")))?)?;
    let port = |name: &str| -> Result<u16, Error> {
        ports[name]
            .as_array()
            .and_then(|ports| ports.first())
            .and_then(Value::as_str)
            .and_then(|endpoint| endpoint.parse::<hyper::Uri>().ok())
            .and_then(|endpoint| endpoint.port_u16())
            .filter(|port| *port > 0)
            .ok_or_else(|| format!("NATS did not report a valid {name} listener port").into())
    };
    Ok((port("nats")?, port("monitoring")?))
}

fn owned_ports(root: &Path, value: &Value) -> Result<Option<(u16, u16)>, Error> {
    if !same_process(value)? {
        return Ok(None);
    }
    let (pid, _) = identity(value)?;
    let nats = directory(root)?.join("nats");
    if !crate::host_platform::process_has_config_path(
        i64::from(pid),
        &nats.join(format!("bin/{NATS_VERSION}/nats-server")),
        &nats.join("server.conf"),
    ) {
        return Ok(None);
    }
    // NATS /varz has no PID and reports -1 for a dynamic monitor port.
    // Bind both observed endpoints to this process's owned ports file instead.
    let (client, monitor_port) = observed_ports(&nats, pid as u32)?;
    if value["client_port"] != client || value["monitor_port"] != monitor_port {
        return Ok(None);
    }
    Ok(Some((client, monitor_port)))
}

async fn verified(root: &Path, value: &Value) -> Result<bool, Error> {
    let Some((_, monitor_port)) = owned_ports(root, value)? else {
        return Ok(false);
    };
    let current = monitor(monitor_port).await?;
    Ok(current["server_name"] == value["server_name"]
        && current["server_name"].is_string()
        && current["port"] == value["client_port"])
}

// Only an explicit monitor response can refine a failed account query.
// The pinned broker can retain JetStream configuration in /varz while disabled.
pub async fn jetstream_disabled(root: &Path, saved: &Value) -> Option<bool> {
    if !verified(root, saved).await.ok()? {
        return None;
    }
    let port = u16::try_from(saved["monitor_port"].as_u64()?).ok()?;
    monitor_path(port, "/jsz").await.ok()?["disabled"].as_bool()
}

fn listener_ports(
    client: Option<u16>,
    monitor: Option<u16>,
    dynamic: bool,
) -> Result<(i32, i32), Error> {
    if client == Some(0) || monitor == Some(0) {
        return Err("Coord listener ports must be between 1 and 65535".into());
    }
    if client
        .zip(monitor)
        .is_some_and(|(client, monitor)| client == monitor)
    {
        return Err("Coord client and monitor ports must differ".into());
    }
    let client = client.map_or(if dynamic { -1 } else { 4222 }, i32::from);
    let monitor = monitor.map_or(if dynamic { -1 } else { 8222 }, i32::from);
    Ok((client, monitor))
}

pub async fn start(
    root: &Path,
    supplied: Option<&Path>,
    client_port: Option<u16>,
    monitor_port: Option<u16>,
) -> Result<Value, Error> {
    let dynamic = std::env::var_os("SAFEYOLO_NATS_TEST_INSTANCE").is_some();
    let (selected_client, selected_monitor) = listener_ports(client_port, monitor_port, dynamic)?;
    bootstrap(root)?;
    let data = directory(root)?;
    let nats = data.join("nats");
    fs::create_dir_all(&nats)?;
    fs::set_permissions(&nats, fs::Permissions::from_mode(0o700))?;
    let lock_path = nats.join("runtime.lock");
    let _lock =
        tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&lock_path))
            .await??;
    if let Some(saved) = record(root)?
        && same_process(&saved)?
    {
        if verified(root, &saved).await? {
            if client_port.is_some_and(|p| saved["client_port"] != p)
                || monitor_port.is_some_and(|p| saved["monitor_port"] != p)
            {
                return Err(format!(
                    "Coord is already running on client port {} and monitor port {}; stop this instance's Coord before changing listener ports",
                    saved["client_port"], saved["monitor_port"]
                )
                .into());
            }
            let mut saved = saved;
            let active =
                federation::configuration::configuration_active(root, &saved).unwrap_or(false);
            saved["configuration_active"] = json!(active);
            saved["restart_required"] = json!(!active);
            return Ok(saved);
        }
        return Err("a recorded NATS process is live but ownership is unverified; preserve it and inspect coord status before restarting".into());
    }
    if selected_client > 0 && selected_client == selected_monitor {
        return Err("Coord client and monitor ports must differ".into());
    }
    let executable = binary(root, supplied).await?;
    let credentials = nats.join("creds");
    if !credentials.exists() {
        atomic_write(
            &credentials,
            format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            )
            .as_bytes(),
            0o600,
        )?;
    }
    let password = zeroize::Zeroizing::new(fs::read_to_string(&credentials)?);
    if password.trim().is_empty() {
        return Err("NATS credential file is empty".into());
    }
    let server_name = format!("safeyolo-{}", uuid::Uuid::new_v4().simple());
    let federation = federation::nats::broker(root)?;
    if let Some(setup) = &federation {
        setup.verify_listener().await?;
    }
    let protection_check = federation
        .as_ref()
        .map(|setup| setup.validate(root))
        .transpose()?;
    let owner_credentials = nats.join("federation-creds");
    if federation.is_some() && !owner_credentials.exists() {
        atomic_write(
            &owner_credentials,
            format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            )
            .as_bytes(),
            0o600,
        )?;
    }
    let owner_password = zeroize::Zeroizing::new(if federation.is_some() {
        fs::read_to_string(&owner_credentials)?
    } else {
        String::new()
    });
    let instance = fs::read_to_string(root.join("data/instance_id"))?;
    let (authorization, transport_peers) = federation::nats::server_config(
        federation.as_ref(),
        instance.trim(),
        password.trim(),
        owner_password.trim(),
    )?;
    let listen = federation
        .as_ref()
        .map_or_else(|| "127.0.0.1".to_owned(), |setup| setup.listen.to_string());
    let jetstream = nats.join("jetstream");
    fs::create_dir_all(&jetstream)?;
    let config = nats.join("server.conf");
    atomic_write(&config,format!("host: {}\nport: {selected_client}\nhttp: 127.0.0.1:{selected_monitor}\nserver_name: {server_name}\nmax_payload: {COLLABORATION_MAX_ENVELOPE_BYTES}\nports_file_dir: {}\n{authorization}jetstream {{ store_dir: {}, max_file_store: 1073741824 }}\n",serde_json::to_string(&listen)?,serde_json::to_string(&nats.to_string_lossy())?,serde_json::to_string(&jetstream.to_string_lossy())?).as_bytes(),0o600)?;
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(nats.join("nats-server.log"))?;
    let mut command = tokio::process::Command::new(executable);
    command
        .arg("--config")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    federation::nats::upgrade_local_store(&jetstream)?;
    let mut child = command.spawn()?;
    let pid = child.id().ok_or("NATS has no PID")?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let result = async {
        while tokio::time::Instant::now() < deadline {
            if child.try_wait()?.is_some() {
                return Err("NATS exited during startup; inspect its owned log".into());
            }
            if let Ok((client, monitor_port)) = observed_ports(&nats, pid) {
                let token = crate::host_lifecycle::process_token(i64::from(pid))
                    .ok_or("NATS process identity is unavailable")?;
                let mut endpoint = federation.as_ref().map(|setup|setup.endpoint(client)).unwrap_or(federation::endpoint::Endpoint { mode:federation::endpoint::Mode::Loopback, url:format!("nats://127.0.0.1:{client}"),ca_file:None,ca_sha256:None,tailscale_node:None });
                endpoint.ca_sha256 = endpoint.ca_file.as_ref().map(|path|federation::tls_material::trust_hash(path)).transpose()?;
                let saved = json!({"pid":pid,"token":token,"server_name":server_name,"client_port":client,"monitor_port":monitor_port,"federation_peers":transport_peers,"local_endpoint":endpoint,"broker_configuration":federation,"protection":endpoint.security()?,"protection_check":protection_check});
                // Use the same process/server/endpoint check as reuse,
                // status, room clients and stop before publishing endpoints.
                if verified(root, &saved).await.unwrap_or(false) {
                    if (selected_client > 0 && selected_client != i32::from(client))
                        || (selected_monitor > 0 && selected_monitor != i32::from(monitor_port))
                    {
                        return Err("NATS reported listener ports different from the selected ports".into());
                    }
                    atomic_write(&nats.join("local-endpoint.json"), &serde_json::to_vec(&endpoint)?, 0o600)?;
                    let previous = nats.join("local-tls.json");
                    if previous.try_exists()? { fs::remove_file(previous)?; }
                    atomic_write(&nats.join("process.json"), &serde_json::to_vec(&saved)?, 0o600)?;
                    if dynamic {
                        atomic_write(&nats.join("test-endpoints.json"), &serde_json::to_vec(&saved)?, 0o600)?;
                    }
                    return Ok(saved);
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err("NATS did not become ready within eight seconds; inspect its owned log".into())
    }.await;
    if result.is_err() {
        child.kill().await?;
    }
    result
}

pub async fn stop(root: &Path) -> Result<Value, Error> {
    stop_managed(root, false).await
}

pub(crate) async fn stop_managed(root: &Path, force: bool) -> Result<Value, Error> {
    let path = directory(root)?.join("nats");
    let lock = path.join("runtime.lock");
    let _lock = if force {
        crate::host_platform::try_lock_host_state(&lock)?
    } else {
        crate::host_platform::lock_host_state_async(&lock).await?
    };
    let Some(saved) = record(root)? else {
        return Ok(json!({"state":"stopped"}));
    };
    if same_process(&saved)? {
        // A wedged monitor cannot answer /varz. Bind the recorded name to
        // the launch configuration in addition to the owned PID and ports.
        let owned = if force {
            owned_ports(root, &saved)?.is_some()
                && saved["server_name"].as_str().is_some_and(|name| {
                    let expected = format!("server_name: {name}");
                    fs::read_to_string(path.join("server.conf"))
                        .is_ok_and(|config| config.lines().any(|line| line == expected))
                })
        } else {
            verified(root, &saved).await.map_err(|error| {
                let command = crate::host_lifecycle::recovery_command().unwrap_or_else(|_|"safeyolo".into());
                format!("Cannot verify NATS readiness ({error}). If the monitor is stuck, run {command} stop --force to kill the locally verified proxy and managed NATS. Unsaved messages and active requests can be lost.")
            })?
        };
        if !owned {
            return Err("NATS ownership is unverified; no process was signalled".into());
        }
        service_process::stop(&saved, force, 4).await?;
    }
    fs::remove_file(path.join("process.json"))?;
    if path.join("test-endpoints.json").exists() {
        fs::remove_file(path.join("test-endpoints.json"))?;
    }
    let ports = path.join(format!("nats-server_{}.ports", saved["pid"]));
    if ports.exists() {
        fs::remove_file(ports)?;
    }
    Ok(json!({"state":"stopped"}))
}

pub async fn status(root: &Path) -> Result<Value, Error> {
    match record(root)? {
        None => Ok(json!({"state":"stopped"})),
        Some(saved) => {
            let state = match same_process(&saved) {
                Ok(false) => "stopped",
                Ok(true) if verified(root, &saved).await.unwrap_or(false) => "running",
                _ => "unknown",
            };
            let mut status = json!({"state":state,"process":saved,"next_action":if state=="unknown"{json!("inspect the owned NATS log and monitor; do not replace an unverified live process")}else{Value::Null}});
            if state == "running"
                && let Some(port) = saved["monitor_port"]
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
            {
                let varz = monitor(port).await.unwrap_or(Value::Null);
                let js = monitor_path(port, "/jsz").await.unwrap_or(Value::Null);
                status["broker"] = json!({"connections":varz["connections"],"total_connections":varz["total_connections"],"subscriptions":varz["subscriptions"],"slow_consumers":varz["slow_consumers"],
                        "jetstream":{"memory":js["memory"],"storage":js["storage"],"reserved_storage":js["reserved_storage"],"streams":js["streams"],"consumers":js["consumers"],"limits":varz["jetstream"]["config"]}});
            }
            status["delivery"] =
                crate::agent_api::coord::outbox::diagnostics(&directory(root)?.join("v0.db"))
                    .unwrap_or(json!({"availability":"unavailable"}));
            if let Ok(runtime) = crate::native_client::admin(
                &root.join("config.toml"),
                "/admin/coord/diagnostics",
                hyper::Method::GET,
                Value::Null,
                Duration::from_millis(500),
            )
            .await
            {
                status["runtime"] = runtime;
            }
            Ok(status)
        }
    }
}

/// Read native counters only from this instance's verified owned broker. Never
/// return its saved token, arbitrary subjects, account names or user content.
pub(crate) async fn resources(
    root: &Path,
    deep: bool,
    offset: usize,
    stream: Option<&str>,
) -> Value {
    let saved = match record(root) {
        Ok(Some(saved)) => saved,
        Ok(None) => return json!({"status":"not_configured"}),
        Err(_) => return json!({"status":"unavailable","source":"owned NATS record"}),
    };
    if !verified(root, &saved).await.unwrap_or(false) {
        return json!({"status":"unavailable","source":"owned NATS verification","reason":"saved process ownership, endpoints or monitoring could not be verified"});
    }
    let Some(port) = saved["monitor_port"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
    else {
        return json!({"status":"unavailable","source":"NATS monitoring"});
    };
    let varz = match monitor(port).await {
        Ok(v) if v["server_name"] == saved["server_name"] => v,
        _ => {
            return json!({"status":"unavailable","source":"NATS monitoring","reason":"monitor unavailable or broker identity changed"});
        }
    };
    let mut broker = json!({"status":"observed","version":varz["version"],"server_start":varz["start"],"process":saved["pid"].as_u64().and_then(|pid|u32::try_from(pid).ok()).map(crate::operator_stats::process::sample),
        "connections":varz["connections"],"subscriptions":varz["subscriptions"],"slow_consumers":varz["slow_consumers"],
        "in_bytes":varz["in_bytes"],"out_bytes":varz["out_bytes"],"in_messages":varz["in_msgs"],"out_messages":varz["out_msgs"],
        "max_pending_bytes":varz["max_pending"],"max_payload_bytes":varz["max_payload"]});
    broker["connections_page"] = match monitor_path(
        port,
        &format!("/connz?sort=pending&limit=32&offset={offset}"),
    )
    .await
    {
        Ok(v) => {
            json!({"status":"observed","total":v["total"],"offset":offset,"limit":32,"next_offset":v["total"].as_u64().filter(|total|*total>offset.saturating_add(32) as u64).map(|_|offset.saturating_add(32)),
            "clients":v["connections"].as_array().map(|items|items.iter().take(32).map(|c|json!({"id":c["cid"],"pending_bytes":c["pending_bytes"],"subscriptions":c["subscriptions"],"in_messages":c["in_msgs"],"out_messages":c["out_msgs"],"in_bytes":c["in_bytes"],"out_bytes":c["out_bytes"],"owner":"unresolved; connection IDs do not establish agent identity"})).collect::<Vec<_>>()),
            "limits":"First 32 clients sorted by pending bytes; omitted clients remain unmeasured."})
        }
        Err(_) => json!({"status":"unavailable"}),
    };
    // Even a nonempty /varz entry can be followed by /jsz reporting disabled.
    if varz["jetstream"]
        .as_object()
        .is_some_and(|js| !js.is_empty())
    {
        broker["jetstream"] = match monitor_path(port, "/jsz").await {
            Ok(v) if v["disabled"] == true => json!({"status":"disabled"}),
            Ok(v) => {
                json!({"status":"observed","memory_bytes":v["memory"],"file_bytes":v["storage"],"streams":v["streams"],"consumers":v["consumers"],"limits":v["config"],
                "meaning":"JetStream logical memory/file storage is distinct from broker RSS."})
            }
            Err(_) => json!({"status":"unavailable"}),
        };
        if deep && broker["jetstream"]["status"] == "observed" {
            broker["jetstream"]["detail"] = tokio::time::timeout(
                Duration::from_secs(5),
                resource_streams(root, offset, stream),
            )
            .await
            .unwrap_or_else(
                |_| json!({"status":"unavailable","reason":"bounded detail deadline elapsed"}),
            );
        }
    } else {
        broker["jetstream"] = json!({"status":"disabled"});
    }
    broker
}

async fn resource_streams(root: &Path, offset: usize, selected: Option<&str>) -> Value {
    use futures_util::StreamExt;
    let js = match jetstream(root).await {
        Ok(js) => js,
        Err(_) => return json!({"status":"unavailable"}),
    };
    // The native names APIs page names only. /jsz's account limit does not
    // bound per-account streams or consumers in NATS 2.14.5.
    let mut names = js
        .stream_names()
        .skip(if selected.is_some() { 0 } else { offset });
    let mut streams = Vec::new();
    let mut incomplete = false;
    while streams.len() < 16 {
        let name = if let Some(selected) = selected {
            if !streams.is_empty() {
                break;
            }
            selected.to_owned()
        } else {
            let Some(next) = names.next().await else {
                break;
            };
            let Ok(name) = next else {
                incomplete = true;
                break;
            };
            name
        };
        let stream = match js.get_stream(&name).await {
            Ok(stream) => stream,
            Err(_) => {
                incomplete = true;
                break;
            }
        };
        let info = stream.cached_info();
        let mut consumers = Vec::new();
        let mut names = stream
            .consumer_names()
            .skip(if selected.is_some() { offset } else { 0 });
        while consumers.len() < 32 {
            let Some(next) = names.next().await else {
                break;
            };
            let Ok(name) = next else {
                incomplete = true;
                break;
            };
            match stream.consumer_info(&name).await {
                Ok(c)=>consumers.push(json!({"name":name,"pending":c.num_pending,"ack_pending":c.num_ack_pending,"redelivered":c.num_redelivered,"waiting":c.num_waiting,"delivered_sequence":c.delivered.stream_sequence,"ack_floor_sequence":c.ack_floor.stream_sequence})),
                Err(_)=>{incomplete=true;break;},
            }
        }
        streams.push(json!({"name":name,"messages":info.state.messages,"bytes":info.state.bytes,
            "storage":info.config.storage,"max_bytes":info.config.max_bytes,"consumers_total":info.state.consumer_count,"consumers":consumers,
            "consumer_offset":if selected.is_some(){offset}else{0},"consumer_truncated":info.state.consumer_count>(if selected.is_some(){offset}else{0})+32}));
    }
    let more = selected.is_none() && names.next().await.is_some();
    json!({"status":if incomplete {"partial"}else{"observed"},"streams":streams,"offset":offset,"stream_limit":16,"consumer_limit_per_stream":32,
        "next_offset":more.then_some(offset.saturating_add(16)),"scope":"owned local JetStream account; no message content, filter subjects, credentials or client-supplied descriptions",
        "limits":"Names use native paged listings. Consumer detail is the first 32 per selected stream; larger consumer sets remain partial."})
}

pub(crate) async fn jetstream(root: &Path) -> Result<async_nats::jetstream::Context, Error> {
    let saved = record(root)?.ok_or("NATS is not running; run coord start")?;
    if !verified(root, &saved).await? {
        return Err("NATS ownership or readiness is unverified".into());
    }
    let port = saved["client_port"]
        .as_u64()
        .ok_or("NATS endpoint is missing")?;
    let (url, options) = federation::nats::local_options(
        &directory(root)?,
        format!("nats://127.0.0.1:{port}"),
        "safeyolo".into(),
        directory(root)?.join("nats/creds"),
    )
    .await?;
    let client = options
        .request_timeout(Some(Duration::from_secs(2)))
        .connect(url)
        .await?;
    Ok(async_nats::jetstream::new(client))
}

pub async fn create_room(root: &Path, name: &str) -> Result<Value, Error> {
    create_named_room(root, name, None, None).await
}

// The local deployment reference comes from adopted policy, never a portable
// manifest. Retain the origin with room registration so a lost reply or later
// preparation cannot turn a created room into a referenced room (or vice versa).
fn room_origin(
    connection: &Connection,
    deployment: &str,
    room: &str,
) -> Result<Option<Value>, Error> {
    let operation = hash(serde_json::to_string(&json!([deployment, room]))?.as_bytes());
    let source: Option<String> = connection.query_row(
        "SELECT outcome_json FROM coord_operations WHERE principal_kind='operator' AND principal_id='operator' AND operation_type='coord.project.room' AND operation_id=?1",
        [operation], |row|row.get(0),
    ).optional()?;
    source
        .map(|source| serde_json::from_str(&source).map_err(Into::into))
        .transpose()
}

fn retain_room_origin(
    connection: &Connection,
    deployment: Option<&str>,
    room: &str,
    id: &str,
    created: bool,
) -> Result<(), Error> {
    let Some(deployment) = deployment else {
        return Ok(());
    };
    if let Some(prior) = room_origin(connection, deployment, room)? {
        if prior["room_id"] != id {
            return Err(
                "project room identity changed; inspect its Coord owner before preparation".into(),
            );
        }
        return Ok(());
    }
    let request = serde_json::to_string(&json!([deployment, room]))?;
    let operation = hash(request.as_bytes());
    let result = json!({"deployment_id":deployment,"room":room,"room_id":id,"ownership":if created {"created"} else {"referenced"}});
    connection.execute(
        "INSERT INTO coord_operations(principal_kind,principal_id,operation_type,operation_id,request_hash,outcome_kind,outcome_json,created_at) VALUES('operator','operator','coord.project.room',?1,?1,'success',?2,?3)",
        params![operation,result.to_string(),now()],
    )?;
    Ok(())
}

pub(crate) fn project_room_origin(
    root: &Path,
    deployment: Option<&str>,
    room: &str,
) -> Result<Value, Error> {
    let deployment =
        deployment.ok_or("deployment origin is unavailable; inspect the retained adoption")?;
    let connection = open(root)?;
    let origin = room_origin(&connection, deployment, room)?
        .ok_or("room origin has not been recorded by project preparation")?;
    let id: String =
        connection.query_row("SELECT room_id FROM rooms WHERE name=?1", [room], |row| {
            row.get(0)
        })?;
    Ok(
        json!({"state":if origin["room_id"] == id {"current"} else {"stale"},"origin":origin,"current_room_id":id}),
    )
}

pub(crate) async fn create_named_room(
    root: &Path,
    name: &str,
    prepared_id: Option<&str>,
    deployment: Option<&str>,
) -> Result<Value, Error> {
    if name.trim().is_empty() {
        return Err("room name must be nonempty".into());
    }
    bootstrap(root)?;
    let lock = directory(root)?.join("rooms.lock");
    let _lock =
        tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&lock)).await??;
    let mut connection = open(root)?;
    if let Some(existing) = connection
        .query_row("SELECT room_id FROM rooms WHERE name=?1", [name], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
    {
        if prepared_id.is_none() || prepared_id == Some(existing.as_str()) {
            retain_room_origin(&connection, deployment, name, &existing, false)?;
            return Ok(json!({"room_id":existing,"room_name":name,"created":false}));
        }
        return Err("room already exists".into());
    }
    let id = prepared_id
        .map(str::to_owned)
        .unwrap_or_else(|| format!("rm-{}", uuid::Uuid::new_v4().simple()));
    let stream = format!("ROOM_{id}");
    let js = jetstream(root).await?;
    use async_nats::jetstream::stream::{Config, StorageType};
    js.get_or_create_stream(Config {
        name: stream.clone(),
        subjects: vec![format!("rooms.{id}")],
        storage: StorageType::File,
        max_bytes: -1,
        max_age: Duration::from_secs(7 * 24 * 60 * 60),
        max_message_size: if prepared_id.is_some() {
            COLLABORATION_MAX_ENVELOPE_BYTES as i32
        } else {
            2 * 1024 * 1024
        },
        max_messages: 100_000,
        duplicate_window: Duration::from_secs(120),
        ..Config::default()
    })
    .await?;
    // Match the existing operator room-create command: the creating host
    // operator can send and receive. Register the room and its operator grant
    // together; a failed grant must not leave an unusable room behind.
    let registered = (|| -> Result<(), Error> {
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO rooms(room_id,name,created_at) VALUES (?1,?2,?3)",
            params![id, name, now()],
        )?;
        transaction.execute("INSERT INTO coord_message_attention_projection(room_id,last_sequence,updated_at) VALUES(?1,0,?2)", params![id,now()])?;
        membership::change(
            &transaction,
            &id,
            "operator",
            "operator",
            &[],
            false,
            &uuid::Uuid::new_v4().simple().to_string(),
            None,
        )?;
        retain_room_origin(&transaction, deployment, name, &id, true)?;
        transaction.commit()?;
        Ok(())
    })();
    if let Err(error) = registered {
        js.delete_stream(stream).await.map_err(|cleanup| {
            format!("room registration failed ({error}); owned stream cleanup failed ({cleanup})")
        })?;
        return Err(error);
    }
    Ok(json!({"room_id":id,"room_name":name,"created":true}))
}

pub fn grant(
    config: &Path,
    room: &str,
    agent: &str,
    permissions: &[String],
    revoke: bool,
    operation_id: Option<&str>,
) -> Result<Value, Error> {
    let config = crate::native_config::read(config)?;
    let root = config
        .native_config_path
        .as_ref()
        .and_then(|p| p.parent())
        .ok_or("instance root is missing")?;
    bootstrap(root)?;
    let policy = fs::read_to_string(config.policy_file.ok_or("policy path is missing")?)?
        .parse::<toml_edit::DocumentMut>()?;
    let id = policy
        .get("agents")
        .and_then(|agents| agents.get(agent))
        .and_then(|a| a.get("agent_id"))
        .and_then(toml_edit::Item::as_str)
        .ok_or("agent identity is not configured")?;
    let mut connection = open(root)?;
    let transaction =
        connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let room_id: String =
        transaction.query_row("SELECT room_id FROM rooms WHERE name=?1", [room], |r| {
            r.get(0)
        })?;
    let generated = uuid::Uuid::new_v4().simple().to_string();
    let result = membership::change(
        &transaction,
        &room_id,
        "agent",
        id,
        permissions,
        revoke,
        operation_id.unwrap_or(&generated),
        None,
    )?;
    transaction.commit()?;
    Ok(result)
}

pub async fn run(config: &Path, arguments: &[String]) -> Result<(), Error> {
    let selected_arguments = crate::operator_output::without_json(arguments);
    let arguments = selected_arguments.as_slice();
    if arguments
        .first()
        .is_some_and(|kind| matches!(kind.as_str(), "completion-notes" | "proposals"))
    {
        let arguments = arguments
            .iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        return crate::factory_proposals::run_operator(config, &arguments).await;
    }
    if arguments
        .first()
        .is_some_and(|command| command == "dispatch-trigger")
    {
        return crate::dispatch::request::run(config, &arguments[1..]).await;
    }
    let root = config.parent().ok_or("instance root is missing")?;
    if let [kind, options @ ..] = arguments
        && matches!(kind.as_str(), "status" | "state")
        && !options.is_empty()
    {
        if options == ["--help"] {
            println!("{}", room_status::HELP);
            return Ok(());
        }
        let (room, json) = match options {
            [room] => (room, false),
            [room, flag] if flag == "--json" => (room, true),
            _ => return Err(room_status::HELP.into()),
        };
        let state = crate::native_client::admin(
            config,
            &format!(
                "/admin/coord/rooms/{}/state",
                crate::coord_tools::segment(room)
            ),
            hyper::Method::GET,
            Value::Null,
            Duration::from_secs(5),
        )
        .await?;
        if json || crate::operator_output::json_requested() {
            print!("{}", crate::operator_views::json_text(&state)?);
        } else if kind == "status" {
            print!("{}", room_status::summary(&state));
            let command = format!(
                "safeyolo --instance-dir {} coord work timeline {}",
                shlex::try_quote(&root.display().to_string())?,
                shlex::try_quote(room)?
            );
            println!(
                "{}",
                crate::cli_spec::template(
                    "timeline_journey",
                    "discover",
                    &[("timeline_command", &command)]
                )
            );
        } else {
            print!("{}", room_status::render(&state));
        }
        return Ok(());
    }
    let result = match arguments {
        [kind, arguments @ ..] if kind == "federation" => federation::run(root, arguments).await?,
        [kind, options @ ..] if kind == "work" && (options.is_empty() || options == ["--help"]) => {
            println!("{}", work_cli::HELP);
            return Ok(());
        }
        [kind, command, arguments @ ..] if kind == "work" && command == "timeline" => {
            return timeline_cli::run(root, arguments).await;
        }
        [kind, command, arguments @ ..] if kind == "work" && command == "watch" => {
            return watch_cli::run(config, arguments).await;
        }
        [kind, arguments @ ..] if kind == "work" => work_cli::run(root, arguments).await?,
        [kind, options @ ..]
            if kind == "records" && (options.is_empty() || options == ["--help"]) =>
        {
            println!("{}", crate::cli_spec::usage::COORD_RECORDS);
            return Ok(());
        }
        [kind, arguments @ ..] if kind == "records" => records_cli::run(root, arguments)?,
        [kind, options @ ..]
            if kind == "signal" && (options.is_empty() || options == ["--help"]) =>
        {
            println!("{}", signals_cli::HELP);
            return Ok(());
        }
        [kind, arguments @ ..] if kind == "signal" => signals_cli::run(root, arguments)?,
        [kind, options @ ..]
            if kind == "inventory" && (options.is_empty() || options == ["--help"]) =>
        {
            println!("{}", inventory::HELP);
            return Ok(());
        }
        [kind, arguments @ ..] if kind == "inventory" => inventory::run(root, arguments)?,
        [kind, options @ ..] if kind == "start" => {
            let mut binary = None;
            let mut client = None;
            let mut monitor = None;
            let mut options = options.iter();
            while let Some(option) = options.next() {
                match option.as_str() {
                    "--binary" => {
                        let value = options.next().ok_or("--binary requires a path")?;
                        if binary.replace(Path::new(value)).is_some() {
                            return Err("duplicate --binary option".into());
                        }
                    }
                    "--client-port" | "--monitor-port" => {
                        let port = options
                            .next()
                            .and_then(|value| value.parse::<u16>().ok())
                            .filter(|p| *p > 0)
                            .ok_or_else(|| {
                                format!("{option} requires a port between 1 and 65535")
                            })?;
                        let selected = if option == "--client-port" {
                            &mut client
                        } else {
                            &mut monitor
                        };
                        if selected.replace(port).is_some() {
                            return Err(format!("duplicate {option} option").into());
                        }
                    }
                    _ => return Err(format!("unknown coord start option: {option}").into()),
                }
            }
            start(root, binary, client, monitor).await?
        }
        [kind] if kind == "stop" => stop(root).await?,
        [kind] if kind == "status" => status(root).await?,
        [room, kind, name] if room == "room" && kind == "create" => create_room(root, name).await?,
        [room, kind] if room == "room" && kind == "list" => {
            bootstrap(root)?;
            let connection = open(root)?;
            let mut statement =
                connection.prepare("SELECT r.room_id,r.name,(SELECT COUNT(*) FROM (SELECT m.principal_kind,m.principal_id FROM memberships m WHERE m.room_id=r.room_id AND m.revoked_at IS NULL GROUP BY m.principal_kind,m.principal_id)) FROM rooms r ORDER BY r.name")?;
            let rows = statement
                .query_map([], |r| {
                    Ok(json!({"room_id":r.get::<_,String>(0)?,"room_name":r.get::<_,String>(1)?,"members":r.get::<_,i64>(2)?}))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            json!({"rooms":rows})
        }
        [kind, room, agent, options @ ..] if matches!(kind.as_str(), "grant" | "revoke") => {
            let mut permissions = Vec::new();
            let mut operation_id = None;
            let mut options = options.iter();
            while let Some(option) = options.next() {
                if option == "--operation-id" {
                    if operation_id.is_some() {
                        return Err("duplicate --operation-id".into());
                    }
                    operation_id = Some(
                        options
                            .next()
                            .ok_or("--operation-id requires a value")?
                            .as_str(),
                    );
                } else if kind == "grant" && !option.starts_with('-') {
                    permissions.push(option.clone());
                } else {
                    return Err(format!("unknown coord {kind} option: {option}").into());
                }
            }
            let mut receipt = grant(
                config,
                room,
                agent,
                &permissions,
                kind == "revoke",
                operation_id,
            )?;
            receipt["room_name"] = json!(room);
            receipt["agent"] = json!(agent);
            receipt
        }
        [help] if help == "--help" => {
            print_help_with_cli("", "", "", "");
            return Ok(());
        }
        _ => return Err(crate::cli_spec::usage::COORD.into()),
    };
    crate::operator_output::coord(&result)?;
    Ok(())
}

pub fn signals_help() -> &'static str {
    signals_cli::HELP
}

pub fn print_help_with_cli(
    coord_help: &str,
    brief_help: &str,
    catch_up_help: &str,
    mattermost_help: &str,
) {
    println!("{LIFECYCLE_HELP}");
    if !coord_help.is_empty() {
        println!("{coord_help}");
    }
    if !brief_help.is_empty() {
        println!("{brief_help}");
    }
    if !catch_up_help.is_empty() {
        println!("{catch_up_help}");
    }
    println!("{}", room_status::HELP);
    println!("{}", crate::factory_proposals::HELP);
    println!("{}", crate::dispatch::request::HELP);
    if !mattermost_help.is_empty() {
        println!("{mattermost_help}");
    }
    println!("{}", federation::HELP);
}

// Factory uses the same room and membership tables as all Coord callers.
pub(crate) async fn ensure_factory_rooms(
    config: &Path,
    room: &str,
    agents: &[String],
) -> Result<(), Error> {
    let root = config.parent().ok_or("instance root is missing")?;
    let mut rooms = vec![room.to_owned()];
    rooms.extend(agents.iter().map(|agent| format!("{agent}-agent")));
    for name in rooms {
        let exists: bool = open(root)?.query_row(
            "SELECT EXISTS(SELECT 1 FROM rooms WHERE name=?1)",
            [&name],
            |row| row.get(0),
        )?;
        if !exists {
            create_room(root, &name).await?;
        }
        let mut connection = open(root)?;
        let transaction =
            connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let id: String =
            transaction.query_row("SELECT room_id FROM rooms WHERE name=?1", [&name], |row| {
                row.get(0)
            })?;
        let current:Option<String>=transaction.query_row("SELECT permissions FROM memberships WHERE room_id=?1 AND principal_kind='operator' AND principal_id='operator' AND revoked_at IS NULL ORDER BY granted_at DESC LIMIT 1",[&id],|row|row.get(0)).optional()?;
        if !current.as_deref().is_some_and(|permissions| {
            ["send", "receive"].iter().all(|required| {
                permissions
                    .split(',')
                    .any(|permission| permission == *required)
            })
        }) {
            membership::change(
                &transaction,
                &id,
                "operator",
                "operator",
                &[],
                false,
                &uuid::Uuid::new_v4().simple().to_string(),
                None,
            )?;
        }
        transaction.commit()?;
        for agent in agents
            .iter()
            .filter(|agent| name == room || name == format!("{agent}-agent"))
        {
            grant(config, &name, agent, &[], false, None)?;
        }
    }
    Ok(())
}

pub(crate) fn factory_access(root: &Path, room: &str, agent_id: &str) -> Result<(), Error> {
    let connection = open(root)?;
    let room_id: String = connection
        .query_row("SELECT room_id FROM rooms WHERE name=?1", [room], |row| {
            row.get(0)
        })
        .map_err(|error| format!("room {room}: {error}"))?;
    for (kind, id) in [("operator", "operator"), ("agent", agent_id)] {
        let permissions = membership::effective(&connection, &room_id)?
            .into_iter()
            .find(|m| m.participant.principal_kind == kind && m.participant.principal_id == id)
            .map(|m| m.participant.permissions);
        for required in ["send", "receive"] {
            if !permissions
                .as_ref()
                .is_some_and(|p| p.iter().any(|p| p == required))
            {
                return Err(format!("room {room}: {kind} {id} missing {required} permission; factory prepare repairs declared grants after stopping roles").into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod retirement_tests {
    use super::*;

    #[test]
    fn retained_agent_references_include_collaboration_without_changing_the_store() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        fs::create_dir_all(data.join("coord")).unwrap();
        fs::write(
            root.path().join("config.toml"),
            format!("data_dir = {}\n", serde_json::to_string(&data).unwrap()),
        )
        .unwrap();
        let store = data.join("coord/v0.db");
        let connection = Connection::open(&store).unwrap();
        for schema in [
            include_str!("coord_schema.sql"),
            include_str!("coord_work_schema.sql"),
            include_str!("coord_membership_grants.sql"),
        ] {
            connection.execute_batch(schema).unwrap();
        }
        connection
            .pragma_update(None, "user_version", SCHEMA_VERSION)
            .unwrap();
        for room in [
            "direct-only",
            "issued-only",
            "collaboration-only",
            "shared",
            "other-only",
        ] {
            connection
                .execute(
                    "INSERT INTO rooms(room_id,name,created_at) VALUES(?1,?1,1)",
                    [room],
                )
                .unwrap();
        }
        for (room, agent) in [
            ("direct-only", "ag-selected"),
            ("shared", "ag-selected"),
            ("other-only", "ag-other"),
        ] {
            connection.execute("INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at) VALUES(?1,'agent',?2,'receive',1)", [room, agent]).unwrap();
        }
        for (room, agent) in [
            ("issued-only", "ag-selected"),
            ("shared", "ag-selected"),
            ("other-only", "ag-other"),
        ] {
            connection.execute("INSERT INTO coord_membership_grants(approval_id,room_id,agent_id,permissions,granted_at,issued_json,authority_digest,policy_file,identity_root) VALUES(?1,?1,?2,'receive',1,'{}','digest','policy.toml','root')", [room, agent]).unwrap();
        }
        for (index, (room, agent)) in [
            ("collaboration-only", "ag-selected"),
            ("shared", "ag-selected"),
            ("shared", "ag-selected"),
            ("other-only", "ag-other"),
        ]
        .into_iter()
        .enumerate()
        {
            // Retirement inventories retained records, including expired or
            // revoked grants, rather than claiming they still grant access.
            connection.execute("INSERT INTO coord_collaboration_grants(approval_id,room_id,agent_id,agent_name,granted_at,authority_digest,receipt_json,policy_file,identity_root,expires_at,revoked_at) VALUES(?1,?2,?3,'selected',1,'digest','{}','policy.toml','root','2000-01-01T00:00:00Z',2)", params![format!("collaboration-{index}"), room, agent]).unwrap();
        }
        drop(connection);
        let before = fs::read(&store).unwrap();
        let references = agent_references(root.path(), "ag-selected").unwrap();
        assert_eq!(references["state"], "observed");
        assert_eq!(
            references["membership_records"],
            json!(["collaboration-only", "direct-only", "issued-only", "shared"])
        );
        assert_eq!(fs::read(&store).unwrap(), before);
    }
}
