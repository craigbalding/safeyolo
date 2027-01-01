//! Guided, directional handoffs using the existing protected NATS operations.
use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rusqlite::OptionalExtension as _;
use safeyolo_proxy::coord_rooms::federation::{
    self,
    endpoint::{self, Mode},
    nats, tls_material,
};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    schema: String,
    owner: Identity,
    source: Identity,
    mode: Mode,
    url: String,
    tailscale_node: Option<String>,
    // Public certificates only; private broker/CA keys never enter a handoff.
    ca_pem: Option<String>,
}

fn human(state: &str, fields: &[(&str, &str)]) -> String {
    safeyolo_proxy::cli_spec::template("connection", state, fields)
}
fn command() -> Result<String, Error> {
    safeyolo_proxy::host_lifecycle::current_instance_command()
}
fn protection(mode: Mode) -> &'static str {
    match mode {
        Mode::Tls => "TLS",
        Mode::Tailscale => "Tailscale",
        Mode::Loopback => "loopback",
    }
}
async fn federation(root: &Path, args: &[String]) -> Result<Value, Error> {
    federation::run(root, args).await
}

fn private_directory(path: &Path) -> Result<(), Error> {
    if !path.try_exists()? {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
    }
    safeyolo_proxy::coord_setup::safe(path, true, Some(0o700))?;
    Ok(())
}

fn saved_broker(root: &Path) -> Result<Option<nats::Broker>, Error> {
    let path = root.join("coord-federation.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    // Expired TLS input must remain editable. Validation belongs to broker check.
    let mut broker: nats::Broker = serde_json::from_value(read_json_file(&path)?)?;
    for path in [
        &mut broker.cert_file,
        &mut broker.key_file,
        &mut broker.ca_file,
    ]
    .into_iter()
    .flatten()
    {
        if path.is_relative() {
            *path = root.join(&*path);
        }
    }
    for peer in &mut broker.peers {
        if peer.credential_file.is_relative() {
            peer.credential_file = root.join(&peer.credential_file);
        }
    }
    Ok(Some(broker))
}

fn days(label: &str, default: &str) -> Result<i64, Error> {
    let days = ask(label, default)?.parse::<i64>()?;
    if days <= 0 {
        return Err("certificate lifetime must be positive".into());
    }
    Ok(days)
}

fn expiry(days: i64) -> Result<time::OffsetDateTime, Error> {
    let seconds = days
        .checked_mul(86400)
        .ok_or("certificate lifetime exceeds the supported timestamp range")?;
    time::OffsetDateTime::now_utc()
        .checked_add(time::Duration::seconds(seconds))
        .ok_or_else(|| "certificate lifetime exceeds the supported timestamp range".into())
}

fn material(root: &Path, broker: &mut nats::Broker) -> Result<(), Error> {
    let names = words(&ask(
        label("label_broker_certificate_names_ips"),
        &broker
            .local_server_name
            .clone()
            .unwrap_or_else(|| broker.listen.to_string()),
    )?);
    broker.local_server_name = Some(ask(
        label("label_local_broker_tls_name"),
        names.first().ok_or("select a certificate name")?,
    )?);
    broker.server_names = names.clone();
    let default = if broker.cert_file.is_some() {
        "reuse"
    } else {
        "generate"
    };
    let action = safeyolo_proxy::cli_spec::choose(
        "connection",
        "tls_material",
        &[("default", default)],
        Some(default),
    )?
    .ok_or(safeyolo_proxy::terminal_input::Cancelled)?;
    match action.as_str() {
        "reuse" => {}
        "import" => {
            println!(
                "Select files on this broker's host. Keep the certificate's private key here. The interception CA/key cannot be used."
            );
            broker.cert_file = Some(
                PathBuf::from(ask(label("label_broker_certificate_chain_pem"), "")?)
                    .canonicalize()?,
            );
            broker.key_file = Some(
                PathBuf::from(ask(label("label_broker_private_key_pem"), "")?).canonicalize()?,
            );
            broker.ca_file =
                Some(PathBuf::from(ask(label("label_trusted_broker_ca_pem"), "")?).canonicalize()?);
        }
        "generate" | "renew" => {
            let parent = root.join("data/broker-tls");
            private_directory(&parent)?;
            let staging = tempfile::Builder::new()
                .prefix("material-")
                .tempdir_in(&parent)?;
            let ca_key;
            let mut ca_params = None;
            let mut ca_der = None;
            let mut old_ca = None;
            if action == "generate" {
                let mut params = CertificateParams::default();
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
                params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
                params.not_after =
                    expiry(days(label("label_dedicated_ca_lifetime_in_days"), "3650")?)?;
                params
                    .distinguished_name
                    .push(rcgen::DnType::CommonName, "SafeYolo dedicated broker CA");
                let key = KeyPair::generate()?;
                let ca = params.self_signed(&key)?;
                write_new(&staging.path().join("ca.pem"), ca.pem().as_bytes())?;
                write_new(
                    &staging.path().join("ca.key"),
                    key.serialize_pem().as_bytes(),
                )?;
                ca_key = key;
                ca_params = Some(params);
            } else {
                let ca = broker
                    .ca_file
                    .as_ref()
                    .ok_or("no saved broker CA; select import or generate")?
                    .canonicalize()?;
                let default_key = ca.with_extension("key");
                let key = PathBuf::from(ask(
                    label(
                        "label_owner_held_ca_signing_key_organizational_renewal_can_use_import_instead",
                    ),
                    &default_key.to_string_lossy(),
                )?);
                ca_der = tls_material::certificates(&ca)?.into_iter().next();
                ca_key = KeyPair::from_pem(&fs::read_to_string(key)?)?;
                old_ca = Some(ca);
            }
            let issuer = if let Some(params) = &ca_params {
                Issuer::from_params(params, &ca_key)
            } else {
                Issuer::from_ca_cert_der(ca_der.as_ref().ok_or("missing CA certificate")?, &ca_key)?
            };
            let key = KeyPair::generate()?;
            let mut params = CertificateParams::new(names)?;
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
            params.not_after = expiry(days(label("label_broker_leaf_lifetime_in_days"), "365")?)?;
            write_new(
                &staging.path().join("broker.pem"),
                params.signed_by(&key, &issuer)?.pem().as_bytes(),
            )?;
            write_new(
                &staging.path().join("broker.key"),
                key.serialize_pem().as_bytes(),
            )?;
            let directory = staging.keep();
            broker.cert_file = Some(directory.join("broker.pem"));
            broker.key_file = Some(directory.join("broker.key"));
            broker.ca_file = Some(old_ca.unwrap_or_else(|| directory.join("ca.pem")));
            println!(
                "Dedicated material retained on this owner at {}. If interrupted before apply, select import and these files on return. Private keys were not exported.",
                safe(&directory.to_string_lossy())
            );
        }
        _ => return Err("select generate, renew, import or reuse".into()),
    }
    // Existing validation checks current expiry, names, key matching and separation.
    let mut names = broker.server_names.clone();
    names.push(
        broker
            .local_server_name
            .clone()
            .ok_or("local TLS name missing")?,
    );
    let result = tls_material::validate(
        broker
            .cert_file
            .as_deref()
            .ok_or("broker certificate missing")?,
        broker.key_file.as_deref().ok_or("broker key missing")?,
        broker.ca_file.as_deref().ok_or("broker CA missing")?,
        &names,
    )?;
    println!(
        "Certificate valid from {} until {}",
        safe(text(&result["not_before"])),
        safe(text(&result["not_after"]))
    );
    Ok(())
}

async fn broker(root: &Path) -> Result<(), Error> {
    let owner = identity(root)?;
    println!(
        "{}",
        human(
            "destination",
            &[
                ("owner", &owner.instance_id),
                ("root", &safeyolo_proxy::operator_output::path(&owner.root))
            ]
        )
    );
    let source = choose_identity(
        root,
        "Source instance root or authenticated public identity file",
    )?;
    if source.instance_id == owner.instance_id {
        return Err(human("self", &[]).into());
    }
    let before = saved_broker(root)?;
    println!("{}", human("protection", &[]));
    let default = before
        .as_ref()
        .map(|broker| match broker.mode {
            Mode::Tls => "t",
            Mode::Tailscale => "n",
            Mode::Loopback => "l",
        })
        .unwrap_or("t");
    let mode = match safeyolo_proxy::cli_spec::choose(
        "connection",
        "protection",
        &[("default", default)],
        Some(default),
    )?
    .as_deref()
    {
        Some("t") => Mode::Tls,
        Some("n") => Mode::Tailscale,
        Some("l") => Mode::Loopback,
        _ => return Err(safeyolo_proxy::terminal_input::Cancelled.into()),
    };
    let mut broker = before.clone().unwrap_or(nats::Broker {
        mode,
        listen: "127.0.0.1".parse()?,
        cert_file: None,
        key_file: None,
        ca_file: None,
        ca_sha256: None,
        local_server_name: None,
        server_names: Vec::new(),
        tailscale_node: None,
        peers: Vec::new(),
    });
    broker.mode = mode;
    let tailscale = if mode == Mode::Tailscale {
        let status = safeyolo_proxy::tailnet::tailscale_json(&["status", "--json"]).await?;
        let node = status["Self"]["ID"]
            .as_str()
            .ok_or("this host's Tailscale identity is unavailable")?
            .to_owned();
        let addresses = strings(&status["Self"]["TailscaleIPs"]);
        println!(
            "This host's Tailscale node: {} ({}). Assigned addresses: {}",
            safe(&node),
            safe(text(&status["Self"]["DNSName"])),
            safe(&addresses)
        );
        Some((
            node,
            words(&addresses)
                .into_iter()
                .next()
                .ok_or("no assigned Tailscale address")?,
        ))
    } else {
        None
    };
    broker.listen = ask(
        label("label_broker_listen_ip_address_only_this_explicit_selection_changes_the_listener"),
        &tailscale
            .as_ref()
            .map(|(_, address)| address.clone())
            .unwrap_or_else(|| broker.listen.to_string()),
    )?
    .parse()?;
    broker.tailscale_node = tailscale.map(|(node, _)| node);
    if mode == Mode::Tls {
        material(root, &mut broker)?;
    } else {
        broker.cert_file = None;
        broker.key_file = None;
        broker.ca_file = None;
        broker.ca_sha256 = None;
        broker.local_server_name = None;
        broker.server_names.clear();
    }
    let data = root.join("data/federation");
    private_directory(&data)?;
    let old_peer = broker
        .peers
        .iter()
        .find(|p| p.instance_id == source.instance_id)
        .cloned();
    let rotate_credential = old_peer.is_some()
        && yes(
            label(
                "label_rotate_this_source_s_broker_credential_old_support_approval_grants_then_need_an_explicit_new_grant",
            ),
            false,
        )?;
    let credential = if !rotate_credential {
        old_peer.as_ref().map(|p| p.credential_file.clone())
    } else {
        None
    }
    .unwrap_or_else(|| data.join(format!("peer-{}.token", uuid::Uuid::new_v4().simple())));
    if !credential.try_exists()? {
        federation(
            root,
            &[
                "credential".into(),
                credential.to_string_lossy().into_owned(),
            ],
        )
        .await?;
        println!(
            "Scoped peer credential created on this owner. Rerunning setup reuses the saved peer credential."
        );
    }
    broker.peers.retain(|p| p.instance_id != source.instance_id);
    broker.peers.push(nats::Peer {
        instance_id: source.instance_id.clone(),
        credential_file: credential.clone(),
    });
    let status = safeyolo_coord_runtime::coord_rooms::status(root).await?;
    let port = ask(
        label("label_broker_client_port"),
        &status["process"]["client_port"]
            .as_u64()
            .unwrap_or(4222)
            .to_string(),
    )?
    .parse::<u16>()?;
    if port == 0 {
        return Err("select a nonzero port".into());
    }
    let url = ask(
        label("label_source_visible_broker_url"),
        &broker.endpoint(port).url,
    )?;
    let endpoint = endpoint::Endpoint {
        mode,
        url: url.clone(),
        ca_file: broker.ca_file.clone(),
        ca_sha256: None,
        tailscale_node: broker.tailscale_node.clone(),
    };
    endpoint.origin()?;
    if mode == Mode::Tls {
        tls_material::validate(
            broker.cert_file.as_deref().unwrap(),
            broker.key_file.as_deref().unwrap(),
            broker.ca_file.as_deref().unwrap(),
            &[endpoint
                .origin()?
                .host()
                .ok_or("endpoint name missing")?
                .trim_matches(['[', ']'])
                .to_owned()],
        )?;
    }
    let changed_ca = before
        .as_ref()
        .and_then(|b| b.ca_sha256.as_deref())
        .zip(
            broker
                .ca_file
                .as_ref()
                .map(|p| tls_material::trust_hash(p))
                .transpose()?,
        )
        .is_some_and(|(old, new)| old != new);
    println!(
        "{}",
        human(
            "review",
            &[
                ("source", &source.instance_id),
                ("owner", &owner.instance_id),
                (
                    "before",
                    &before.as_ref().map_or_else(
                        || "loopback default".into(),
                        |broker| format!("{} ({})", broker.listen, protection(broker.mode))
                    )
                ),
                ("listen", &broker.listen.to_string()),
                ("client_port", &port.to_string()),
                ("protection", protection(mode)),
                ("endpoint", &url),
                (
                    "validation",
                    match mode {
                        Mode::Tls => "certificate names, key, expiry and dedicated CA validated",
                        Mode::Tailscale =>
                            "current assigned address and stable Tailscale node verified; tailnet policy unchanged",
                        Mode::Loopback => "same-host loopback only; unsuitable for a remote source",
                    }
                )
            ]
        )
    );
    if mode == Mode::Tls {
        println!(
            "{}",
            human(
                "ca",
                &[
                    (
                        "digest",
                        &broker
                            .ca_file
                            .as_ref()
                            .map(|path| tls_material::trust_hash(path))
                            .transpose()?
                            .unwrap_or_else(|| "unavailable".into())
                    ),
                    (
                        "change",
                        if changed_ca {
                            "yes; other source routes need this CA before reconnecting"
                        } else if before
                            .as_ref()
                            .and_then(|broker| broker.ca_sha256.as_ref())
                            .is_none()
                        {
                            "no prior selected CA"
                        } else {
                            "no"
                        }
                    )
                ]
            )
        );
    }
    println!(
        "{}",
        human(
            "credential",
            &[
                (
                    "change",
                    &if rotate_credential {
                        "rotated; old grants remain invalid until explicitly granted again".into()
                    } else {
                        format!("scoped to {}; no automatic expiry", source.instance_id)
                    }
                ),
                ("owner", &owner.instance_id)
            ]
        )
    );
    println!("{}", human("choices", &[]));
    let mut input = tempfile::NamedTempFile::new_in(&data)?;
    input.write_all(&serde_json::to_vec(&broker)?)?;
    let mut check = vec![
        "broker".into(),
        "check".into(),
        input.path().to_string_lossy().into_owned(),
    ];
    if changed_ca {
        check.push("--rotate-trust".into());
    }
    let preview = federation(root, &check).await?;
    loop {
        match safeyolo_proxy::cli_spec::choose("configure", "apply", &[], None)?.as_deref() {
            Some("a") => break,
            Some("d") => {
                safeyolo_proxy::operator_output::evidence(&serde_json::to_value(&broker)?, 2);
                safeyolo_proxy::operator_output::evidence(&preview["protection"], 2);
            }
            _ => {
                println!(
                    "{}",
                    human(
                        "cancelled",
                        &[("owner", &owner.instance_id), ("command", &command()?)]
                    )
                );
                return Ok(());
            }
        }
    }
    check[1] = "apply".into();
    federation(root, &check).await?;
    // Separate durable steps are intentionally observable after interruption.
    // Reusing the same token is idempotent and does not advance trust epochs.
    let trust = federation(
        root,
        &[
            "trust".into(),
            source.instance_id.clone(),
            credential.to_string_lossy().into_owned(),
        ],
    )
    .await?;
    let _ = trust;
    println!("{}", human("saved", &[]));
    let output = PathBuf::from(ask(
        label("label_private_handoff_directory"),
        &data
            .join(format!("handoff-{}", uuid::Uuid::new_v4().simple()))
            .to_string_lossy(),
    )?);
    if output.try_exists()? {
        return Err("handoff directory already exists; choose a new path. Saved owner steps remain; do not overwrite another handoff".into());
    }
    private_directory(&output)?;
    fs::copy(&credential, output.join("credential"))?;
    fs::set_permissions(output.join("credential"), fs::Permissions::from_mode(0o600))?;
    let ca_pem = broker
        .ca_file
        .as_ref()
        .map(fs::read_to_string)
        .transpose()?;
    let handoff = Handoff {
        schema: "safeyolo.connection-handoff/v1".into(),
        owner,
        source,
        mode,
        url,
        tailscale_node: broker.tailscale_node,
        ca_pem,
    };
    write_new(
        &output.join("connection.json"),
        &serde_json::to_vec_pretty(&handoff)?,
    )?;
    println!(
        "{}",
        human(
            "handoff",
            &[
                ("path", &safeyolo_proxy::operator_output::path(&output)),
                ("source", &handoff.source.instance_id),
                ("owner", &handoff.owner.instance_id),
                ("command", &command()?),
                ("client_port", &port.to_string()),
                (
                    "monitor_port",
                    &status["process"]["monitor_port"]
                        .as_u64()
                        .unwrap_or(8222)
                        .to_string()
                )
            ]
        )
    );
    Ok(())
}

async fn import(root: &Path) -> Result<(), Error> {
    let local = identity(root)?;
    println!(
        "Use only a handoff received through an authenticated administrative channel. This pins its destination identity and owning root; filenames do not authenticate it."
    );
    let directory = PathBuf::from(ask(label("label_private_handoff_directory"), "")?);
    let handoff: Handoff =
        serde_json::from_value(read_json_file(&directory.join("connection.json"))?)?;
    validate_identity(&handoff.owner)?;
    validate_identity(&handoff.source)?;
    if handoff.schema != "safeyolo.connection-handoff/v1"
        || handoff.source.instance_id != local.instance_id
    {
        return Err("handoff is not addressed to this durable source instance".into());
    }
    let name = ask(label("label_saved_home_route_name"), "primary")?;
    let data = root.join("data/federation");
    private_directory(&data)?;
    let staging = tempfile::Builder::new()
        .prefix("received-")
        .tempdir_in(&data)?;
    let credential = zeroize::Zeroizing::new(fs::read(directory.join("credential"))?);
    write_new(&staging.path().join("credential"), &credential)?;
    if let Some(pem) = &handoff.ca_pem {
        write_new(&staging.path().join("ca.pem"), pem.as_bytes())?;
    }
    let endpoint = endpoint::Endpoint {
        mode: handoff.mode,
        url: handoff.url.clone(),
        ca_file: handoff
            .ca_pem
            .as_ref()
            .map(|_| staging.path().join("ca.pem")),
        ca_sha256: None,
        tailscale_node: handoff.tailscale_node.clone(),
    };
    endpoint.origin()?;
    let conn = safeyolo_proxy::coord_rooms::open(root)?;
    let old: Option<(String, String, Option<String>)> = conn
        .query_row(
            "SELECT instance_id,url,trust_hash FROM coord_federation_homes WHERE name=?1",
            [&name],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let trust = endpoint
        .ca_file
        .as_ref()
        .map(|p| tls_material::trust_hash(p))
        .transpose()?;
    let rotate = old
        .as_ref()
        .and_then(|v| v.2.as_ref())
        .zip(trust.as_ref())
        .is_some_and(|(a, b)| a != b);
    println!(
        "{}",
        human(
            "import_review",
            &[
                ("source", &local.instance_id),
                ("root", &safeyolo_proxy::operator_output::path(&local.root)),
                ("owner", &handoff.owner.instance_id),
                (
                    "destination_root",
                    &safeyolo_proxy::operator_output::path(&handoff.owner.root)
                ),
                ("name", &name),
                (
                    "before",
                    &old.as_ref().map_or_else(
                        || "none".into(),
                        |value| format!("{} at {}", value.0, value.1)
                    )
                ),
                ("endpoint", &handoff.url),
                ("protection", protection(handoff.mode)),
                (
                    "change",
                    if rotate {
                        "yes; other source routes need the new CA"
                    } else if old.is_none() {
                        "no prior selected CA"
                    } else {
                        "no"
                    }
                )
            ]
        )
    );
    loop {
        match safeyolo_proxy::cli_spec::choose("configure", "apply", &[], None)?.as_deref() {
            Some("a") => break,
            Some("d") => {
                safeyolo_proxy::operator_output::evidence(&serde_json::to_value(&handoff)?, 2)
            }
            _ => {
                println!(
                    "{}",
                    human(
                        "import_cancelled",
                        &[("name", &name), ("command", &command()?)]
                    )
                );
                return Ok(());
            }
        }
    }
    let staged = staging.keep();
    let mut args = vec![
        "home".into(),
        name.clone(),
        handoff.owner.instance_id,
        match handoff.mode {
            Mode::Tls => "tls",
            Mode::Tailscale => "tailscale",
            Mode::Loopback => "loopback",
        }
        .into(),
        handoff.url,
    ];
    match handoff.mode {
        Mode::Tls => args.push(staged.join("ca.pem").to_string_lossy().into_owned()),
        Mode::Tailscale => args.push(
            handoff
                .tailscale_node
                .ok_or("missing stable Tailscale node")?,
        ),
        Mode::Loopback => {}
    }
    args.push(staged.join("credential").to_string_lossy().into_owned());
    if rotate {
        args.push("--rotate-trust".into());
    }
    federation(root, &args).await?;
    println!("{}", human("route_saved", &[("name", &name)]));
    show_check(&federation(root, &["check".into(), name]).await?)
}

fn show_check(value: &Value) -> Result<(), Error> {
    let authenticated = value["broker_authentication"] == "authenticated";
    if let Some(name) = value["home"].as_str() {
        println!(
            "{}",
            human(
                "route_status",
                &[
                    ("name", name),
                    (
                        "protection",
                        &if value["protection"]["verified"] == true {
                            format!(
                                "verified {}",
                                value["configured"]["mode"]
                                    .as_str()
                                    .unwrap_or("selected endpoint")
                            )
                        } else {
                            "unavailable".into()
                        }
                    ),
                    (
                        "authentication",
                        if authenticated {
                            "verified"
                        } else {
                            "unavailable"
                        }
                    ),
                    (
                        "identity",
                        &if value["owner"]["identity_verified"] == true {
                            format!(
                                "verified {}",
                                value["expected_owner"].as_str().unwrap_or("selected owner")
                            )
                        } else {
                            "unavailable".into()
                        }
                    )
                ]
            )
        );
        return Ok(());
    }
    if authenticated {
        println!("{}", human("local_ready", &[]));
        Ok(())
    } else {
        Err(human("local_unavailable", &[("command", &command()?)]).into())
    }
}

pub(super) async fn run(root: &Path) -> Result<(), Error> {
    println!("{}", human("menu", &[]));
    match ask(label("label_connection_action"), "verify")?.as_str() {
        "broker" => broker(root).await,
        "import" => import(root).await,
        "activate" => activate(root).await,
        "verify" => {
            let home = ask(label("label_route"), "local")?;
            let mut args = vec!["check".into()];
            if home != "local" {
                args.push(home);
            }
            show_check(&federation(root, &args).await?)
        }
        _ => Err("Select broker, import, activate, verify or q.".into()),
    }
}

async fn activate(root: &Path) -> Result<(), Error> {
    let state = safeyolo_coord_runtime::coord_rooms::status(root).await?;
    let client = ask(
        label("label_broker_client_port"),
        &state["process"]["client_port"]
            .as_u64()
            .unwrap_or(4222)
            .to_string(),
    )?
    .parse::<u16>()?;
    let monitor = ask(
        label("label_loopback_monitor_port"),
        &state["process"]["monitor_port"]
            .as_u64()
            .unwrap_or(8222)
            .to_string(),
    )?
    .parse::<u16>()?;
    if client == 0 || monitor == 0 || client == monitor {
        return Err(human("ports_invalid", &[]).into());
    }
    let owner = identity(root)?.instance_id;
    println!(
        "{}",
        human(
            "activate",
            &[
                ("owner", &owner),
                ("client_port", &client.to_string()),
                ("monitor_port", &monitor.to_string())
            ]
        )
    );
    if !yes(label("label_restart_this_owner_s_services"), false)? {
        println!("{}", human("activation_cancelled", &[]));
        return Ok(());
    }
    safeyolo_host_lifecycle::host_commands::stop_proxy()
        .await
        .map_err(|error| -> Error {
            format!(
                "{}\n{}",
                human(
                    "proxy_stop_failed",
                    &[("command", &command().unwrap_or_else(|_| "safeyolo".into()))]
                ),
                safe(&error.to_string())
            )
            .into()
        })?;
    safeyolo_proxy::coord_rooms::stop(root).await?;
    safeyolo_proxy::coord_rooms::start(root, None, Some(client), Some(monitor)).await?;
    safeyolo_host_lifecycle::host_commands::start_proxy()
        .await
        .map_err(|error| -> Error {
            format!(
                "{}\n{}",
                human(
                    "proxy_start_failed",
                    &[
                        ("command", &command().unwrap_or_else(|_| "safeyolo".into())),
                        ("client_port", &client.to_string()),
                        ("monitor_port", &monitor.to_string())
                    ]
                ),
                safe(&error.to_string())
            )
            .into()
        })?;
    let result = federation(root, &["check".into()]).await?;
    if result["broker_authentication"] != "authenticated" || result["configuration_active"] != true
    {
        return Err(human("activation_unknown", &[("command", &command()?)]).into());
    }
    println!("{}", human("activation_success", &[("owner", &owner)]));
    Ok(())
}
