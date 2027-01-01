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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectionAction {
    Verify,
    Broker,
    Import,
    Activate,
}

#[derive(Default, Debug, PartialEq, Eq)]
struct ConnectionArgs {
    action: Option<ConnectionAction>,
    route: Option<String>,
    source: Option<PathBuf>,
    mode: Option<Mode>,
    listen: Option<String>,
    client_port: Option<u16>,
    monitor_port: Option<u16>,
    url: Option<String>,
    handoff: Option<PathBuf>,
    from: Option<PathBuf>,
    rotate_credential: bool,
    yes: bool,
    dry_run: bool,
}

impl ConnectionArgs {
    fn parse(args: &[String]) -> Result<Self, Error> {
        let mut parsed = Self::default();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--route" => {
                    parsed.route = Some(
                        iter.next()
                            .ok_or("--route requires a route name")?
                            .to_owned(),
                    );
                }
                "--source" => {
                    parsed.source = Some(PathBuf::from(
                        iter.next()
                            .ok_or("--source requires an instance directory or identity file")?,
                    ));
                }
                "--mode" => {
                    let raw = iter
                        .next()
                        .ok_or("--mode requires tls, tailscale, or loopback")?;
                    parsed.mode = Some(parse_mode(raw)?);
                }
                "--listen" => {
                    parsed.listen = Some(
                        iter.next()
                            .ok_or("--listen requires an IP address")?
                            .to_owned(),
                    );
                }
                "--client-port" => {
                    let raw = iter
                        .next()
                        .ok_or("--client-port requires a TCP port number")?;
                    parsed.client_port = Some(
                        raw.parse::<u16>()
                            .map_err(|_| format!("invalid --client-port: {raw}"))?,
                    );
                }
                "--monitor-port" => {
                    let raw = iter
                        .next()
                        .ok_or("--monitor-port requires a TCP port number")?;
                    parsed.monitor_port = Some(
                        raw.parse::<u16>()
                            .map_err(|_| format!("invalid --monitor-port: {raw}"))?,
                    );
                }
                "--url" => {
                    parsed.url = Some(iter.next().ok_or("--url requires a broker URL")?.to_owned());
                }
                "--handoff" => {
                    parsed.handoff = Some(PathBuf::from(
                        iter.next().ok_or("--handoff requires a directory path")?,
                    ));
                }
                "--from" => {
                    parsed.from = Some(PathBuf::from(
                        iter.next()
                            .ok_or("--from requires a handoff directory path")?,
                    ));
                }
                "--rotate-credential" => parsed.rotate_credential = true,
                "--yes" => parsed.yes = true,
                "--dry-run" => parsed.dry_run = true,
                other if other.starts_with('-') => {
                    return Err(format!("Unknown option for configure connection: {other}.").into());
                }
                positional => {
                    if parsed.action.is_some() {
                        return Err(
                            "Expected at most one action (verify, broker, import, or activate)."
                                .into(),
                        );
                    }
                    parsed.action = Some(parse_action(positional)?);
                }
            }
        }
        if parsed.yes && parsed.dry_run {
            return Err("Choose at most one of --yes, --dry-run.".into());
        }
        if parsed.action.is_none() {
            if parsed.from.is_some() {
                parsed.action = Some(ConnectionAction::Import);
            } else if parsed.source.is_some()
                || parsed.mode.is_some()
                || parsed.listen.is_some()
                || parsed.url.is_some()
                || parsed.handoff.is_some()
                || parsed.rotate_credential
            {
                parsed.action = Some(ConnectionAction::Broker);
            } else if parsed.monitor_port.is_some() || parsed.client_port.is_some() {
                parsed.action = Some(ConnectionAction::Activate);
            } else if parsed.route.is_some() {
                parsed.action = Some(ConnectionAction::Verify);
            }
        }
        Ok(parsed)
    }
}

fn parse_action(input: &str) -> Result<ConnectionAction, Error> {
    match input.trim().to_ascii_lowercase().as_str() {
        "" | "1" | "verify" => Ok(ConnectionAction::Verify),
        "2" | "broker" => Ok(ConnectionAction::Broker),
        "3" | "import" => Ok(ConnectionAction::Import),
        "4" | "activate" => Ok(ConnectionAction::Activate),
        _ => Err("Select 1 (verify), 2 (broker), 3 (import), 4 (activate), or q.".into()),
    }
}

fn parse_mode(input: &str) -> Result<Mode, Error> {
    match input.trim().to_ascii_lowercase().as_str() {
        "t" | "tls" => Ok(Mode::Tls),
        "n" | "tailscale" => Ok(Mode::Tailscale),
        "l" | "loopback" => Ok(Mode::Loopback),
        other => Err(format!(
            "Unknown protection mode \"{other}\". Choose tls, tailscale, or loopback."
        )
        .into()),
    }
}

fn load_source_identity(path: &Path) -> Result<Identity, Error> {
    if path.is_dir() {
        return identity(path);
    }
    let selected: Identity = serde_json::from_value(read_json_file(path)?)?;
    validate_identity(&selected)?;
    Ok(selected)
}

fn ask_edit_choice(prompt: &str, max: usize) -> Result<usize, Error> {
    loop {
        let Some(raw) = safeyolo_proxy::terminal_input::prompt(prompt)? else {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("b") {
            return Ok(max);
        }
        if trimmed.eq_ignore_ascii_case("q") {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        }
        if let Ok(choice) = trimmed.parse::<usize>()
            && (1..=max).contains(&choice)
        {
            return Ok(choice);
        }
        eprintln!("Enter a number from 1 to {max}, b for back, or q to cancel.");
    }
}

fn private_tempdir(prefix: &str) -> Result<tempfile::TempDir, Error> {
    let dir = tempfile::Builder::new().prefix(prefix).tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn ask_port(prompt: &str, default: u16) -> Result<u16, Error> {
    loop {
        let raw = ask(prompt, &default.to_string())?;
        if let Ok(port) = raw.trim().parse::<u16>()
            && port > 0
        {
            return Ok(port);
        }
        eprintln!("Enter a TCP port number from 1 to 65535.");
    }
}

fn ask_ip(prompt: &str, default: std::net::IpAddr) -> Result<std::net::IpAddr, Error> {
    loop {
        let raw = ask(prompt, &default.to_string())?;
        if let Ok(ip) = raw.trim().parse::<std::net::IpAddr>() {
            return Ok(ip);
        }
        eprintln!("Enter a valid IPv4 or IPv6 address.");
    }
}

fn material(
    root: &Path,
    broker: &mut nats::Broker,
    non_interactive: bool,
    dry_run: bool,
    json_mode: bool,
) -> Result<Option<tempfile::TempDir>, Error> {
    let default_name = broker
        .local_server_name
        .clone()
        .unwrap_or_else(|| broker.listen.to_string());
    let (names, action) = if non_interactive {
        let names = if !broker.server_names.is_empty() {
            broker.server_names.clone()
        } else {
            vec![default_name.clone()]
        };
        broker.local_server_name = Some(
            broker
                .local_server_name
                .clone()
                .unwrap_or_else(|| names[0].clone()),
        );
        broker.server_names = names.clone();
        let action = if broker.cert_file.is_some() {
            "reuse".to_owned()
        } else {
            "generate".to_owned()
        };
        (names, action)
    } else {
        let names = prompt_kit::split_tokens(&ask(
            label("label_broker_certificate_names_ips"),
            &default_name,
        )?);
        if names.is_empty() {
            return Err("select at least one certificate name or IP".into());
        }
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
        (names, action)
    };
    let mut ephemeral_guard = None;
    match action.as_str() {
        "reuse" => {}
        "import" => {
            if !json_mode {
                println!(
                    "Select PEM files on this host (do not reuse the proxy interception CA/key)."
                );
            }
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
            let staging = if dry_run {
                private_tempdir("safeyolo-broker-tls-")?
            } else {
                let parent = root.join("data/broker-tls");
                private_directory(&parent)?;
                tempfile::Builder::new()
                    .prefix("material-")
                    .tempdir_in(&parent)?
            };
            let ca_key;
            let mut ca_params = None;
            let mut ca_der = None;
            let mut old_ca = None;
            if action == "generate" {
                let mut params = CertificateParams::default();
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
                params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
                let ca_days = if non_interactive {
                    3650
                } else {
                    days(label("label_dedicated_ca_lifetime_in_days"), "3650")?
                };
                params.not_after = expiry(ca_days)?;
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
                    label("label_ca_signing_key"),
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
            let leaf_days = if non_interactive {
                365
            } else {
                days(label("label_broker_leaf_lifetime_in_days"), "365")?
            };
            params.not_after = expiry(leaf_days)?;
            write_new(
                &staging.path().join("broker.pem"),
                params.signed_by(&key, &issuer)?.pem().as_bytes(),
            )?;
            write_new(
                &staging.path().join("broker.key"),
                key.serialize_pem().as_bytes(),
            )?;
            if dry_run {
                let directory = staging.path().to_path_buf();
                broker.cert_file = Some(directory.join("broker.pem"));
                broker.key_file = Some(directory.join("broker.key"));
                broker.ca_file = Some(old_ca.unwrap_or_else(|| directory.join("ca.pem")));
                ephemeral_guard = Some(staging);
            } else {
                let directory = staging.keep();
                broker.cert_file = Some(directory.join("broker.pem"));
                broker.key_file = Some(directory.join("broker.key"));
                broker.ca_file = Some(old_ca.unwrap_or_else(|| directory.join("ca.pem")));
                if !json_mode {
                    println!(
                        "Dedicated TLS material saved at {}.",
                        safe(&safeyolo_proxy::operator_output::path(&directory))
                    );
                }
            }
        }
        _ => return Err("select generate, renew, import or reuse".into()),
    }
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
    if !json_mode {
        println!(
            "Certificate valid from {} until {}",
            safe(text(&result["not_before"])),
            safe(text(&result["not_after"]))
        );
    }
    Ok(ephemeral_guard)
}

#[allow(clippy::too_many_arguments)]
async fn pick_protection_and_tls(
    root: &Path,
    before: Option<&nats::Broker>,
    broker: &mut nats::Broker,
    forced_mode: Option<Mode>,
    forced_listen: Option<&str>,
    non_interactive: bool,
    dry_run: bool,
    json_mode: bool,
) -> Result<Option<tempfile::TempDir>, Error> {
    let mode = if let Some(m) = forced_mode {
        m
    } else if non_interactive {
        before.map(|b| b.mode).unwrap_or(Mode::Tls)
    } else {
        if !json_mode {
            println!("{}", human("protection", &[]));
        }
        let default = before
            .map(|b| match b.mode {
                Mode::Tls => "t",
                Mode::Tailscale => "n",
                Mode::Loopback => "l",
            })
            .unwrap_or("t");
        match safeyolo_proxy::cli_spec::choose(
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
        }
    };
    broker.mode = mode;
    let tailscale = if mode == Mode::Tailscale {
        let status = safeyolo_proxy::tailnet::tailscale_json(&["status", "--json"]).await?;
        let node = status["Self"]["ID"]
            .as_str()
            .ok_or("this host's Tailscale identity is unavailable")?
            .to_owned();
        let addresses = strings(&status["Self"]["TailscaleIPs"]);
        if !json_mode {
            println!(
                "Tailscale node: {} ({}) — {}",
                safe(&node),
                safe(text(&status["Self"]["DNSName"])),
                safe(&addresses)
            );
        }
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
    let listen_ip = if let Some(ip) = forced_listen {
        ip.parse()?
    } else {
        let default_ip = tailscale
            .as_ref()
            .and_then(|(_, address)| address.parse().ok())
            .unwrap_or(broker.listen);
        if non_interactive {
            default_ip
        } else {
            ask_ip(label("label_broker_listen_ip"), default_ip)?
        }
    };
    broker.listen = listen_ip;
    broker.tailscale_node = tailscale.map(|(node, _)| node);
    if mode == Mode::Tls {
        material(root, broker, non_interactive, dry_run, json_mode)
    } else {
        broker.cert_file = None;
        broker.key_file = None;
        broker.ca_file = None;
        broker.ca_sha256 = None;
        broker.local_server_name = None;
        broker.server_names.clear();
        Ok(None)
    }
}

async fn broker(root: &Path, args: &ConnectionArgs) -> Result<(), Error> {
    let json_mode = safeyolo_proxy::operator_output::json_requested();
    let non_interactive = args.yes || args.dry_run;
    let owner = identity(root)?;
    if !json_mode {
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
    }
    let source = if let Some(path) = args.source.as_deref() {
        load_source_identity(path)?
    } else {
        choose_identity(
            root,
            "Source instance root or authenticated public identity file",
        )?
    };
    if source.instance_id == owner.instance_id {
        return Err(human("self", &[]).into());
    }
    let before = saved_broker(root)?;
    let mut broker = before.clone().unwrap_or(nats::Broker {
        mode: Mode::Tls,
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
    let mut _tls_temp = pick_protection_and_tls(
        root,
        before.as_ref(),
        &mut broker,
        args.mode,
        args.listen.as_deref(),
        non_interactive,
        args.dry_run,
        json_mode,
    )
    .await?;

    let old_peer = broker
        .peers
        .iter()
        .find(|p| p.instance_id == source.instance_id)
        .cloned();
    let mut rotate_credential = if args.rotate_credential {
        true
    } else if non_interactive {
        false
    } else {
        old_peer.is_some() && yes(label("label_rotate_broker_credential"), false)?
    };

    let status = safeyolo_coord_runtime::coord_rooms::status(root).await?;
    let default_port = status["process"]["client_port"].as_u64().unwrap_or(4222) as u16;
    let mut port = if let Some(p) = args.client_port {
        if p == 0 {
            return Err("select a nonzero port".into());
        }
        p
    } else if non_interactive {
        default_port
    } else {
        ask_port(label("label_broker_client_port"), default_port)?
    };
    let mut url = if let Some(u) = args.url.as_deref() {
        u.to_owned()
    } else if non_interactive {
        broker.endpoint(port).url
    } else {
        ask(
            label("label_source_visible_broker_url"),
            &broker.endpoint(port).url,
        )?
    };

    let changed_ca = loop {
        let preview_dir = private_tempdir("safeyolo-broker-preview-")?;
        let preview_credential = if !rotate_credential {
            old_peer.as_ref().map(|p| p.credential_file.clone())
        } else {
            None
        };
        let preview_credential = match preview_credential {
            Some(path) if path.try_exists()? => path,
            _ => {
                let tmp = preview_dir.path().join("peer.token");
                federation(
                    root,
                    &["credential".into(), tmp.to_string_lossy().into_owned()],
                )
                .await?;
                tmp
            }
        };
        let mut preview_broker = broker.clone();
        preview_broker
            .peers
            .retain(|p| p.instance_id != source.instance_id);
        preview_broker.peers.push(nats::Peer {
            instance_id: source.instance_id.clone(),
            credential_file: preview_credential,
        });

        let mode = preview_broker.mode;
        let endpoint = endpoint::Endpoint {
            mode,
            url: url.clone(),
            ca_file: preview_broker.ca_file.clone(),
            ca_sha256: None,
            tailscale_node: preview_broker.tailscale_node.clone(),
        };
        endpoint.origin()?;
        if mode == Mode::Tls {
            tls_material::validate(
                preview_broker.cert_file.as_deref().unwrap(),
                preview_broker.key_file.as_deref().unwrap(),
                preview_broker.ca_file.as_deref().unwrap(),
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
                preview_broker
                    .ca_file
                    .as_ref()
                    .map(|p| tls_material::trust_hash(p))
                    .transpose()?,
            )
            .is_some_and(|(old, new)| old != new);

        let input_path = preview_dir.path().join("broker.json");
        write_new(&input_path, &serde_json::to_vec(&preview_broker)?)?;
        let mut check = vec![
            "broker".into(),
            "check".into(),
            input_path.to_string_lossy().into_owned(),
        ];
        if changed_ca {
            check.push("--rotate-trust".into());
        }
        let preview = federation(root, &check).await?;

        if args.dry_run && json_mode {
            print_json(&json!({
                "action": "broker",
                "dry_run": true,
                "applied": false,
                "owner": owner.instance_id,
                "source": source.instance_id,
                "mode": protection(mode).to_ascii_lowercase(),
                "listen": preview_broker.listen.to_string(),
                "client_port": port,
                "url": url,
                "changed_ca": changed_ca,
                "rotate_credential": rotate_credential,
                "preview": preview,
            }))?;
            return Ok(());
        }

        if !json_mode {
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
                                |b| format!("{} ({})", b.listen, protection(b.mode))
                            )
                        ),
                        ("listen", &preview_broker.listen.to_string()),
                        ("client_port", &port.to_string()),
                        ("protection", protection(mode)),
                        ("endpoint", &url),
                        (
                            "validation",
                            match mode {
                                Mode::Tls =>
                                    "certificate names, key, expiry and dedicated CA validated",
                                Mode::Tailscale =>
                                    "current assigned address and stable Tailscale node verified",
                                Mode::Loopback =>
                                    "same-host loopback only; unsuitable for a remote source",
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
                                &preview_broker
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
                                    .and_then(|b| b.ca_sha256.as_ref())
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
                                "rotated; old grants need an explicit new grant".into()
                            } else {
                                format!("scoped to {}; no automatic expiry", source.instance_id)
                            }
                        ),
                        ("owner", &owner.instance_id)
                    ]
                )
            );
        }
        if args.dry_run {
            println!("Dry run — no configuration or trust changed.");
            return Ok(());
        }
        if args.yes {
            break changed_ca;
        }
        println!("{}", human("choices", &[]));
        match safeyolo_proxy::cli_spec::choose("configure", "apply", &[], None)?.as_deref() {
            Some("a") => break changed_ca,
            Some("e") => {
                println!(
                    "Edit field\n  1  Protection & TLS\n  2  Listen IP\n  3  Client port & URL\n  4  Credential rotation\n  5  Back to review"
                );
                match ask_edit_choice("Edit [5]: ", 5)? {
                    1 => {
                        let prev_default = broker.endpoint(port).url;
                        _tls_temp = pick_protection_and_tls(
                            root,
                            before.as_ref(),
                            &mut broker,
                            None,
                            None,
                            false,
                            false,
                            json_mode,
                        )
                        .await?;
                        if url == prev_default {
                            url = broker.endpoint(port).url;
                        }
                    }
                    2 => {
                        let prev_default = broker.endpoint(port).url;
                        broker.listen = ask_ip(label("label_broker_listen_ip"), broker.listen)?;
                        if url == prev_default {
                            url = broker.endpoint(port).url;
                        }
                    }
                    3 => {
                        port = ask_port(label("label_broker_client_port"), port)?;
                        url = ask(
                            label("label_source_visible_broker_url"),
                            &broker.endpoint(port).url,
                        )?;
                    }
                    4 => {
                        rotate_credential =
                            yes(label("label_rotate_broker_credential"), rotate_credential)?;
                    }
                    _ => {}
                }
            }
            Some("d") => {
                safeyolo_proxy::operator_output::evidence(
                    &serde_json::to_value(&preview_broker)?,
                    2,
                );
                safeyolo_proxy::operator_output::evidence(&preview["protection"], 2);
            }
            _ => {
                if json_mode {
                    print_json(&json!({
                        "action": "broker",
                        "applied": false,
                        "cancelled": true,
                        "owner": owner.instance_id,
                    }))?;
                } else {
                    println!(
                        "{}",
                        human(
                            "cancelled",
                            &[("owner", &owner.instance_id), ("command", &command()?)]
                        )
                    );
                }
                return Ok(());
            }
        }
    };

    let data = root.join("data/federation");
    private_directory(&data)?;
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
        if !json_mode {
            println!("Scoped peer credential created on this owner.");
        }
    }
    broker.peers.retain(|p| p.instance_id != source.instance_id);
    broker.peers.push(nats::Peer {
        instance_id: source.instance_id.clone(),
        credential_file: credential.clone(),
    });

    let persisted = data.join(format!("broker-{}.json", uuid::Uuid::new_v4().simple()));
    write_new(&persisted, &serde_json::to_vec(&broker)?)?;
    let mut apply_args = vec![
        "broker".into(),
        "apply".into(),
        persisted.to_string_lossy().into_owned(),
    ];
    if changed_ca {
        apply_args.push("--rotate-trust".into());
    }
    let apply_result = federation(root, &apply_args).await;
    let _ = fs::remove_file(&persisted);
    apply_result?;

    let _trust = federation(
        root,
        &[
            "trust".into(),
            source.instance_id.clone(),
            credential.to_string_lossy().into_owned(),
        ],
    )
    .await?;
    if !json_mode {
        println!("{}", human("saved", &[]));
    }
    let output = if let Some(dir) = args.handoff.as_deref() {
        dir.to_path_buf()
    } else if args.yes {
        data.join(format!("handoff-{}", uuid::Uuid::new_v4().simple()))
    } else {
        PathBuf::from(ask(
            label("label_private_handoff_directory"),
            &data
                .join(format!("handoff-{}", uuid::Uuid::new_v4().simple()))
                .to_string_lossy(),
        )?)
    };
    if output.try_exists()? {
        return Err("handoff directory already exists; choose a new path".into());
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
        mode: broker.mode,
        url,
        tailscale_node: broker.tailscale_node,
        ca_pem,
    };
    write_new(
        &output.join("connection.json"),
        &serde_json::to_vec_pretty(&handoff)?,
    )?;
    if json_mode {
        print_json(&json!({
            "action": "broker",
            "applied": true,
            "owner": handoff.owner.instance_id,
            "source": handoff.source.instance_id,
            "mode": protection(handoff.mode).to_ascii_lowercase(),
            "listen": broker.listen.to_string(),
            "client_port": port,
            "url": handoff.url,
            "handoff_path": output.to_string_lossy(),
        }))?;
    } else {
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
    }
    Ok(())
}

fn load_handoff_dir(
    directory: &Path,
    local: &Identity,
) -> Result<(Handoff, zeroize::Zeroizing<Vec<u8>>), Error> {
    let handoff: Handoff =
        serde_json::from_value(read_json_file(&directory.join("connection.json"))?)?;
    validate_identity(&handoff.owner)?;
    validate_identity(&handoff.source)?;
    if handoff.schema != "safeyolo.connection-handoff/v1"
        || handoff.source.instance_id != local.instance_id
    {
        return Err("handoff is not addressed to this durable source instance".into());
    }
    let credential = zeroize::Zeroizing::new(fs::read(directory.join("credential"))?);
    Ok((handoff, credential))
}

async fn import(root: &Path, args: &ConnectionArgs) -> Result<(), Error> {
    let json_mode = safeyolo_proxy::operator_output::json_requested();
    let non_interactive = args.yes || args.dry_run;
    let local = identity(root)?;
    let mut directory = if let Some(dir) = args.from.as_deref() {
        dir.to_path_buf()
    } else {
        if !json_mode {
            println!(
                "Use only a handoff received through an authenticated administrative channel."
            );
        }
        PathBuf::from(ask(label("label_private_handoff_directory"), "")?)
    };
    let mut name = if let Some(route) = args.route.as_deref() {
        route.to_owned()
    } else if non_interactive {
        "primary".to_owned()
    } else {
        ask(label("label_saved_home_route_name"), "primary")?
    };

    let (handoff, credential, rotate) = loop {
        let (handoff, credential) = match load_handoff_dir(&directory, &local) {
            Ok(loaded) => loaded,
            Err(error) if !non_interactive && args.from.is_none() => {
                eprintln!("Could not read handoff: {}", safe(&error.to_string()));
                directory = PathBuf::from(ask(
                    label("label_private_handoff_directory"),
                    &directory.to_string_lossy(),
                )?);
                continue;
            }
            Err(error) => return Err(error),
        };
        let preview_dir = private_tempdir("safeyolo-import-preview-")?;
        if let Some(pem) = &handoff.ca_pem {
            write_new(&preview_dir.path().join("ca.pem"), pem.as_bytes())?;
        }
        let endpoint = endpoint::Endpoint {
            mode: handoff.mode,
            url: handoff.url.clone(),
            ca_file: handoff
                .ca_pem
                .as_ref()
                .map(|_| preview_dir.path().join("ca.pem")),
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
        if args.dry_run && json_mode {
            print_json(&json!({
                "action": "import",
                "dry_run": true,
                "applied": false,
                "route": name,
                "source": local.instance_id,
                "owner": handoff.owner.instance_id,
                "mode": protection(handoff.mode).to_ascii_lowercase(),
                "url": handoff.url,
                "rotate_trust": rotate,
            }))?;
            return Ok(());
        }
        if !json_mode {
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
        }
        if args.dry_run {
            println!("Dry run — route {name} not changed.");
            return Ok(());
        }
        if args.yes {
            break (handoff, credential, rotate);
        }
        match safeyolo_proxy::cli_spec::choose("configure", "apply", &[], None)?.as_deref() {
            Some("a") => break (handoff, credential, rotate),
            Some("e") => {
                println!(
                    "Edit field\n  1  Handoff directory\n  2  Route name\n  3  Back to review"
                );
                match ask_edit_choice("Edit [3]: ", 3)? {
                    1 => {
                        directory = PathBuf::from(ask(
                            label("label_private_handoff_directory"),
                            &directory.to_string_lossy(),
                        )?);
                    }
                    2 => {
                        name = ask(label("label_saved_home_route_name"), &name)?;
                    }
                    _ => {}
                }
            }
            Some("d") => {
                safeyolo_proxy::operator_output::evidence(&serde_json::to_value(&handoff)?, 2)
            }
            _ => {
                if json_mode {
                    print_json(&json!({
                        "action": "import",
                        "applied": false,
                        "cancelled": true,
                        "route": name,
                    }))?;
                } else {
                    println!(
                        "{}",
                        human(
                            "import_cancelled",
                            &[("name", &name), ("command", &command()?)]
                        )
                    );
                }
                return Ok(());
            }
        }
    };

    let data = root.join("data/federation");
    private_directory(&data)?;
    let staging = tempfile::Builder::new()
        .prefix("received-")
        .tempdir_in(&data)?;
    write_new(&staging.path().join("credential"), &credential)?;
    if let Some(pem) = &handoff.ca_pem {
        write_new(&staging.path().join("ca.pem"), pem.as_bytes())?;
    }
    let staged = staging.keep();
    let mut federation_args = vec![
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
        Mode::Tls => federation_args.push(staged.join("ca.pem").to_string_lossy().into_owned()),
        Mode::Tailscale => federation_args.push(
            handoff
                .tailscale_node
                .ok_or("missing stable Tailscale node")?,
        ),
        Mode::Loopback => {}
    }
    federation_args.push(staged.join("credential").to_string_lossy().into_owned());
    if rotate {
        federation_args.push("--rotate-trust".into());
    }
    federation(root, &federation_args).await?;
    if !json_mode {
        println!("{}", human("route_saved", &[("name", &name)]));
    }
    show_check(&federation(root, &["check".into(), name]).await?)
}

fn show_check(value: &Value) -> Result<(), Error> {
    if safeyolo_proxy::operator_output::json_requested() {
        print_json(value)?;
        return Ok(());
    }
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

async fn verify(
    root: &Path,
    args: &ConnectionArgs,
    interactive_default: bool,
) -> Result<(), Error> {
    let home = if let Some(route) = args.route.as_deref() {
        route.to_owned()
    } else if interactive_default {
        ask(label("label_route"), "local")?
    } else {
        "local".to_owned()
    };
    let mut check_args = vec!["check".into()];
    if home != "local" {
        check_args.push(home);
    }
    show_check(&federation(root, &check_args).await?)
}

pub(super) async fn run(root: &Path, raw_args: &[String]) -> Result<(), Error> {
    let args = ConnectionArgs::parse(raw_args)?;
    let (action, from_menu) = if let Some(action) = args.action {
        (action, false)
    } else {
        println!("{}", human("menu", &[]));
        let choice = ask(label("label_connection_action"), "verify")?;
        let action = parse_action(&choice)?;
        println!(
            "  -> {}",
            match action {
                ConnectionAction::Verify => "verify",
                ConnectionAction::Broker => "broker",
                ConnectionAction::Import => "import",
                ConnectionAction::Activate => "activate",
            }
        );
        (action, true)
    };
    match action {
        ConnectionAction::Broker => broker(root, &args).await,
        ConnectionAction::Import => import(root, &args).await,
        ConnectionAction::Activate => activate(root, &args).await,
        ConnectionAction::Verify => verify(root, &args, from_menu).await,
    }
}

async fn activate(root: &Path, args: &ConnectionArgs) -> Result<(), Error> {
    let json_mode = safeyolo_proxy::operator_output::json_requested();
    let non_interactive = args.yes || args.dry_run;
    let state = safeyolo_coord_runtime::coord_rooms::status(root).await?;
    let default_client = state["process"]["client_port"].as_u64().unwrap_or(4222) as u16;
    let default_monitor = state["process"]["monitor_port"].as_u64().unwrap_or(8222) as u16;
    let mut client = if let Some(port) = args.client_port {
        port
    } else if non_interactive {
        default_client
    } else {
        ask_port(label("label_broker_client_port"), default_client)?
    };
    let mut monitor = if let Some(port) = args.monitor_port {
        port
    } else if non_interactive {
        default_monitor
    } else {
        ask_port(label("label_loopback_monitor_port"), default_monitor)?
    };
    let owner = identity(root)?.instance_id;
    loop {
        if client == 0 || monitor == 0 || client == monitor {
            if non_interactive {
                return Err(human("ports_invalid", &[]).into());
            }
            eprintln!("{}", human("ports_invalid", &[]));
            client = ask_port(label("label_broker_client_port"), default_client)?;
            monitor = ask_port(label("label_loopback_monitor_port"), default_monitor)?;
            continue;
        }
        if args.dry_run && json_mode {
            print_json(&json!({
                "action": "activate",
                "dry_run": true,
                "applied": false,
                "owner": owner,
                "client_port": client,
                "monitor_port": monitor,
            }))?;
            return Ok(());
        }
        if !json_mode {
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
        }
        if args.dry_run {
            println!("Dry run — no services restarted.");
            return Ok(());
        }
        if args.yes {
            break;
        }
        println!("  [a] Apply (restart)   [e] Edit ports   [d] Details   [q] Cancel");
        match safeyolo_proxy::cli_spec::choose("configure", "apply", &[], None)?.as_deref() {
            Some("a") => break,
            Some("e") => {
                client = ask_port(label("label_broker_client_port"), client)?;
                monitor = ask_port(label("label_loopback_monitor_port"), monitor)?;
            }
            Some("d") => {
                safeyolo_proxy::operator_output::evidence(&state, 2);
            }
            _ => {
                if json_mode {
                    print_json(&json!({
                        "action": "activate",
                        "applied": false,
                        "cancelled": true,
                        "owner": owner,
                    }))?;
                } else {
                    println!("{}", human("activation_cancelled", &[]));
                }
                return Ok(());
            }
        }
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
    if json_mode {
        print_json(&json!({
            "action": "activate",
            "applied": true,
            "owner": owner,
            "client_port": client,
            "monitor_port": monitor,
            "check": result,
        }))?;
    } else {
        println!("{}", human("activation_success", &[("owner", &owner)]));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn connection_args_parse_actions_and_flag_parity() {
        let verify =
            ConnectionArgs::parse(&to_strings(&["verify", "--route", "buildbox"])).unwrap();
        assert_eq!(verify.action, Some(ConnectionAction::Verify));
        assert_eq!(verify.route.as_deref(), Some("buildbox"));

        let inferred_import = ConnectionArgs::parse(&to_strings(&[
            "--from",
            "/tmp/handoff",
            "--route",
            "primary",
            "--yes",
        ]))
        .unwrap();
        assert_eq!(inferred_import.action, Some(ConnectionAction::Import));
        assert_eq!(
            inferred_import.from.as_deref(),
            Some(Path::new("/tmp/handoff"))
        );
        assert_eq!(inferred_import.route.as_deref(), Some("primary"));
        assert!(inferred_import.yes);

        let broker = ConnectionArgs::parse(&to_strings(&[
            "broker",
            "--source",
            "/tmp/source.json",
            "--mode",
            "loopback",
            "--listen",
            "127.0.0.1",
            "--client-port",
            "4222",
            "--url",
            "nats://127.0.0.1:4222",
            "--handoff",
            "/tmp/out",
            "--dry-run",
        ]))
        .unwrap();
        assert_eq!(broker.action, Some(ConnectionAction::Broker));
        assert_eq!(broker.mode, Some(Mode::Loopback));
        assert_eq!(broker.client_port, Some(4222));
        assert!(broker.dry_run);

        let activate = ConnectionArgs::parse(&to_strings(&[
            "activate",
            "--client-port",
            "4222",
            "--monitor-port",
            "8222",
            "--yes",
        ]))
        .unwrap();
        assert_eq!(activate.action, Some(ConnectionAction::Activate));
        assert_eq!(activate.client_port, Some(4222));
        assert_eq!(activate.monitor_port, Some(8222));

        assert!(ConnectionArgs::parse(&to_strings(&["verify", "--yes", "--dry-run"])).is_err());
        assert!(ConnectionArgs::parse(&to_strings(&["unknown"])).is_err());
        assert!(ConnectionArgs::parse(&to_strings(&["broker", "--mode", "bogus"])).is_err());
    }

    #[test]
    fn menu_action_parser_accepts_numbers_and_names() {
        assert_eq!(parse_action("").unwrap(), ConnectionAction::Verify);
        assert_eq!(parse_action("1").unwrap(), ConnectionAction::Verify);
        assert_eq!(parse_action("verify").unwrap(), ConnectionAction::Verify);
        assert_eq!(parse_action("2").unwrap(), ConnectionAction::Broker);
        assert_eq!(parse_action("broker").unwrap(), ConnectionAction::Broker);
        assert_eq!(parse_action("3").unwrap(), ConnectionAction::Import);
        assert_eq!(parse_action("import").unwrap(), ConnectionAction::Import);
        assert_eq!(parse_action("4").unwrap(), ConnectionAction::Activate);
        assert_eq!(
            parse_action("activate").unwrap(),
            ConnectionAction::Activate
        );
        assert!(parse_action("5").is_err());
    }
}
