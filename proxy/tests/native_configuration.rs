//! Current native configuration/policy consumers use the compiled product.
mod native_config {
    use safeyolo_proxy::native_config::*;
    use std::path::PathBuf;

    #[tokio::test]
    async fn host_consumers_keep_the_exact_toml_source_and_distinct_instance_roots() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        for (root, selected) in [(a.path(), "tmux-pane"), (b.path(), "supervisor")] {
            std::fs::write(
                root.join("config.toml"),
                "[agent_launcher]\ndefault='tmux-window'\n",
            )
            .unwrap();
            std::fs::write(
                root.join("selected.toml"),
                format!("[agent_launcher]\ndefault='{selected}'\n"),
            )
            .unwrap();
        }
        let check = |root: PathBuf, expected: &'static str| async move {
            let path = read(&root.join("selected.toml"))
                .unwrap()
                .native_config_path
                .unwrap();
            safeyolo_proxy::native_config::in_config(path.clone(), async {
                tokio::task::yield_now().await;
                assert_eq!(
                    safeyolo_proxy::native_config::config_dir(),
                    root.canonicalize().unwrap()
                );
                assert_eq!(safeyolo_proxy::native_config::config_path(), path);
                assert_eq!(
                    host_settings().unwrap().agent_launcher.default.as_deref(),
                    Some(expected)
                );
            })
            .await;
        };
        tokio::join!(
            check(a.path().to_owned(), "tmux-pane"),
            check(b.path().to_owned(), "supervisor")
        );
        std::fs::write(
            a.path().join("selected.toml"),
            "[agent_launcher]\ndefault=17\n",
        )
        .unwrap();
        safeyolo_proxy::native_config::in_config(a.path().join("selected.toml"), async {
            assert!(host_settings().is_err());
        })
        .await;
    }

    #[test]
    fn native_installation_root_comes_only_from_the_configuration_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        std::fs::write(&path, "admin_port=0\n").unwrap();
        let config = read(&path).unwrap();
        assert_eq!(
            config.native_config_dir,
            Some(directory.path().canonicalize().unwrap())
        );
        assert!(
            serde_json::to_value(&config)
                .unwrap()
                .get("native_config_dir")
                .is_none()
        );
        std::fs::write(&path, "native_config_dir='/another/instance'\n").unwrap();
        assert!(
            read(&path)
                .unwrap_err()
                .to_string()
                .contains("native_config_dir")
        );
    }

    #[test]
    fn config_aliases_keep_listener_and_runtime_paths_consistent() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("instance");
        std::fs::create_dir(&root).unwrap();
        let path = root.join("config.toml");
        std::fs::write(
            &path,
            "admin_port=0\n[[listeners]]\nagent_id='mobile'\nsocket_path='mobile.sock'\n",
        )
        .unwrap();
        let alias = directory.path().join("config-alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let file_alias = directory.path().join("selected.toml");
        std::os::unix::fs::symlink(&path, &file_alias).unwrap();
        let root = root.canonicalize().unwrap();
        for selected in [path, alias.join("config.toml"), file_alias] {
            let config = read(&selected).unwrap();
            assert_eq!(config.native_config_dir, Some(root.clone()));
            assert_eq!(config.native_config_path, Some(root.join("config.toml")));
            assert_eq!(config.listeners[0].socket_path, root.join("mobile.sock"));
            assert_eq!(config.data_dir, Some(root.join("data")));
            assert_eq!(config.readiness_file, root.join("data/ready.json"));
        }
    }

    #[test]
    fn fresh_loader_keeps_nondefault_settings_and_resolves_runtime_paths() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let path = directory.path().join("config.toml");
        std::fs::write(
            &path,
            r#"
data_dir="state"
policy_file="permissions.toml"
admin_port=19090
admin_api_token_file="state/operator-token"
readiness_file="state/ready-marker.json"
audit_log_path="records/security.jsonl"
event_log="records/diagnostics.jsonl"
agent_map_file="retired-map.json"
circuit_state_file="state/circuit-state.json"
reload_id="owned-reload"
parent_proxy="http://127.0.0.1:18080"
parent_proxy_agents=["alice"]
parent_proxy_hosts=["Auth.Example.Test.", "bücher.example"]
upstream_ca_file="certs/upstream.pem"
tls_ca_file="certs/signing.pem"
gateway_builtin_services_dir="builtin"
gateway_services_dir="services"
agent_api_enabled=false
sse_streaming_enabled=false
sse_stream_json=true
flow_store_enabled=false
flow_store_db_path="records/flows.sqlite3"
flow_pruner_max=7
flow_pruner_max_body_bytes=11
admin_shield_extra_ports="19091"
ignore_hosts=["example.invalid:443"]
via_token="owned"
[[listeners]]
agent_id="alice"
socket_path="state/alice.sock"
source_id="10.0.0.2"
[collaboration]
max_participants=3
max_message_bytes=0
default_ttl_seconds=17
[capture]
max_request_body_bytes=2
max_response_body_bytes=3
preview_text_chars=4
compress_bodies=false
queue_max=6
[observations]
items=17
bytes=32768
[trace]
ttl_s=10
global_max=11
per_agent_max=12
steps_max=13
details_max_bytes=14
[audit]
queue_max=15
max_bytes=16
backups=2
[agent_launcher]
default="tmux-window"
tmux_session="owned"
[desktop]
size="640x480"
present_host_port=19590
[command_centre]
enabled=true
events_port=19091
share="tailnet"
tailnet_admin_port=19443
tailnet_events_port=19444
[web]
host="localhost"
port=18081
tailnet_enabled=true
tailnet_port=8443
"#,
        )
        .unwrap();
        // Normal native loading does not inspect these old files.
        std::fs::create_dir(directory.path().join("addons.yaml")).unwrap();
        std::fs::write(directory.path().join("config.yaml"), "not: [").unwrap();
        let config = read(&path).unwrap();
        assert_eq!(config.data_dir, Some(root.join("state")));
        assert_eq!(config.policy_file, Some(root.join("permissions.toml")));
        assert_eq!(
            config.listeners[0].socket_path,
            root.join("state/alice.sock")
        );
        assert_eq!(config.listeners[0].source_id.as_deref(), Some("10.0.0.2"));
        assert_eq!(config.admin_port, Some(19090));
        assert_eq!(
            config.parent_proxy.as_deref(),
            Some("http://127.0.0.1:18080")
        );
        assert_eq!(config.parent_proxy_agents, ["alice"]);
        assert_eq!(
            config.parent_proxy_hosts,
            ["Auth.Example.Test.", "bücher.example"]
        );
        assert_eq!(
            config.parent().unwrap().unwrap().destination_hosts,
            ["auth.example.test", "xn--bcher-kva.example"]
        );
        for (actual, expected) in [
            (&config.admin_api_token_file, "state/operator-token"),
            (&config.audit_log_path, "records/security.jsonl"),
            (&config.circuit_state_file, "state/circuit-state.json"),
            (&config.upstream_ca_file, "certs/upstream.pem"),
            (&config.tls_ca_file, "certs/signing.pem"),
            (&config.gateway_builtin_services_dir, "builtin"),
            (&config.gateway_services_dir, "services"),
        ] {
            assert_eq!(actual.as_ref().unwrap(), &root.join(expected));
        }
        assert_eq!(config.readiness_file, root.join("state/ready-marker.json"));
        assert!(
            serde_json::to_value(&config)
                .unwrap()
                .get("event_log")
                .is_none()
        );
        assert!(!directory.path().join("records/diagnostics.jsonl").exists());
        assert!(
            serde_json::to_value(&config)
                .unwrap()
                .get("agent_map_file")
                .is_none()
        );
        assert!(!directory.path().join("retired-map.json").exists());
        assert_eq!(config.reload_id.as_deref(), Some("owned-reload"));
        assert!(
            !config.agent_api_enabled && !config.sse_streaming_enabled && config.sse_stream_json
        );
        assert!(!config.flow_store_enabled);
        assert_eq!(
            config.flow_store_db_path,
            root.join("records/flows.sqlite3")
        );
        assert_eq!(
            (config.flow_pruner_max, config.flow_pruner_max_body_bytes),
            (7, 11)
        );
        assert_eq!(config.admin_shield_extra_ports, "19091");
        assert_eq!(config.ignore_hosts, ["example.invalid:443"]);
        assert_eq!(config.via_token.as_deref(), Some("owned"));
        assert_eq!(config.collaboration.max_participants, 3);
        assert_eq!(config.collaboration.max_message_bytes, 0);
        assert_eq!(config.collaboration.default_ttl_seconds, 17);
        let settings = config.native_settings.unwrap();
        let capture = settings.capture.store_settings();
        assert_eq!(capture.max_request_body_bytes, 2);
        assert_eq!(capture.max_response_body_bytes, 3);
        assert_eq!(capture.preview_text_chars, 4);
        assert_eq!(
            capture.compress_bodies,
            safeyolo_proxy::circuits::CircuitValue::Bool(false)
        );
        assert_eq!(settings.capture.queue_max, 6);
        assert_eq!(settings.observations.items, 17);
        assert_eq!(settings.observations.bytes, 32768);
        let trace = settings.trace.store_settings();
        assert_eq!(trace.ttl_s, 10);
        assert_eq!(trace.global_max, 11.into());
        assert_eq!(trace.per_agent_max, 12.into());
        assert_eq!(trace.steps_max, 13.into());
        assert_eq!(trace.details_max_bytes, 14.into());
        let audit = settings.audit.writer_settings();
        assert_eq!(audit.max_queue, 15.into());
        assert_eq!(audit.max_bytes, 16.into());
        assert_eq!(audit.backups, 2.into());
        assert_eq!(
            settings.agent_launcher.default.as_deref(),
            Some("tmux-window")
        );
        assert_eq!(settings.agent_launcher.tmux_session, "owned");
        assert_eq!(
            (
                settings.desktop.size.as_str(),
                settings.desktop.present_host_port
            ),
            ("640x480", 19590)
        );
        assert!(settings.command_centre.enabled && settings.web.tailnet_enabled);
        assert_eq!(settings.command_centre.events_port, 19091);
        assert_eq!(settings.command_centre.share, "tailnet");
        assert_eq!(
            (
                settings.command_centre.tailnet_admin_port,
                settings.command_centre.tailnet_events_port
            ),
            (19443, 19444)
        );
        assert_eq!(
            (
                settings.web.host.as_str(),
                settings.web.port,
                settings.web.tailnet_port
            ),
            ("localhost", 18081, 8443)
        );
        // Retain the existing capture owner's negative slice semantics and
        // the recorder's nonpositive unbounded queue setting.
        std::fs::write(
            &path,
            "[capture]\nmax_response_body_bytes=-1\npreview_text_chars=-2\nqueue_max=-1\n",
        )
        .unwrap();
        let capture = read(&path).unwrap().native_settings.unwrap().capture;
        assert_eq!(capture.store_settings().max_response_body_bytes, -1);
        assert_eq!(capture.store_settings().preview_text_chars, -2);
        assert_eq!(capture.queue_max, -1);
    }

    #[test]
    fn native_configuration_rejects_old_owners_and_wrong_setting_types() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        for (source, field) in [
            ("[addons]\n", "addons"),
            ("[modes]\n", "modes"),
            ("[proxy]\n", "proxy"),
            ("network_guard_block=false", "network_guard_block"),
            ("[capture]\ncompress_bodies='false'", "boolean"),
            ("[capture]\nqueue_max=1.5", "number"),
            ("[trace]\nsteps_max=1.2", "number"),
            ("[command_centre]\nevents_port=70000", "number"),
            ("[desktop]\nsize=42", "string"),
            ("[audit]\nunknown=1", "unknown"),
            ("data_dir=42", "data_dir"),
            ("[listeners]\nagent_id='alice'", "sequence"),
            ("parent_proxy_hosts='example.test'", "sequence"),
            ("parent_proxy_hosts=[42]", "string"),
            (
                "parent_proxy_hosts=['*.example.test']",
                "parent_proxy_hosts",
            ),
            (
                "parent_proxy_hosts=['example.test:443']",
                "parent_proxy_hosts",
            ),
        ] {
            std::fs::write(&path, source).unwrap();
            let error = read(&path).unwrap_err().to_string();
            assert!(error.contains(field), "{source}: {error}");
        }
    }
}

mod native_policy {
    use safeyolo_proxy::policy::native::name_control_fields;
    use safeyolo_proxy::policy::{self, Policy};
    use serde_json::json;
    use std::{path::Path, sync::Arc};

    #[test]
    fn nondefault_control_flags_reach_existing_runtime_consumers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        let config_path = directory.path().join("config.toml");
        std::fs::write(&config_path, "").unwrap();
        let source = r#"
[controls.network]
enabled=false
action="warn"
homoglyph=false
[controls.credentials]
enabled=false
action="warn"
[controls.patterns]
enabled=false
request="warn"
response="warn"
websocket_request="warn"
websocket_response="warn"
[controls.circuits]
enabled=false
failure_threshold=-1
success_threshold=-2
half_open_max_requests=-3
[controls.test_context]
action="warn"
"#;
        let policy = Policy::native_source(source, &path, None, 0.).unwrap();
        let mut config = safeyolo_proxy::native_config::read(&config_path).unwrap();
        policy.native_controls().unwrap().configure(&mut config);
        assert!(
            !config.network_guard_enabled
                && !config.network_guard_block
                && !config.network_guard_homoglyph
        );
        assert!(
            !config.credential_guard_block
                && !config.circuit_breaker_enabled
                && !config.test_context_block
        );
        assert!(config.inspection.is_none());
        assert!(!policy.is_addon_enabled(
            policy::Addon::CredentialGuard,
            Some("owned.invalid"),
            Some("alice")
        ));
        let sensor = policy.sensor_config().unwrap();
        assert_eq!(sensor["addons"]["circuit_breaker"]["failure_threshold"], -1);
        assert_eq!(sensor["addons"]["circuit_breaker"]["success_threshold"], -2);
        assert_eq!(
            sensor["addons"]["circuit_breaker"]["half_open_max_requests"],
            -3
        );
        let enabled = Policy::native_source(
            &source.replace("enabled=false", "enabled=true"),
            &path,
            None,
            0.,
        )
        .unwrap();
        enabled.native_controls().unwrap().configure(&mut config);
        let inspection = config.inspection.unwrap();
        assert!(
            !inspection.block_request
                && !inspection.block_response
                && !inspection.block_websocket_request
                && !inspection.block_websocket_response
        );
    }

    #[test]
    fn named_controls_feed_existing_detectors_and_report_nested_sources() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        let source = r#"
[hosts]
"*"={egress="deny"}
"exempt.invalid"={exceptions=["patterns"]}
[controls.credentials]
detection_level="paranoid"
standard_auth_headers=["x-owned-auth"]
use_default_credential_rules=false
[controls.credentials.entropy]
min_length=8
min_charset_diversity=0.25
min_shannon_entropy=2.0
[controls.credentials.safe_headers]
safe_patterns=["^owned-.*$"]
[controls.patterns]
builtin_sets=["secrets"]
request="warn"
[controls.circuits]
failure_threshold=2
success_threshold=1
timeout_seconds=9
half_open_max_requests=1
use_exponential_backoff=false
max_timeout_seconds=10
backoff_multiplier=1.5
jitter_factor=0.0
streak_decay_seconds=13
excluded_domains=["owned.invalid"]
[controls.test_context]
target_hosts=["owned.invalid"]
inject_declared=true
declared_ttl=4
[logging.quiet_hosts]
hosts=["quiet.invalid"]
[logging.quiet_hosts.paths]
"owned.invalid"=["/events/*"]
"#;
        let policy = Policy::native_source(source, &path, None, 0.).unwrap();
        policy
            .with_credential_guard_config(|value| {
                let settings = &value["addons"]["credential_guard"];
                assert_eq!(settings["detection_level"], "paranoid");
                assert_eq!(settings["standard_auth_headers"], json!(["x-owned-auth"]));
                assert_eq!(settings["use_default_credential_rules"], false);
                assert_eq!(
                    settings["safe_headers"]["safe_patterns"],
                    json!(["^owned-.*$"])
                );
                assert_eq!(
                    settings["entropy"],
                    json!({"min_length":8.0,"min_charset_diversity":0.25,"min_shannon_entropy":2.0})
                );
            })
            .unwrap();
        let sensor = policy.sensor_config().unwrap();
        assert_eq!(
            sensor["addons"]["test_context"]["target_hosts"],
            json!(["owned.invalid"])
        );
        assert_eq!(
            sensor["addons"]["pattern_scanner"]["builtin_sets"],
            json!(["secrets"])
        );
        assert_eq!(sensor["addons"]["circuit_breaker"]["failure_threshold"], 2);
        assert!(!policy.is_addon_enabled(
            policy::Addon::PatternScanner,
            Some("exempt.invalid"),
            Some("alice")
        ));
        assert!(policy.is_addon_enabled(
            policy::Addon::PatternScanner,
            Some("neighbor.invalid"),
            Some("alice")
        ));
        let quiet = safeyolo_proxy::request_logger::RequestLogger::default();
        let writer = safeyolo_proxy::audit::Writer::new(
            directory.path().join("audit.jsonl"),
            safeyolo_proxy::audit::Settings::default(),
        );
        let mut exchange = safeyolo_proxy::request_logger::Exchange::new(
            safeyolo_proxy::audit::Attribution::default(),
            Some("alice".into()),
        );
        // The existing logger consumes the compiled quiet rule, without loading a sibling file.
        quiet
            .request(
                Some(&policy),
                &mut exchange,
                &safeyolo_proxy::request_logger::Request {
                    method: "GET",
                    parsed: Ok(safeyolo_proxy::request_logger::PrettyUrl {
                        host: "quiet.invalid",
                        path: "/",
                    }),
                    request_id: None,
                    client: None,
                },
                || Ok(0),
                &writer,
            )
            .unwrap();
        assert!(exchange.quieted());
        assert!(writer.shutdown(std::time::Duration::from_secs(3)).unwrap());
        let view = policy.native_view(&path).unwrap();
        assert_eq!(
            view["sources"]["controls.credentials.entropy.min_length"],
            json!(path)
        );
        assert_eq!(
            view["sources"]["controls.credentials.entropy.min_shannon_entropy"],
            json!(path)
        );
        assert_eq!(view["sources"]["controls.network.action"], "default");
        assert_eq!(
            view["effective"]["controls"]["circuits"]["streak_decay_seconds"],
            13.0
        );
        assert!(view["effective"].get("addons").is_none());
    }

    #[test]
    fn native_control_labels_do_not_rewrite_raw_evidence() {
        let raw = json!({"addon":"user-annotation","reason":"addon_disabled"});
        let mut value = json!({"addon":"pattern-scanner","steps":[{"addon":"network-guard","reason":"addon_disabled"}],
            "context":raw,"details":raw,"body":raw});
        name_control_fields(&mut value);
        assert_eq!(value["control"], "patterns");
        assert_eq!(
            value["steps"][0],
            json!({"control":"network","reason":"control_disabled"})
        );
        for field in ["context", "details", "body"] {
            assert_eq!(value[field], raw);
        }
    }

    #[test]
    fn native_gateway_tokens_follow_service_scope_and_named_list_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        let list = directory.path().join("destinations.txt");
        std::fs::write(&list, "old.invalid\n").unwrap();
        let definition = "schema_version: 1\nname: demo\ndefault_host: old.invalid\ncapabilities:\n  reader:\n    routes: [{methods: [GET], path: /read}]\n  writer:\n    routes: [{methods: [POST], path: /write}]\n";
        let registry = Arc::new(
            safeyolo_proxy::services::Registry::from_sources(
                &[("demo.yaml".into(), definition.into())],
                &[],
            )
            .unwrap(),
        );
        let source = r#"
[lists]
destinations='destinations.txt'
[hosts.'$destinations']
service='demo'
egress='allow'
[agents.alice]
agent_id='ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
[agents.alice.services.demo]
capability='reader'
token='provider'
account='agent'
"#;
        let policy = Policy::native_source(source, &path, Some(registry.clone()), 0.).unwrap();
        let token = policy.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
            .as_str()
            .unwrap()
            .to_owned();
        let rules = format!("{source}\n[agents.alice.hosts.'other.invalid']\negress='deny'\n");
        let edited = policy.reload_native_source(&rules, &path).unwrap();
        assert!(
            edited.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"].as_str()
                == Some(&token)
        );
        assert!(
            edited.baseline().unwrap().unwrap()["gateway"]
                == *edited.gateway().unwrap().canonical_gateway()
        );
        for changed in [
            source.replace("token='provider'", "token='replacement'"),
            source.replace("capability='reader'", "capability='writer'"),
            source.replace("account='agent'", "account='other'"),
            source.replace(
                "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            source.replace("service='demo'", "service='other'"),
            format!(
                "{source}\n[[agents.alice.contract_bindings]]\nservice='demo'\ncapability='reader'\ntemplate='read.v1'\nbound_values={{project='alpha'}}\n"
            ),
        ] {
            let changed = policy.reload_native_source(&changed, &path).unwrap();
            assert!(
                changed.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
                    .as_str()
                    != Some(&token)
            );
        }
        // A TOML datetime and a quoted timestamp can have the same JSON text.
        // Reusing the string binding must not hide the changed source type.
        let quoted = source.replace("account='agent'", "account='2026-01-01T00:00:00Z'");
        let quoted = policy.reload_native_source(&quoted, &path).unwrap();
        let typed = source.replace("account='agent'", "account=2026-01-01T00:00:00Z");
        let typed = quoted.reload_native_source(&typed, &path).unwrap();
        assert!(
            quoted.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
                != typed.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
        );
        std::fs::write(&list, "new.invalid\n").unwrap();
        let changed = policy.reload_native_source(source, &path).unwrap();
        let gateway = changed.gateway().unwrap().canonical_gateway();
        assert!(gateway["agent_env"]["alice"]["demo"].as_str() != Some(&token));
        assert_eq!(gateway["host_map"]["new.invalid"], "demo");
        assert!(gateway["host_map"].get("old.invalid").is_none());
        let revoked = policy.reload_native_source(&source.replace("[agents.alice.services.demo]\ncapability='reader'\ntoken='provider'\naccount='agent'", ""), &path).unwrap();
        assert!(
            revoked.gateway().unwrap().canonical_gateway()["token_map"]
                .as_object()
                .unwrap()
                .is_empty()
        );
        let restored = revoked.reload_native_source(source, &path).unwrap();
        assert!(
            restored.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"].as_str()
                != Some(&token)
        );
        let catalog = Arc::new(
            safeyolo_proxy::services::Registry::from_sources(
                &[("demo.yaml".into(), definition.replace("/read", "/updated"))],
                &[],
            )
            .unwrap(),
        );
        let (changed, _) = Policy::native_source_with_expired_hosts(
            source,
            &path,
            Some(catalog),
            0.,
            Some(&restored),
        )
        .unwrap();
        assert!(
            restored.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
                != changed.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
        );
        let restarted = Policy::native_source(source, &path, Some(registry), 0.).unwrap();
        assert!(
            restarted.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"].as_str()
                != Some(&token)
        );
    }

    #[test]
    fn native_service_binding_constraint_and_risk_compile_for_the_owned_scope() {
        let definition = json!({"schema_version":1,"name":"demo","default_host":"service.invalid",
            "capabilities":{"reader":{"contract":{"template":"native.read.v1",
                "bindings":{"project":{"source":"operator","type":"string"}},
                "operations":[{"name":"read","request":{"method":"GET","path":"/projects/{project}",
                    "path_params":{"project":{"equals_var":"project"}}}}],
                "enforcement":{"request_shape":"enforced"}}}}});
        let registry = safeyolo_proxy::services::Registry::from_sources(
            &[("demo.yaml".into(), definition.to_string())],
            &[],
        )
        .unwrap();
        let source = r#"
[hosts."service.invalid"]
egress="allow"
service="demo"
[agents.alice.services.demo]
capability="reader"
account="owned"
[[agents.alice.contract_bindings]]
service="demo"
capability="reader"
template="native.read.v1"
bound_values={project="alpha"}
grantable_operations=["read"]
[[risk]]
agent="alice"
account="owned"
service="demo"
tactics=["impact"]
decision="allow"
"#;
        let path = Path::new("/owned/policy.toml");
        let policy = Policy::native_source(source, path, Some(Arc::new(registry)), 0.).unwrap();
        let sensor = policy.native_sensor_config().unwrap().unwrap();
        assert_eq!(
            sensor
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([
                "credential_rules",
                "scan_patterns",
                "policy_hash",
                "controls",
                "logging"
            ])
        );
        assert!(!sensor.to_string().contains("contract_bindings"));
        assert_eq!(
            policy.native_view(path).unwrap()["effective"]["agents"]["alice"]["services"]["demo"]["account"],
            "owned"
        );
        let request = policy::GatewayRequest {
            service: "demo",
            capability: "reader",
            agent: "alice",
            method: "GET",
            path: "/projects/alpha",
        };
        assert_eq!(
            policy.evaluate_gateway_request(request).effect,
            policy::Effect::Allow
        );
        for denied in [
            policy::GatewayRequest {
                agent: "bob",
                ..request
            },
            policy::GatewayRequest {
                path: "/projects/beta",
                ..request
            },
            policy::GatewayRequest {
                method: "POST",
                ..request
            },
        ] {
            assert_eq!(
                policy.evaluate_gateway_request(denied).effect,
                policy::Effect::Deny
            );
        }
        let tactics = ["impact".into()];
        let risky = policy::RiskyRouteRequest {
            service: "demo",
            agent: "alice",
            account: "owned",
            tactics: &tactics,
            enables: &[],
            irreversible: false,
            method: "POST",
            path: "/write",
        };
        assert_eq!(
            policy.evaluate_risky_route(risky).effect,
            policy::Effect::Allow
        );
        for other in [
            policy::RiskyRouteRequest {
                agent: "bob",
                ..risky
            },
            policy::RiskyRouteRequest {
                account: "neighbor",
                ..risky
            },
            policy::RiskyRouteRequest {
                service: "neighbor",
                ..risky
            },
        ] {
            assert_eq!(
                policy.evaluate_risky_route(other).effect,
                policy::Effect::Prompt
            );
        }
    }

    #[test]
    fn native_authoring_reuses_precedence_and_ignores_sibling_addon_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        std::fs::create_dir(directory.path().join("addons.yaml")).unwrap();
        std::fs::write(
            &path,
            "budget=12\n[hosts]\n'*'={egress='deny'}\n'owned.invalid'={egress='allow'}\n[controls.test_context]\ndeclared_ttl=7\n",
        )
        .unwrap();
        let mut policy = Policy::from_native_path(&path).unwrap();
        policy.observe_baseline_files(None).unwrap();
        assert!(!policy.baseline_files_changed().unwrap());
        let request = policy::NetworkRequest {
            host: "owned.invalid",
            port: Some(80),
            method: "GET",
            path: "/",
            agent: Some("alice"),
        };
        assert_eq!(
            policy
                .evaluate(request, policy::current_time_ms(), true)
                .unwrap()
                .effect,
            policy::Effect::Allow
        );
        let denied = policy::NetworkRequest {
            host: "unlisted.invalid",
            ..request
        };
        assert_eq!(
            policy
                .evaluate(denied, policy::current_time_ms(), true)
                .unwrap()
                .effect,
            policy::Effect::Deny
        );
        assert_eq!(
            policy.native_view(&path).unwrap()["effective"]["hosts"]["*"]["egress"],
            "deny"
        );
        assert_eq!(
            policy.native_view(&path).unwrap()["effective"]["controls"]["network"]["action"],
            "block"
        );
        let config_path = directory.path().join("config.toml");
        std::fs::write(&config_path, "").unwrap();
        let mut config = safeyolo_proxy::native_config::read(&config_path).unwrap();
        policy.native_controls().unwrap().configure(&mut config);
        assert_eq!(config.test_context_declared_ttl, json!(7));
    }

    #[test]
    fn native_validation_names_replaced_and_invalid_controls() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        for (source, expected) in [
            ("[addons.network_guard]\nenabled=false", "addons"),
            ("required=['network_guard']", "required"),
            ("[controls.network_guard]\nenabled=false", "network_guard"),
            ("[controls.network]\naction='allow'", "controls"),
            ("[controls.network]\nenabled='true'", "controls"),
            ("[controls.test_context]\ndeclared_ttl=2.5", "declared_ttl"),
            ("[controls.test_context]\ndeclared_ttl=0", "declared_ttl"),
            ("[agents.alice]\negress='invalid'", "egress"),
            ("[hosts]\n'owned.invalid'={rate=0}", "rate"),
        ] {
            std::fs::write(&path, source).unwrap();
            assert!(
                Policy::from_native_path(&path)
                    .unwrap_err()
                    .to_string()
                    .contains(expected)
            );
        }
    }

    #[test]
    fn internal_credential_fields_explain_supported_authoring() {
        let path = Path::new("/owned/policy.toml");
        for field in ["credential_rules", "credentials"] {
            for value in ["[]", "{}", "'legacy'", "false", "1"] {
                let error = Policy::native_source(&format!("{field} = {value}"), path, None, 0.)
                    .unwrap_err()
                    .to_string();
                assert!(error.contains(&format!("unsupported field '{field}'")));
                assert!(error.contains("use [credential.<name>] with match = ['...']"));
            }
        }
        let policy = Policy::native_source(
            r#"[credential.synthetic-fixture]
match = ['\Afixture-[A-Za-z0-9_-]{20,}\Z']
headers = ["authorization"]
allowed_hosts = ["allowed.invalid"]
"#,
            path,
            None,
            0.,
        )
        .unwrap();
        let sensor = policy.native_sensor_config().unwrap().unwrap();
        assert_eq!(sensor["credential_rules"][0]["name"], "synthetic-fixture");
        assert_eq!(
            sensor["credential_rules"][0]["patterns"],
            json!([r"\Afixture-[A-Za-z0-9_-]{20,}\Z"])
        );
        assert_eq!(
            sensor["credential_rules"][0]["header_names"],
            json!(["authorization"])
        );
        assert_eq!(
            sensor["credential_rules"][0]["allowed_hosts"],
            json!(["allowed.invalid"])
        );
    }
}

mod request_logger {
    use safeyolo_proxy::{
        audit::{
            Attribution, AttributionStatus, Event, Initiator, Kind, Settings, Severity, Writer,
            parse_record,
        },
        policy::{Format, Policy},
        request_logger::{Exchange, PrettyUrl, Request, RequestLogger, Response},
    };
    use serde_json::{Value, json};
    use std::time::Duration;
    fn attribution() -> Attribution {
        Attribution {
            evidence_owner: Some("alice".into()),
            trusted_transport_identity: Some("alice".into()),
            initiator: Some(Initiator::Unknown),
            status: Some(AttributionStatus::Resolved),
            provenance: Some(json!({"transport_source":"uds","uds_agent":"alice"}).into()),
        }
    }

    fn connection(id: &str, upstream: bool) -> Event {
        let mut event = Event::new(
            "network.connection",
            Kind::Network,
            Severity::Low,
            "Connection observed",
        );
        event.attribution = Some(attribution());
        event.details = json!({
            "instance_id":"instance-a", "runtime_id":"runtime-1", "connection_id":id,
            "leg":if upstream {"proxy_to_upstream"} else {"client_to_proxy"},
            "transport":if upstream {"tcp"} else {"unix"},
            "started_at":"2026-10-27T12:00:00Z", "ended_at":null, "state":"open",
            "local_endpoint":if upstream {json!({"type":"ip","address":"127.0.0.1:45000"})}
                else {json!({"type":"unix","path":"/run/alice.sock"})},
            "remote_endpoint":if upstream {json!({"type":"ip","address":"203.0.113.10:443"})}
                else {Value::Null},
            "requested_target":if upstream {Some("example.com:443")} else {None},
            "resolved_peer":if upstream {Some("203.0.113.10:443")} else {None},
            "ingress":"agent-uds"
        })
        .into();
        event
    }

    #[test]
    fn quiet_hosts_suppresses_verbose_transactions_but_not_sparse_connections() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let writer = Writer::new(path.clone(), Settings::default());
        let policy = Policy::parse_at(
            r#"{"addons":{"request_logger":{"quiet_hosts":{"hosts":["quiet.invalid"]}}}}"#,
            Format::Json,
            0.,
        )
        .unwrap();
        let logger = RequestLogger::default();
        let mut exchange = Exchange::new(attribution(), Some("alice".into()));
        let request = Request {
            method: "GET",
            parsed: Ok(PrettyUrl {
                host: "quiet.invalid",
                path: "/",
            }),
            request_id: Some("F1"),
            client: None,
        };
        logger
            .request(
                Some(&policy),
                &mut exchange,
                &request,
                || panic!("quiet request must not inspect content"),
                &writer,
            )
            .unwrap();
        logger
            .response(
                &exchange,
                &request,
                &Response {
                    status: Some(200),
                    start_time: None,
                    now: 0.,
                    blocked_by: None,
                    block_reason: None,
                    credential_fingerprint: None,
                    attribution_quarantined: false,
                },
                || panic!("quiet response must not inspect content"),
                &writer,
            )
            .unwrap();
        writer.emit(connection("C1", false)).unwrap();
        writer.emit(connection("S1", true)).unwrap();
        assert!(writer.shutdown(Duration::from_secs(3)).unwrap());
        let rows: Vec<_> = std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| parse_record(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|row| row["event"] == "network.connection" && row["schema_version"] == 2)
        );
        assert_eq!(logger.stats().unwrap().requests_quieted, 1.into());
    }
}
