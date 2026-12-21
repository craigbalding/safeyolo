use super::*;
use crate::{Bindings, Definitions, Inspection, digest};
use serde_json::json;
use std::{fs, path::Path};

struct Text;
impl Definitions for Text {
    fn inspect(&self, _: Kind, _: &[u8]) -> Result<Inspection, String> {
        Ok(Inspection::default())
    }
    fn validate(&self, _: Kind, _: &[u8], _: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
        Ok(())
    }
}
fn candidate(
    source: &str,
    requirements: &str,
    values: BTreeMap<String, serde_json::Value>,
) -> Candidate {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("access.toml"), source).unwrap();
    let manifest = root.path().join("project.toml");
    fs::write(&manifest, format!("schema='{}'\n[[definitions]]\nname='access'\nkind='policy'\npath='access.toml'\n{requirements}", crate::SCHEMA)).unwrap();
    crate::check(
        &manifest,
        Bindings {
            values,
            ..Default::default()
        },
        &Text,
    )
}
fn selected(scope: Scope) -> Deployment {
    Deployment {
        name: "example".into(),
        agents: BTreeMap::from([("worker".into(), "alice".into())]),
        services: BTreeMap::new(),
        rooms: BTreeMap::new(),
        scope,
    }
}
const BASE: &str = "# keep operator comments\nbudget=44\n[hosts]\n'*'={egress='deny'}\n[agents.alice]\nagent_id='ag-alice'\nlauncher='codex'\n[agents.alice.hosts]\n'old.test'={egress='allow'}\n[agents.bob]\nagent_id='ag-bob'\nmemory_mb=2048\n[unrelated]\noperator_note='keep me'\n";
fn parse(source: &str) -> toml::Value {
    toml::from_str(source).unwrap()
}

#[test]
fn shared_fields_use_retained_requests_without_requiring_a_live_peer_agent() {
    let first = candidate(
        "[hosts]\n'shared.test'={egress='allow'}\n'first.test'={egress='allow'}\n",
        "",
        BTreeMap::new(),
    );
    let adopted = compose(&first, BASE, &selected(Scope::Instance)).unwrap();
    let owned = crate::reconciliation::changes(BASE, &adopted).unwrap();
    let peer = candidate(
        "[hosts]\n'shared.test'={egress='allow'}\n",
        "",
        BTreeMap::new(),
    );
    let mut deployment = selected(Scope::Instance);
    deployment.agents.insert("worker".into(), "bob".into());
    let mut current = parse(&adopted);
    current["agents"].as_table_mut().unwrap().remove("bob");
    let current = toml::to_string(&current).unwrap();
    assert!(compose(&peer, &current, &deployment).is_err());
    let shared = crate::reconciliation::shared_paths(&owned, &peer, &deployment).unwrap();
    assert_eq!(
        shared,
        std::collections::BTreeSet::from([vec![
            "hosts".into(),
            "shared.test".into(),
            "egress".into()
        ]])
    );
    let retired = parse(&crate::reconciliation::withdraw(&current, &owned, &shared).unwrap());
    assert_eq!(
        retired["hosts"]["shared.test"]["egress"].as_str(),
        Some("allow")
    );
    assert!(retired["hosts"].get("first.test").is_none());
    assert!(retired["agents"].get("bob").is_none());
}

#[test]
fn scoped_composition_preserves_inherited_authority_identities_and_unrelated_source() {
    let input = candidate(
        "[hosts]\n'project.test'={egress='allow'}\n[agents.worker]\nmemory_mb=1024\n",
        "",
        BTreeMap::new(),
    );
    let output = compose(&input, BASE, &selected(Scope::Agents)).unwrap();
    let result = parse(&output);
    assert!(output.contains("# keep operator comments"));
    assert_eq!(
        result["agents"]["alice"]["hosts"]["old.test"]["egress"].as_str(),
        Some("allow")
    );
    assert_eq!(
        result["agents"]["alice"]["hosts"]["project.test"]["egress"].as_str(),
        Some("allow")
    );
    assert_eq!(result["hosts"], parse(BASE)["hosts"]);
    assert_eq!(result["agents"]["bob"], parse(BASE)["agents"]["bob"]);
    assert_eq!(result["unrelated"], parse(BASE)["unrelated"]);
    assert_eq!(
        result["agents"]["alice"]["agent_id"].as_str(),
        Some("ag-alice")
    );
    assert_eq!(
        parse(&compose(&input, &output, &selected(Scope::Agents)).unwrap()),
        result
    );
}

#[test]
fn instance_scope_is_operator_selected_and_changes_are_explicit() {
    let input = candidate(
        "budget=90\n[hosts]\n'*'={egress='allow'}\n",
        "",
        BTreeMap::new(),
    );
    assert!(
        compose(&input, BASE, &selected(Scope::Agents))
            .unwrap_err()
            .contains("--scope instance")
    );
    let output = compose(&input, BASE, &selected(Scope::Instance)).unwrap();
    assert_eq!(
        parse(&output)["hosts"]["*"]["egress"].as_str(),
        Some("allow")
    );
    assert_eq!(parse(&output)["budget"].as_integer(), Some(90));
    assert_eq!(parse(&output)["agents"], parse(BASE)["agents"]);
}

#[test]
fn local_workspace_mount_and_default_memory_use_the_same_composition() {
    let input = candidate(
        "[agents.worker]\nlauncher='codex'\n",
        "[requirements.checkout]\nkind='workspace'\nsubject='worker'\n[requirements.extra]\nkind='mount'\nsubject='worker'\ndestination='/data'\n[requirements.memory]\nkind='memory_mb'\nsubject='worker'\nchoice='default'\nvalue=512\n",
        BTreeMap::from([
            ("checkout".into(), json!("/operator/work")),
            ("extra".into(), json!("/operator/data")),
            ("memory".into(), json!(1024)),
        ]),
    );
    let result = parse(&compose(&input, BASE, &selected(Scope::Agents)).unwrap());
    let settings = crate::lifecycle::agent_settings(&input, &selected(Scope::Agents)).unwrap();
    assert_eq!(settings["alice"]["folder"], "/operator/work");
    assert!(settings["alice"].get("memory_mb").is_none());
    assert!(settings["alice"].get("agent_id").is_none());
    assert_eq!(
        result["agents"]["alice"]["folder"].as_str(),
        Some("/operator/work")
    );
    assert_eq!(
        result["agents"]["alice"]["mounts"][0].as_str(),
        Some("/operator/data:/data")
    );
    assert_eq!(
        result["agents"]["alice"]["memory_mb"].as_integer(),
        Some(1024)
    );
}

#[test]
fn fixed_choices_and_control_substitution_are_rechecked_at_adoption() {
    let mut input = candidate(
        "[agents.worker]\nmemory_mb=512\n",
        "[requirements.memory]\nkind='memory_mb'\nsubject='worker'\nchoice='default'\nvalue=512\n",
        BTreeMap::new(),
    );
    input.selections.get_mut("memory").unwrap().value = Some(json!(1024));
    (input.definition_id, input.candidate_id) = input.identities();
    assert!(
        compose(&input, BASE, &selected(Scope::Agents))
            .unwrap_err()
            .contains("fixed agents.worker.memory_mb")
    );
    let file = input.files.get_mut("fixed:project:access.toml").unwrap();
    file.bytes.push(b' ');
    assert!(input.verify().unwrap_err().contains("identity mismatch"));
    file_sha_control(&mut input);
    input
        .selections
        .get_mut("memory")
        .unwrap()
        .requirement
        .choice = crate::Choice::Fixed;
    (input.definition_id, input.candidate_id) = input.identities();
    assert!(input.verify().unwrap_err().contains("declaration"));
}
fn file_sha_control(input: &mut Candidate) {
    for file in input.files.values_mut() {
        file.sha256 = digest(&file.bytes);
    }
    (input.definition_id, input.candidate_id) = input.identities();
}

#[test]
fn existing_target_and_every_requested_agent_must_be_selected() {
    let input = candidate(
        "[agents.worker]\nmemory_mb=512\n[agents.other]\nmemory_mb=1024\n",
        "",
        BTreeMap::new(),
    );
    assert!(
        compose(&input, BASE, &selected(Scope::Agents))
            .unwrap_err()
            .contains("other")
    );
    let mut deployment = selected(Scope::Agents);
    deployment.agents.insert("other".into(), "missing".into());
    assert!(
        compose(&input, BASE, &deployment)
            .unwrap_err()
            .contains("not configured")
    );
    assert!(!Path::new("/__safeyolo_assessment__").exists());
}

#[test]
fn rule_replacement_preserves_unrelated_rules_and_argument_lists_replace_whole() {
    let base = format!(
        "{BASE}\n[[permissions]]\naction='network:request'\nresource='restricted.test/*'\neffect='deny'\n[[permissions]]\naction='network:request'\nresource='other.test/*'\neffect='allow'\n"
    );
    let input = candidate(
        "[agents.worker]\nuser_default_args=['new']\n[[permissions]]\naction='network:request'\nresource='restricted.test/*'\neffect='allow'\n",
        "",
        BTreeMap::new(),
    );
    let result = parse(&compose(&input, &base, &selected(Scope::Instance)).unwrap());
    assert_eq!(result["permissions"].as_array().unwrap().len(), 2);
    assert_eq!(result["permissions"][0]["effect"].as_str(), Some("allow"));
    assert_eq!(
        result["permissions"][1]["resource"].as_str(),
        Some("other.test/*")
    );
}

#[test]
fn retained_kinds_and_fixed_choices_cannot_be_substituted_after_resolution() {
    let mut input = candidate(
        "[hosts]\n'example.test'={egress='allow'}\n",
        "[requirements.fixed]\nkind='parameter'\nchoice='fixed'\nvalue='required'\n",
        BTreeMap::new(),
    );
    input
        .files
        .get_mut("fixed:project:access.toml")
        .unwrap()
        .kind = Kind::Artifact;
    (input.definition_id, input.candidate_id) = input.identities();
    assert!(input.verify().unwrap_err().contains("kind"));
}

#[test]
fn logical_agent_rule_and_local_service_names_bind_to_actual_deployment_names() {
    let input = candidate(
        "[agents.worker.services]\nreports='read'\n[[permissions]]\naction='network:request'\nresource='service.test/*'\neffect='allow'\n[permissions.conditions]\nagent='worker'\n",
        "[requirements.credential]\nkind='credential'\nsubject='worker'\nservice='reports'\n",
        BTreeMap::from([("credential".into(), json!("selected-vault-reference"))]),
    );
    let mut deployment = selected(Scope::Instance);
    deployment
        .services
        .insert("reports".into(), "local_reports".into());
    let result = parse(&compose(&input, BASE, &deployment).unwrap());
    assert_eq!(
        result["permissions"][0]["conditions"]["agent"].as_str(),
        Some("alice")
    );
    assert_eq!(
        result["agents"]["alice"]["services"]["local_reports"]["token"].as_str(),
        Some("selected-vault-reference")
    );
    assert_eq!(
        result["agents"]["alice"]["services"]["local_reports"]["capability"].as_str(),
        Some("read")
    );
}

#[test]
fn fixed_read_only_mounts_and_shared_gateway_mapping_scope_are_explicit() {
    let input = candidate(
        "",
        "[requirements.extra]\nkind='mount'\nsubject='worker'\ndestination='/data'\nread_only=true\n",
        BTreeMap::from([("extra".into(), json!("/operator/data"))]),
    );
    let result = parse(&compose(&input, BASE, &selected(Scope::Agents)).unwrap());
    assert_eq!(
        result["agents"]["alice"]["mounts"][0].as_str(),
        Some("/operator/data:/data:ro")
    );
    let request = candidate(
        "[hosts.'service.test']\nservice='reports'\n",
        "",
        BTreeMap::new(),
    );
    assert!(
        compose(&request, BASE, &selected(Scope::Agents))
            .unwrap_err()
            .contains("instance gateway")
    );
    assert!(compose(&request, BASE, &selected(Scope::Instance)).is_ok());
}

#[test]
fn actual_agent_aliases_coalesce_compatible_fields_and_reject_conflicts() {
    for (field, first, second) in [
        ("memory_mb", "512", "513"),
        ("folder", "'/operator/first'", "'/operator/second'"),
        (
            "mounts",
            "['/operator/data:/data:ro']",
            "['/operator/data:/data']",
        ),
        (
            "services",
            "{reports={capability='read',token='first'}}",
            "{reports={capability='read',token='second'}}",
        ),
    ] {
        let mut deployment = selected(Scope::Agents);
        deployment.agents.insert("alias".into(), "alice".into());
        let source =
            |value| format!("[agents.worker]\n{field}={first}\n[agents.alias]\n{field}={value}\n");
        let compatible = candidate(&source(first), "", BTreeMap::new());
        let result = parse(&compose(&compatible, BASE, &deployment).unwrap());
        assert_eq!(result["agents"]["bob"], parse(BASE)["agents"]["bob"]);
        let conflict = candidate(&source(second), "", BTreeMap::new());
        let error = compose(&conflict, BASE, &deployment).unwrap_err();
        assert!(error.contains("fixed agents.worker"), "{error}");
        assert!(error.contains("fixed agents.alias"), "{error}");
        assert!(error.contains("agents.alice"), "{error}");
    }
    let input = candidate(
        "[agents.worker]\nmounts=['/operator/one:/one:ro']\n[agents.alias]\nmounts=['/operator/two:/two']\nlauncher='codex'\n",
        "",
        BTreeMap::new(),
    );
    let mut deployment = selected(Scope::Agents);
    deployment.agents.insert("alias".into(), "alice".into());
    let result = parse(&compose(&input, BASE, &deployment).unwrap());
    assert_eq!(
        result["agents"]["alice"]["mounts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        result["agents"]["alice"]["launcher"].as_str(),
        Some("codex")
    );
}

#[test]
fn local_requirements_cannot_overwrite_same_actual_setting_or_fixed_native_content() {
    for (kind, extra, native, first, second) in [
        (
            "memory_mb",
            "choice='fixed'\nvalue=512\n",
            "memory_mb=513",
            json!(512),
            json!(513),
        ),
        (
            "workspace",
            "",
            "folder='/operator/second'",
            json!("/operator/first"),
            json!("/operator/second"),
        ),
        (
            "mount",
            "destination='/data'\nread_only=true\n",
            "mounts=['/operator/second:/data:ro']",
            json!("/operator/first"),
            json!("/operator/second"),
        ),
        (
            "credential",
            "service='reports'\n",
            "services={reports={capability='read',token='second'}}",
            json!("first"),
            json!("second"),
        ),
    ] {
        let requirements = |alias, extra2: &str| {
            format!(
                "[requirements.first]\nkind='{kind}'\nsubject='worker'\n{extra}[requirements.second]\nkind='{kind}'\nsubject='{alias}'\n{extra2}"
            )
        };
        let source = if kind == "credential" {
            "[agents.worker.services]\nreports='read'\n"
        } else {
            ""
        };
        let mut deployment = selected(Scope::Agents);
        deployment.agents.insert("alias".into(), "alice".into());
        if kind == "credential" {
            deployment
                .services
                .insert("alias_reports".into(), "reports".into());
        }
        let bindings =
            |value| BTreeMap::from([("first".into(), first.clone()), ("second".into(), value)]);
        let compatible = candidate(
            source,
            &requirements("alias", extra),
            bindings(first.clone()),
        );
        compose(&compatible, BASE, &deployment).unwrap();
        // Memory fixed values belong to the declaration, rather than bindings.
        let different_extra = match kind {
            "memory_mb" => "choice='fixed'\nvalue=513\n",
            "credential" => "service='alias_reports'\n",
            _ => extra,
        };
        let conflict = candidate(
            source,
            &requirements("alias", different_extra),
            bindings(second),
        );
        let error = compose(&conflict, BASE, &deployment).unwrap_err();
        assert!(
            error.contains("requirements.first") && error.contains("requirements.second"),
            "{error}"
        );
        let fixed_source = format!("[agents.alias]\n{native}\n{source}");
        let only_first = format!("[requirements.first]\nkind='{kind}'\nsubject='worker'\n{extra}");
        let conflict = candidate(
            &fixed_source,
            &only_first,
            BTreeMap::from([("first".into(), first)]),
        );
        let error = compose(&conflict, BASE, &deployment).unwrap_err();
        assert!(
            error.contains("requirements.first") && error.contains("fixed agents.alias"),
            "{error}"
        );
    }
}

#[test]
fn scoped_hosts_cannot_overwrite_a_conflicting_fixed_agent_request() {
    for effect in ["allow", "deny"] {
        let source = format!(
            "[hosts]\n'fixed.test'={{egress='{effect}'}}\n[agents.worker.hosts]\n'fixed.test'={{egress='deny'}}\n"
        );
        let input = candidate(&source, "", BTreeMap::new());
        let result = compose(&input, BASE, &selected(Scope::Agents));
        if effect == "deny" {
            assert_eq!(
                parse(&result.unwrap())["agents"]["alice"]["hosts"]["fixed.test"]["egress"]
                    .as_str(),
                Some("deny")
            );
        } else {
            let error = result.unwrap_err();
            assert!(
                error.contains("fixed hosts") && error.contains("fixed agents.worker.hosts"),
                "{error}"
            );
        }
        // Instance scope keeps the top-level policy distinct from agent overrides.
        compose(&input, BASE, &selected(Scope::Instance)).unwrap();
    }
}
