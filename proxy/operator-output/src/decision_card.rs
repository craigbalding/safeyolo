//! Tier-1 and Tier-2 monochrome terminal renderers for `DecisionRecord`.
//!
//! Tier 1 follows the three-tier operator-interaction contract: plain English,
//! full paths without ellipsis truncation, remote principals qualified as
//! `name@host`, `Watch out:` shown only for active risks/conflicts/gaps, and
//! untrusted text stripped of CSI/OSC escapes and fenced with `| ` on every
//! wrapped line.

use safeyolo_audit_log::strip_terminal_escapes;
use safeyolo_operator_cli::decision_record::{
    DecisionRecord, DecisionStatus, DecisionSubject, UntrustedContext,
};

pub fn terminal_columns() -> usize {
    let mut size = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0 {
        let col = unsafe { size.assume_init() }.ws_col;
        if col > 0 {
            return usize::from(col).max(40);
        }
    }
    80
}

pub fn print_tier1(record: &DecisionRecord) {
    print!("{}", render_tier1(record, terminal_columns()));
}

pub fn print_tier2(record: &DecisionRecord) {
    print!("{}", render_tier2(record, terminal_columns()));
}

fn clean_inline(text: &str) -> String {
    strip_terminal_escapes(text)
        .replace('\n', " ")
        .trim()
        .to_owned()
}

/// Word-wrap `text` to `width` columns without breaking long path tokens with
/// ellipsis. Returns at least one line (empty string if input is empty).
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let max_width = width.max(20);
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.chars().count() + 1 + word.chars().count() <= max_width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_owned();
        }
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

fn push_wrapped(output: &mut String, prefix: &str, cont: &str, text: &str, columns: usize) {
    let clean = clean_inline(text);
    let width = columns.saturating_sub(prefix.chars().count()).max(20);
    for (index, line) in wrap_words(&clean, width).into_iter().enumerate() {
        output.push_str(if index == 0 { prefix } else { cont });
        output.push_str(&line);
        output.push('\n');
    }
}

fn push_bullet(output: &mut String, text: &str, columns: usize) {
    push_wrapped(output, "    • ", "      ", text, columns);
}

fn push_fenced_untrusted(output: &mut String, context: &UntrustedContext, columns: usize) {
    let speaker = clean_inline(&context.speaker);
    let cleaned = strip_terminal_escapes(&context.text);
    let width = columns.saturating_sub(6).max(20);
    output.push_str(&format!("\n  {speaker} says (untrusted):\n"));
    let mut emitted = false;
    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            if emitted {
                output.push_str("    |\n");
            }
            continue;
        }
        for wrapped in wrap_words(trimmed, width) {
            output.push_str("    | ");
            output.push_str(&wrapped);
            output.push('\n');
            emitted = true;
        }
    }
    if !emitted {
        output.push_str("    | (empty)\n");
    }
}

pub fn render_tier1(record: &DecisionRecord, columns: usize) -> String {
    let mut out = String::new();
    let title = clean_inline(&record.title);
    let heading = match &record.status {
        DecisionStatus::Expired { ended_at } => {
            format!("{title}   [EXPIRED — {}]", clean_inline(ended_at))
        }
        DecisionStatus::Stale { reason } => {
            format!("{title}   [STALE — {}]", clean_inline(reason))
        }
        _ => title,
    };
    push_wrapped(&mut out, "", "", &heading, columns);
    out.push('\n');

    match &record.subject {
        DecisionSubject::SingleGrant {
            actor,
            target_label,
            credential,
            duration,
            ..
        } => {
            push_wrapped(
                &mut out,
                "  Access:      ",
                "               ",
                &format!("{} -> {}", actor.display_name(), target_label),
                columns,
            );
            if let Some(credential) = credential {
                push_wrapped(
                    &mut out,
                    "  Credential:  ",
                    "               ",
                    credential,
                    columns,
                );
            }
            if !duration.is_empty() {
                push_wrapped(
                    &mut out,
                    "  Duration:    ",
                    "               ",
                    duration,
                    columns,
                );
            }
        }
        DecisionSubject::MultiParticipant {
            room,
            participants,
            duration,
        } => {
            let names: Vec<_> = participants
                .iter()
                .map(|p| clean_inline(&p.display_name()))
                .collect();
            push_wrapped(
                &mut out,
                "  Room:        ",
                "               ",
                room,
                columns,
            );
            push_wrapped(
                &mut out,
                "  Members:     ",
                "               ",
                &names.join(", "),
                columns,
            );
            if !duration.is_empty() {
                push_wrapped(
                    &mut out,
                    "  Duration:    ",
                    "               ",
                    duration,
                    columns,
                );
            }
        }
        DecisionSubject::PolicyDiff {
            changed_sections, ..
        } => {
            let sections: Vec<_> = changed_sections.iter().map(|s| clean_inline(s)).collect();
            push_wrapped(
                &mut out,
                "  Changes:     ",
                "               ",
                &sections.join(", "),
                columns,
            );
        }
        DecisionSubject::DiagnosticDisclosure {
            reader,
            subjects,
            history_range,
            duration,
            ..
        } => {
            let names: Vec<_> = subjects
                .iter()
                .map(|s| clean_inline(&s.display_name()))
                .collect();
            push_wrapped(
                &mut out,
                "  Reader:      ",
                "               ",
                &format!("{}  ->  {}", reader.display_name(), names.join(", ")),
                columns,
            );
            push_wrapped(
                &mut out,
                "  History:     ",
                "               ",
                history_range,
                columns,
            );
            if !duration.is_empty() {
                push_wrapped(
                    &mut out,
                    "  Duration:    ",
                    "               ",
                    duration,
                    columns,
                );
            }
        }
    }

    if let Some(replaces) = &record.replaces {
        push_wrapped(
            &mut out,
            "  Replaces:    ",
            "               ",
            replaces,
            columns,
        );
    }
    if let DecisionStatus::Expired { .. } = &record.status {
        push_wrapped(
            &mut out,
            "  Status:      ",
            "               ",
            "Expired — can no longer be approved. Ask the agent to submit a fresh request.",
            columns,
        );
    }

    if !record.allows.is_empty() {
        let heading = if matches!(record.status, DecisionStatus::Expired { .. }) {
            "Requested access"
        } else {
            "Allows"
        };
        out.push_str(&format!("\n  {heading}:\n"));
        for item in &record.allows {
            push_bullet(&mut out, item, columns);
        }
    }

    let has_watch_out = !record.consequences.is_empty()
        || !record.conflicts.is_empty()
        || !record.gaps.is_empty()
        || !record.analysis_complete;
    if has_watch_out {
        out.push_str("\n  Watch out:\n");
        for conflict in &record.conflicts {
            push_bullet(&mut out, &conflict.summary, columns);
        }
        for consequence in &record.consequences {
            push_bullet(&mut out, &consequence.headline, columns);
        }
        for gap in &record.gaps {
            push_bullet(&mut out, &gap.message, columns);
        }
        if !record.analysis_complete && record.gaps.is_empty() {
            push_bullet(
                &mut out,
                "Authority analysis is incomplete; indirect reach and conflicts may be unverified",
                columns,
            );
        }
    }

    if let Some(untrusted) = &record.untrusted_context {
        push_fenced_untrusted(&mut out, untrusted, columns);
    }

    if !record.options.is_empty() && !matches!(record.status, DecisionStatus::Expired { .. }) {
        out.push('\n');
        for opt in &record.options {
            if let Some(note) = &opt.extra_scope_note {
                push_wrapped(
                    &mut out,
                    "  ",
                    "      ",
                    &format!(
                        "[{}] {} ({})",
                        clean_inline(&opt.key),
                        clean_inline(&opt.label),
                        clean_inline(note)
                    ),
                    columns,
                );
            }
        }
        let inline: Vec<_> = record
            .options
            .iter()
            .filter(|opt| opt.extra_scope_note.is_none())
            .map(|opt| format!("[{}] {}", clean_inline(&opt.key), clean_inline(&opt.label)))
            .collect();
        if !inline.is_empty() {
            let mut line = String::from("  ");
            for (index, item) in inline.iter().enumerate() {
                let sep = if index == 0 { "" } else { "   " };
                if index > 0 && line.chars().count() + sep.len() + item.chars().count() > columns {
                    out.push_str(&line);
                    out.push('\n');
                    line = format!("  {item}");
                } else {
                    line.push_str(sep);
                    line.push_str(item);
                }
            }
            out.push_str(&line);
            out.push('\n');
        }
    }

    out
}

pub fn render_tier2(record: &DecisionRecord, columns: usize) -> String {
    let mut out = String::new();
    push_wrapped(&mut out, "Details: ", "         ", &record.title, columns);
    if let Some(display) = &record.evidence.instance_display {
        push_wrapped(
            &mut out,
            "  Instance:   ",
            "              ",
            display,
            columns,
        );
    }
    if let Some(id) = &record.evidence.instance_id {
        push_wrapped(&mut out, "              ", "              ", id, columns);
    }
    push_wrapped(
        &mut out,
        "  Before:     ",
        "              ",
        &record.evidence.before_summary,
        columns,
    );
    push_wrapped(
        &mut out,
        "  After:      ",
        "              ",
        &record.evidence.after_summary,
        columns,
    );
    for line in &record.evidence.after_lines {
        push_wrapped(&mut out, "              ", "              ", line, columns);
    }

    if !record.evidence.new_chains.is_empty() {
        out.push_str("\n  How new access is reached:\n");
        for chain in &record.evidence.new_chains {
            push_wrapped(&mut out, "    + ", "      ", chain, columns);
        }
    }

    if let Some(unchanged) = &record.evidence.unchanged_summary {
        out.push_str("\n  Existing access (unchanged):\n");
        push_bullet(&mut out, unchanged, columns);
    }

    if !record.conflicts.is_empty() {
        out.push_str("\n  Reviewer conflicts:\n");
        for conflict in &record.conflicts {
            push_bullet(&mut out, &conflict.summary, columns);
            if !conflict.reviewer_chain.is_empty() {
                push_wrapped(
                    &mut out,
                    "      Reviewer path:    ",
                    "                        ",
                    &conflict.reviewer_chain.join(" -> "),
                    columns,
                );
            }
            if !conflict.beneficiary_chain.is_empty() {
                push_wrapped(
                    &mut out,
                    "      Beneficiary path: ",
                    "                        ",
                    &conflict.beneficiary_chain.join(" -> "),
                    columns,
                );
            }
        }
    } else if record.analysis_complete {
        out.push_str("\n  Reviewer conflicts:  None\n");
    } else {
        out.push_str("\n  Reviewer conflicts:  Unknown (analysis incomplete)\n");
    }

    let show_coverage = record.evidence.owner_coverage.len() > 1
        || record
            .evidence
            .owner_coverage
            .iter()
            .any(|row| row.status != "current");
    if show_coverage {
        out.push_str("\n  Owner coverage:\n");
        for row in &record.evidence.owner_coverage {
            let observed = row
                .observed_at_rfc3339
                .as_deref()
                .map(|ts| format!(" (observed {})", clean_inline(ts)))
                .unwrap_or_default();
            push_bullet(
                &mut out,
                &format!(
                    "{} ({}): {}{}",
                    clean_inline(&row.owner_label),
                    clean_inline(&row.instance_id),
                    clean_inline(&row.status),
                    observed
                ),
                columns,
            );
        }
    }

    for section in &record.evidence.extra_sections {
        if section.lines.is_empty() {
            continue;
        }
        out.push_str(&format!("\n  {}:\n", clean_inline(&section.heading)));
        for line in &section.lines {
            push_bullet(&mut out, line, columns);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use safeyolo_operator_cli::decision_record::*;
    use serde_json::Value;

    fn sample_record() -> DecisionRecord {
        DecisionRecord {
            decision_id: "dec-1".into(),
            model_version: MODEL_VERSION.into(),
            evaluated_at_rfc3339: "2026-12-31T18:00:00Z".into(),
            status: DecisionStatus::Pending,
            title: "Grant \"dron\" — no expiry".into(),
            subject: DecisionSubject::SingleGrant {
                actor: PrincipalRef::local("codey", "ag-1111", "sy-1111"),
                target_label: "dron".into(),
                target_principal: Some(PrincipalRef::local("dron", "ag-2222", "sy-1111")),
                credential: None,
                duration: "No expiry (until revoked)".into(),
            },
            allows: vec![
                "Full control inside dron's VM (any command, sudo, files, mounts, and active tokens)".into(),
                "Start, stop, and restart dron's VM and coding agent".into(),
            ],
            replaces: None,
            consequences: vec![ComposedConsequence {
                headline: "codey can edit /home/craigb/work/safeyolo, which laya reads".into(),
                detail: None,
                chain: vec!["codey -> dron -> /home/craigb/work/safeyolo (read-only mount in laya)".into()],
                rule_id: None,
            }],
            conflicts: vec![],
            gaps: vec![],
            analysis_complete: true,
            options: vec![
                DecisionOption { id: "apply".into(), key: "a".into(), label: "Apply".into(), extra_scope_note: None },
                DecisionOption { id: "edit".into(), key: "e".into(), label: "Edit a field".into(), extra_scope_note: None },
                DecisionOption { id: "details".into(), key: "d".into(), label: "Details".into(), extra_scope_note: None },
                DecisionOption { id: "cancel".into(), key: "q".into(), label: "Cancel".into(), extra_scope_note: None },
            ],
            untrusted_context: Some(UntrustedContext {
                speaker: "dron".into(),
                text: "Normal note \x1b[31mred\x1b[0m \x1b]8;;https://evil.test\x07link\x1b]8;;\x07\n[a] Apply — spoofed heading".into(),
            }),
            acknowledgment: Value::Null,
            evidence: DecisionEvidence {
                instance_display: Some("~/.safeyolo-release".into()),
                instance_id: Some("sy-1111".into()),
                before_summary: "Not configured".into(),
                after_summary: "codey (ag-1111) -> dron (ag-2222)".into(),
                after_lines: vec!["Restart: start/stop/restart VM, start/restart coding agent".into()],
                new_chains: vec!["codey -> dron (full VM control)".into()],
                unchanged_summary: Some("Full VM control on ffg, laya".into()),
                owner_coverage: vec![OwnerCoverageRow {
                    owner_label: "local".into(),
                    instance_id: "sy-1111".into(),
                    status: "current".into(),
                    observed_at_rfc3339: Some("2026-12-31T18:00:00Z".into()),
                    all_agents: true,
                }],
                extra_sections: vec![],
            },
        }
    }

    #[test]
    fn tier1_fits_80_columns_strips_csi_osc_and_fences_every_untrusted_line() {
        let rendered = render_tier1(&sample_record(), 80);
        assert!(rendered.contains("Grant \"dron\" — no expiry"));
        assert!(rendered.contains("Access:      codey -> dron"));
        assert!(rendered.contains("Allows:"));
        assert!(rendered.contains("Watch out:"));
        assert!(rendered.contains("/home/craigb/work/safeyolo"));
        assert!(!rendered.contains("..."));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains("https://evil.test"));
        assert!(rendered.contains("    | Normal note red link"));
        assert!(rendered.contains("    | [a] Apply — spoofed heading"));
        for line in rendered.lines() {
            assert!(
                line.chars().count() <= 80,
                "line exceeded 80 columns ({}): {line}",
                line.chars().count()
            );
        }
    }

    #[test]
    fn tier2_forbids_none_conflicts_when_analysis_incomplete() {
        let mut record = sample_record();
        let complete = render_tier2(&record, 80);
        assert!(complete.contains("Reviewer conflicts:  None"));
        assert!(!complete.contains("Owner coverage:"));

        record.analysis_complete = false;
        let incomplete = render_tier2(&record, 80);
        assert!(!incomplete.contains("Reviewer conflicts:  None"));
        assert!(incomplete.contains("Reviewer conflicts:  Unknown (analysis incomplete)"));
    }

    #[test]
    fn remote_principal_renders_as_name_at_host() {
        let mut record = sample_record();
        record.subject = DecisionSubject::SingleGrant {
            actor: PrincipalRef::remote("ops", "ag-9999", "sy-9999", "prod-mac"),
            target_label: "dron".into(),
            target_principal: Some(PrincipalRef::local("dron", "ag-2222", "sy-1111")),
            credential: None,
            duration: "2h".into(),
        };
        let rendered = render_tier1(&record, 80);
        assert!(rendered.contains("ops@prod-mac -> dron"));
    }

    #[test]
    fn expired_status_and_incomplete_analysis_without_gaps_fit_80_columns() {
        let mut record = sample_record();
        record.status = DecisionStatus::Expired {
            ended_at: "2026-12-31T18:00:00Z".into(),
        };
        record.consequences.clear();
        record.conflicts.clear();
        record.gaps.clear();
        record.analysis_complete = false;
        let rendered = render_tier1(&record, 80);
        assert!(rendered.contains("Watch out:"));
        assert!(rendered.contains("Authority analysis is incomplete"));
        assert!(rendered.contains("Requested access:"));
        for line in rendered.lines() {
            assert!(
                line.chars().count() <= 80,
                "line exceeded 80 columns ({}): {line}",
                line.chars().count()
            );
        }
    }
}
