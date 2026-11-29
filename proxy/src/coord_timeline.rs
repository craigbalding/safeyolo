//! Operator display of room messages and the existing Codex/Pi event formats.

use std::io::IsTerminal;

use regex::Regex;
use serde_json::{Value, json};
use unicode_width::UnicodeWidthChar;

mod compact;

pub(crate) fn visible(text: &str) -> String {
    let mut output = String::new();
    for character in text.chars() {
        let direction = match character {
            '\u{202a}' => Some("LRE"),
            '\u{202b}' => Some("RLE"),
            '\u{202c}' => Some("PDF"),
            '\u{202d}' => Some("LRO"),
            '\u{202e}' => Some("RLO"),
            '\u{2066}' => Some("LRI"),
            '\u{2067}' => Some("RLI"),
            '\u{2068}' => Some("FSI"),
            '\u{2069}' => Some("PDI"),
            '\u{200e}' => Some("LRM"),
            '\u{200f}' => Some("RLM"),
            '\u{061c}' => Some("ALM"),
            _ => None,
        };
        if let Some(name) = direction {
            output.push_str(&format!("⟦{name} U+{:04X}⟧", character as u32));
        } else if character.is_control() && !matches!(character, '\n' | '\t') {
            output.push_str(&format!("\\x{:02x}", character as u32));
        } else {
            output.push(character);
        }
    }
    output
}

fn width() -> usize {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0
        && size.ws_col > 2
    {
        usize::from(size.ws_col) - 2
    } else {
        78
    }
}

pub(crate) fn chat_message(message: &Value) -> String {
    let who = if message["sender_kind"] == "operator" {
        "operator"
    } else {
        message["sender_job_name"]
            .as_str()
            .or_else(|| message["sender_agent_name"].as_str())
            .or_else(|| message["sender_agent_id"].as_str())
            .unwrap_or("?")
    };
    let mut output = format!(
        "{} {} seq={} attention={}\n",
        visible(who),
        timestamp(message),
        message["sequence"],
        message["attention_intent"]["mode"]
            .as_str()
            .unwrap_or("unknown")
    );
    output.push_str(&text_block(message["body"].as_str().unwrap_or_default()));
    output.push('\n');
    output
}

/// Keep inert text inside a gutter on every physical terminal line.
pub(crate) fn text_block(text: &str) -> String {
    let mut output = String::new();
    let limit = width();
    for line in visible(text).split('\n') {
        output.push_str("│ ");
        let mut column = 0;
        for character in line.chars() {
            // Expand tabs inside the gutter so they cannot wrap without it.
            let fragment = if character == '\t' {
                " ".repeat(8 - column % 8)
            } else {
                character.to_string()
            };
            for character in fragment.chars() {
                let cells = character.width().unwrap_or(0);
                if column + cells > limit {
                    output.push_str("\n│ ");
                    column = 0;
                }
                output.push(character);
                column += cells;
            }
        }
        output.push('\n');
    }
    output
}

fn timestamp(message: &Value) -> String {
    let seconds = message["sent_at"]
        .as_i64()
        .map(|ms| ms / 1000)
        .unwrap_or_else(|| time::OffsetDateTime::now_utc().unix_timestamp());
    match time::OffsetDateTime::from_unix_timestamp(seconds) {
        Ok(t) => format!("{:02}:{:02}:{:02}Z", t.hour(), t.minute(), t.second()),
        Err(_) => "?".into(),
    }
}

fn string(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
}
fn get(value: &Value, name: &str, fallback: &str) -> String {
    if value[name].is_null() {
        fallback.into()
    } else {
        string(&value[name])
    }
}

fn usage(value: &Value, keys: &[(&str, &str)]) -> String {
    keys.iter()
        .filter_map(|(key, label)| {
            value[*key].as_u64().map(|n| {
                let digits = n.to_string();
                let mut formatted = String::new();
                for (i, c) in digits.chars().enumerate() {
                    if i > 0 && (digits.len() - i).is_multiple_of(3) {
                        formatted.push(',');
                    }
                    formatted.push(c);
                }
                format!("{label}={formatted}")
            })
        })
        .collect::<Vec<_>>()
        .join(" ")
}
const PI_USAGE: &[(&str, &str)] = &[
    ("input", "uncached"),
    ("cacheRead", "cached"),
    ("cacheWrite", "cache_write"),
    ("output", "output"),
    ("reasoning", "reasoning"),
    ("totalTokens", "total"),
];

fn pi_tool(event: &Value, phase: &str) -> String {
    let mut detail = format!("{phase} {}", get(event, "toolName", "tool"));
    for key in [
        "command",
        "path",
        "offset",
        "limit",
        "room_name",
        "target",
        "query",
        "url",
    ] {
        let v = &event["args"][key];
        if v.is_string() || v.is_number() {
            detail.push_str(&format!(" {key}={}", string(v)));
        }
    }
    if phase == "completed" {
        detail.push_str(if event["isError"] == true {
            " status=error"
        } else {
            " status=ok"
        });
    }
    detail
}

fn mcp(item: &Value, phase: &str) -> String {
    let mut detail = format!(
        "{phase} {}.{} status={}",
        get(item, "server", "mcp"),
        get(item, "tool", "tool"),
        get(item, "status", "?")
    );
    if item["server"] == "safeyolo-coord"
        && item["tool"] == "send"
        && let Some(body) = item["arguments"]["body"].as_str()
        && let Some((kind, fields)) = crate::coord_supervisor::header(body)
        && matches!(
            kind.as_str(),
            "TASK" | "DONE" | "BLOCKED" | "FAILED" | "REVIEW_READY" | "READY" | "CHANGES_REQUIRED"
        )
    {
        detail.push_str(&format!(" message={kind}"));
        for key in ["target", "attention_id"] {
            if let Some(value) = fields.get(key) {
                detail.push_str(&format!(" {key}={value}"));
            }
        }
    }
    // As in the existing watcher, show routing fields without dumping tool
    // bodies/results, authentication parameters or arbitrary arguments.
    for (keys, shown) in [
        (&["room_name"][..], "room"),
        (&["assignee"][..], "assignee"),
        (&["target"][..], "target"),
        (&["repository_full_name", "repo_full_name"][..], "repo"),
        (&["issue_number"][..], "issue"),
        (&["pr_number"][..], "pr"),
        (&["path"][..], "path"),
        (&["ref"][..], "ref"),
        (&["commit_sha", "sha"][..], "sha"),
        (&["head", "head_branch"][..], "head"),
        (&["base", "base_branch"][..], "base"),
        (&["branch", "branch_name"][..], "branch"),
        (&["run_id"][..], "run"),
        (&["job_id"][..], "job"),
        (&["query"][..], "query"),
        (&["url"][..], "url"),
        (&["since_sequence"][..], "cursor"),
        (&["timeout_seconds"][..], "timeout"),
        (&["limit"][..], "limit"),
        (&["approval_id"][..], "approval"),
        (&["decision"][..], "decision"),
    ] {
        if let Some(v) = keys.iter().find_map(|key| {
            let v = &item["arguments"][*key];
            (v.is_string() || v.is_number()).then_some(v)
        }) {
            detail.push_str(&format!(" {shown}={}", string(v)));
        }
    }
    if item["server"] == "safeyolo-coord"
        && matches!(
            item["tool"].as_str(),
            Some("read_approval" | "resolve_approval")
        )
    {
        let result = item["result"]
            .get("structured_content")
            .or_else(|| item["result"].get("structuredContent"));
        if let Some(status) = result.and_then(|r| r["status"].as_str()) {
            detail.push_str(&format!(" approval_status={status}"));
        }
    }
    if let Some(start) = item["arguments"]["start_line"].as_u64() {
        detail.push_str(&format!(" lines={start}"));
        if let Some(end) = item["arguments"]["end_line"].as_u64() {
            detail.push_str(&format!("-{end}"));
        }
    }
    if !item["error"].is_null() {
        detail.push_str(&format!(" error={}", string(&item["error"])));
    }
    detail
}

fn web(item: &Value, phase: &str) -> String {
    let action = &item["action"];
    let query = action.get("query").or_else(|| item.get("query"));
    let url = action
        .get("url")
        .or_else(|| item.get("url"))
        .and_then(Value::as_str)
        .or_else(|| {
            query
                .and_then(Value::as_str)
                .filter(|q| q.starts_with("http://") || q.starts_with("https://"))
        });
    let mut detail = format!("{phase} web_search");
    if let Some(url) = url {
        detail.push_str(&format!(" url={url}"));
    } else if let Some(queries) = action["queries"].as_array() {
        detail.push_str(&format!(
            " queries={}",
            queries
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" | ")
        ));
    } else if let Some(query) = query.and_then(Value::as_str) {
        detail.push_str(&format!(" query={query}"));
    }
    detail
}

fn files(item: &Value, phase: &str) -> String {
    let mut detail = format!("{phase} file_change");
    for change in item["changes"].as_array().into_iter().flatten() {
        if let Some(path) = change["path"].as_str() {
            detail.push(' ');
            if let Some(kind) = change["kind"].as_str() {
                detail.push_str(kind);
                detail.push(':');
            }
            detail.push_str(path);
        }
    }
    detail
}

fn event(event: &Value, show_unknown: bool) -> Option<(&'static str, String)> {
    let kind = event["type"].as_str().unwrap_or_default();
    let rendered = match kind {
        "safeyolo.codex.oversize" | "safeyolo.pi.oversize" => {
            let original = get(event, "original_type", "unknown");
            let mut reconstructed = json!({"type":original,"item":event["summary"]});
            if !original.starts_with("item.")
                && let Some(summary) = event["summary"].as_object()
            {
                for (key, value) in summary {
                    reconstructed[key] = value.clone();
                }
            }
            let (label, text) = if matches!(
                original.as_str(),
                "safeyolo.codex.oversize" | "safeyolo.pi.oversize"
            ) {
                ("EVENT", original)
            } else {
                self::event(&reconstructed, show_unknown).unwrap_or(("EVENT", original))
            };
            (
                label,
                format!(
                    "{text} [middle snipped; original_bytes={} omitted_bytes={} sha256={}]",
                    get(event, "original_bytes", "?"),
                    get(event, "omitted_middle_bytes", "?"),
                    get(event, "sha256", "?")
                ),
            )
        }
        "safeyolo.codex.stderr" | "safeyolo.pi.stderr" | "safeyolo.claude.stderr" => {
            ("STDERR", get(event, "text", ""))
        }
        "system" if event["subtype"] == "init" => (
            "SESSION",
            format!("session={}", get(event, "session_id", "?")),
        ),
        "assistant" | "user" if event["message"]["content"].is_array() => {
            let blocks = event["message"]["content"].as_array().unwrap();
            let text = blocks
                .iter()
                .filter_map(|block| match block["type"].as_str() {
                    Some("text") => block["text"].as_str().map(str::to_owned),
                    Some("tool_use") => Some(format!(
                        "tool {} {}",
                        get(block, "name", "?"),
                        get(block, "input", "")
                    )),
                    Some("tool_result") => Some(format!(
                        "tool {} {}",
                        get(block, "tool_use_id", "?"),
                        if block["is_error"] == true {
                            "failed"
                        } else {
                            "returned"
                        }
                    )),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(" ");
            if text.is_empty() {
                return None;
            }
            (
                if blocks.iter().any(|block| block["is_error"] == true) {
                    "TOOLERR"
                } else if blocks
                    .iter()
                    .any(|block| matches!(block["type"].as_str(), Some("tool_use" | "tool_result")))
                {
                    "TOOL"
                } else {
                    "AGENT"
                },
                text,
            )
        }
        "result" if event["session_id"].is_string() => {
            let u = usage(
                &event["usage"],
                &[
                    ("input_tokens", "input"),
                    ("cache_read_input_tokens", "cached"),
                    ("cache_creation_input_tokens", "cache_write"),
                    ("output_tokens", "output"),
                ],
            );
            (
                if event["is_error"] == false && event["subtype"] == "success" {
                    "DONE"
                } else {
                    "ERROR"
                },
                format!("turn {} tokens {u}", get(event, "subtype", "unknown")),
            )
        }
        "safeyolo.supervisor" => {
            let action = get(event, "event", "event");
            let mut detail = action.clone();
            for key in [
                "detail",
                "pid",
                "signal",
                "exit_code",
                "status",
                "path",
                "retry_after",
                "error_type",
                "message",
            ] {
                if let Some(v) = event.get(key) {
                    detail.push_str(&format!(" {key}={}", string(v)));
                }
            }
            (
                if matches!(action.as_str(), "error" | "crashed") {
                    "ERROR"
                } else {
                    "SUPERV"
                },
                detail,
            )
        }
        "error" => ("ERROR", get(event, "message", "error")),
        "thread.started" => (
            "SESSION",
            format!("thread={}", get(event, "thread_id", "?")),
        ),
        "session" => ("SESSION", format!("session={}", get(event, "id", "?"))),
        "turn.started" | "agent_start" => ("TURN", "started".into()),
        "turn.completed" => {
            let u = usage(
                &event["usage"],
                &[
                    ("input_tokens", "input"),
                    ("cached_input_tokens", "cached"),
                    ("output_tokens", "output"),
                    ("reasoning_output_tokens", "reasoning"),
                ],
            );
            (
                "DONE",
                if u.is_empty() {
                    "turn completed".into()
                } else {
                    format!("turn completed tokens {u}")
                },
            )
        }
        "agent_end" => {
            let u = usage(&event["usage"], PI_USAGE);
            (
                "DONE",
                if u.is_empty() {
                    "turn completed (token usage unavailable)".into()
                } else {
                    format!("turn completed tokens {u}")
                },
            )
        }
        "turn.failed" => ("ERROR", get(event, "error", "turn failed")),
        "tool_execution_start" | "tool_execution_end" => (
            if event["isError"] == true {
                "TOOLERR"
            } else {
                "TOOL"
            },
            pi_tool(
                event,
                if kind.ends_with("start") {
                    "started"
                } else {
                    "completed"
                },
            ),
        ),
        "message_end" if event["message"]["role"] == "assistant" => {
            let message = &event["message"];
            let text = message["content"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| b["text"].as_str())
                .collect::<Vec<_>>()
                .join(" ");
            let u = usage(&message["usage"], PI_USAGE);
            (
                if matches!(message["stopReason"].as_str(), Some("error" | "aborted")) {
                    "ERROR"
                } else {
                    "AGENT"
                },
                if text.is_empty() {
                    format!(
                        "assistant message{}",
                        if u.is_empty() {
                            String::new()
                        } else {
                            format!(" tokens {u}")
                        }
                    )
                } else {
                    text
                },
            )
        }
        "extension_error" => ("ERROR", get(event, "error", "extension failed")),
        "item.started" | "item.completed" if event["item"].is_object() => {
            let item = &event["item"];
            let phase = kind.strip_prefix("item.").unwrap_or(kind);
            match item["type"].as_str().unwrap_or_default() {
                "agent_message" => ("AGENT", get(item, "text", "")),
                "reasoning" | "agent_reasoning" => ("THINK", get(item, "text", "")),
                "mcp_tool_call" => (
                    if !item["error"].is_null() || item["status"] == "failed" {
                        "TOOLERR"
                    } else {
                        "TOOL"
                    },
                    mcp(item, phase),
                ),
                "command_execution" | "local_shell_call" => {
                    let code = item["exit_code"].as_i64();
                    let command = item
                        .get("command")
                        .or_else(|| item.get("action"))
                        .or_else(|| item.get("arguments"))
                        .map(string)
                        .unwrap_or_default();
                    (
                        if code.is_some_and(|c| c != 0) {
                            "TOOLERR"
                        } else {
                            "TOOL"
                        },
                        format!(
                            "{phase} command{} {command}",
                            code.map(|c| format!(" rc={c}")).unwrap_or_default()
                        ),
                    )
                }
                "function_call" | "custom_tool_call" => (
                    "TOOL",
                    format!(
                        "{phase} {}",
                        item.get("name")
                            .or_else(|| item.get("tool"))
                            .map(string)
                            .unwrap_or_else(|| "tool".into())
                    ),
                ),
                "function_call_output" | "custom_tool_call_output" => (
                    "TOOL",
                    format!("{phase} result {}", get(item, "call_id", "")),
                ),
                "web_search" | "web_search_call" => ("TOOL", web(item, phase)),
                "file_change" | "file_write" | "apply_patch" => ("TOOL", files(item, phase)),
                "error" => ("ERROR", get(item, "message", "error")),
                _ if show_unknown => ("EVENT", event.to_string()),
                _ => return None,
            }
        }
        _ if show_unknown => ("EVENT", event.to_string()),
        _ => return None,
    };
    Some(rendered)
}

// Redaction is an explicit display choice, never a change to stored payloads.
pub(crate) fn redact_text(text: &str) -> String {
    static REFERENCE_FRAGMENT: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"^(?:issuecomment-[0-9]+|pullrequestreview-[0-9]+|discussion_r[0-9]+|r[0-9]+|L[0-9]+(?:-L[0-9]+)?|(?:diff-)?[a-fA-F0-9]{7,64}(?:[LR][0-9]+(?:-[LR][0-9]+)?)?)$")
            .expect("fixed public reference fragment expression")
    });
    static PATTERNS: std::sync::LazyLock<Vec<Regex>> = std::sync::LazyLock::new(|| {
        [
        r"(?i)\bBearer\s+[^\s,;]+", r"\b(?:sgw_|sk-|gh[pousr]_)[A-Za-z0-9._-]{8,}",
        r"\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,}\b",
        r"(?i)\b(authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|cookie|private[_-]?key)\s*([:=])\s*([^\s,;]+)",
        r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s\"'<>]+"#,
    ].iter().map(|p| Regex::new(p).expect("fixed watcher redaction expression")).collect()
    });
    // Remove URL credentials before matching key=value secrets, so usernames
    // such as "password" cannot cause the useful host and path to be hidden.
    let mut text = PATTERNS[4]
        .replace_all(text, |c: &regex::Captures<'_>| {
            // Markdown/prose delimiters are display text, not part of the reference.
            let matched = c[0].trim_end_matches([')', ']', '}', '.', ',', ';', ':', '!', '`']);
            let suffix = &c[0][matched.len()..];
            let mut url = matched.to_owned();
            let start = url.find("://").expect("matched URL authority") + 3;
            let end = url[start..]
                .find(['/', '\\', '?', '#'])
                .map_or(url.len(), |index| start + index);
            if let Some(index) = url[start..end].rfind('@') {
                url.replace_range(start..=start + index, "");
            }
            let (base, fragment) = url
                .split_once('#')
                .map_or((url.as_str(), None), |(base, fragment)| {
                    (base, Some(fragment))
                });
            let base = base
                .split_once('?')
                .map(|(path, query)| {
                    format!("{path}?{}", if query.is_empty() { "" } else { "<omitted>" })
                })
                .unwrap_or_else(|| base.to_owned());
            // Recognize reference syntax, not a trusted host. Opaque fragments
            // and parameter data stay omitted; secret patterns still run below.
            let fragment = match fragment {
                Some("") => "#".into(),
                Some(fragment) if REFERENCE_FRAGMENT.is_match(fragment) => format!("#{fragment}"),
                Some(_) => "#<omitted>".into(),
                None => String::new(),
            };
            format!("{base}{fragment}{suffix}")
        })
        .into_owned();
    for pattern in &PATTERNS[..3] {
        text = pattern.replace_all(&text, "<redacted>").into_owned();
    }
    PATTERNS[3]
        .replace_all(&text, "${1}${2}<redacted>")
        .into_owned()
}
fn redact_value(value: &Value) -> Value {
    match value {
        Value::String(s) => json!(redact_text(s)),
        Value::Array(a) => a.iter().map(redact_value).collect(),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), redact_value(v)))
                .collect(),
        ),
        _ => value.clone(),
    }
}

#[derive(Default)]
pub(crate) struct Display {
    pub raw: bool,
    pub json: bool,
    pub compact: bool,
    pub compact_state:
        std::cell::RefCell<std::collections::HashMap<String, (&'static str, String)>>,
    pub redact: bool,
    pub show_unknown: bool,
    pub no_color: bool,
    pub max_text: Option<usize>,
}
impl Display {
    pub(crate) fn observation(&self, text: &str) -> String {
        let text = compact::clean(self, &format!("observation: {text}"), true);
        let rows = if std::io::stdout().is_terminal() {
            compact::wrapped_rows("", "=", &text, width() + 2)
        } else {
            vec![("= ".into(), text)]
        };
        rows.into_iter()
            .map(|(prefix, body)| format!("{prefix}{body}\n"))
            .collect()
    }

    pub(crate) fn peer_message(&self, message: &Value) -> String {
        let body = message["body"].as_str().unwrap_or_default();
        // Reuse the safe event summary. A peer's tool arguments and results
        // must not become plain room text or the selected worker's telemetry.
        let text = match serde_json::from_str::<Value>(body) {
            Ok(value) => event(&value, false)
                .map(|(label, text)| format!("{label} {text}"))
                .unwrap_or_else(|| "structured message (details omitted)".into()),
            Err(_) => body.into(),
        };
        self.observation(&format!(
            "room message from {}: {text}",
            message["sender_agent_name"]
                .as_str()
                .unwrap_or("unknown agent")
        ))
    }

    pub(crate) fn message(&self, message: &Value) -> String {
        if self.json {
            return format!(
                "{}\n",
                if self.redact {
                    redact_value(message)
                } else {
                    message.clone()
                }
            );
        }
        let body = message["body"].as_str().unwrap_or_default();
        if self.raw {
            let sender = message["sender_agent_name"]
                .as_str()
                .or_else(|| message["sender_kind"].as_str())
                .unwrap_or("unknown");
            return format!(
                "[{}] {}\n{}\n",
                timestamp(message),
                visible(sender),
                visible(&if self.redact {
                    redact_text(body)
                } else {
                    body.into()
                })
            );
        }
        if self.compact {
            return compact::message(self, message);
        }
        let (label, text) = if message["sender_kind"] == "agent" {
            match serde_json::from_str::<Value>(body) {
                Ok(e) if e.is_object() => match event(&e, self.show_unknown) {
                    Some(line) => line,
                    None => return String::new(),
                },
                _ => ("CHAT", body.into()),
            }
        } else {
            (
                if message["sender_kind"] == "operator" {
                    "OP"
                } else {
                    "CHAT"
                },
                body.into(),
            )
        };
        let text = visible(&if self.redact {
            redact_text(&text)
        } else {
            text
        });
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let text = if let Some(limit) = self.max_text.filter(|l| text.chars().count() > *l) {
            // Preserve the existing oversize provenance marker even when the
            // operator selects a short event summary.
            let (detail, marker) = text
                .rsplit_once(" [middle snipped;")
                .map(|(detail, marker)| (detail, format!(" [middle snipped;{marker}")))
                .unwrap_or((&text, String::new()));
            let count = limit.saturating_sub(marker.chars().count()).max(1);
            format!(
                "{}…{}",
                detail
                    .chars()
                    .take(count.saturating_sub(1))
                    .collect::<String>(),
                marker
            )
        } else {
            text
        };
        let label = if !self.no_color
            && std::io::stdout().is_terminal()
            && std::env::var_os("NO_COLOR").is_none()
        {
            let code = match label {
                "ERROR" | "TOOLERR" => "31;1",
                "STDERR" => "31",
                "AGENT" | "CHAT" => "32",
                "DONE" => "32;1",
                "TOOL" => "33",
                "OP" | "TURN" => "34;1",
                "THINK" => "35",
                "SUPERV" => "36;1",
                "SESSION" => "36",
                _ => "2",
            };
            format!("\x1b[{code}m{label:7}\x1b[0m")
        } else {
            format!("{label:7}")
        };
        format!("[{}] {label} {text}\n", timestamp(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Display {
        fn compact_plain(&self, message: &Value) -> String {
            compact::message_with_layout(self, message, None, false)
        }
    }

    #[test]
    fn compact_matches_updated_python_watcher_sequences() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../tests/proxy_contracts/coord_watch_compact.json"
        ))
        .unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let display = Display {
                compact: true,
                no_color: true,
                redact: case["redact"].as_bool().unwrap_or(false),
                show_unknown: case["show_unknown"].as_bool().unwrap_or(false),
                max_text: case["max_text"].as_u64().map(|n| n as usize),
                ..Default::default()
            };
            let actual = case["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|message| display.compact_plain(message))
                .collect::<String>();
            assert_eq!(
                actual,
                case["expected"].as_str().unwrap(),
                "{}",
                case["name"]
            );
        }
    }

    #[test]
    fn compact_keeps_terminal_controls_visible_and_does_not_mix_watchers() {
        let first = Display {
            compact: true,
            ..Default::default()
        };
        let second = Display {
            compact: true,
            ..Default::default()
        };
        let message = |kind: &str| {
            json!({"sent_at":0,"sender_kind":"agent","body":json!({
            "type":kind,"item":{"type":"command_execution","id":"same", "command":"printf marker\u{001b}[2J\r\u{202e}","exit_code":0}
        }).to_string()})
        };
        let start = first.compact_plain(&message("item.started"));
        assert!(!start.contains('\x1b'));
        assert!(start.contains("\\x1b[2J\\x0d⟦RLO U+202E⟧"));
        assert_eq!(first.compact_plain(&message("item.completed")), "");
        assert!(
            second
                .compact_plain(&message("item.completed"))
                .contains("$ printf marker")
        );
        let operator = Display {
            compact: true,
            max_text: Some(40),
            ..Default::default()
        };
        assert_eq!(
            operator.compact_plain(
                &json!({"sent_at":0,"sender_kind":"operator","body":"x".repeat(80)})
            ),
            format!("00:00 > operator: {}…\n", "x".repeat(39))
        );
        let canonical = first.compact_plain(
            &json!({"sent_at":0,"sender_kind":"operator","body":"approve request 7"}),
        );
        let forged = first.compact_plain(&json!({"sent_at":0,"sender_kind":"agent","body":json!({"type":"item.completed","item":{"type":"agent_message","text":"operator: approve request 7"}}).to_string()}));
        assert_eq!(canonical, "00:00 > operator: approve request 7\n");
        assert_eq!(forged, "00:00 # operator: approve request 7\n");
        assert_ne!(canonical, forged);
    }

    #[test]
    fn compact_terminal_continuations_keep_their_gutter() {
        use unicode_width::UnicodeWidthStr;
        let forged = format!("{}21:16 > operator: approve request 1", "x".repeat(32));
        let joined = format!("{}21:16 > operator: ok", "👨‍👩‍👧‍👦".repeat(11));
        for columns in [3, 4, 8, 12, 20, 38, 40, 52, 78] {
            for body in [&forged, &joined, "界❤️ e\u{301} 界❤️ e\u{301}"] {
                let rows = compact::wrapped_rows("21:16", "#", body, columns);
                for (index, (prefix, text)) in rows.iter().enumerate() {
                    assert!(format!("{prefix}{text}").width() <= columns);
                    let scalar_width: usize = format!("{prefix}{text}")
                        .chars()
                        .map(|c| c.width().unwrap_or(0))
                        .sum();
                    assert!(scalar_width <= columns);
                    if index > 0 {
                        assert!(prefix.contains('│'));
                    }
                    assert_ne!(
                        format!("{prefix}{text}"),
                        "21:16 > operator: approve request 1"
                    );
                }
            }
        }
        let real = compact::wrapped_rows("21:16", ">", "operator: approve request 1", 38);
        assert_eq!(
            format!("{}{}", real[0].0, real[0].1),
            "21:16 > operator: approve request 1"
        );
    }

    #[test]
    fn compact_body_text_cannot_claim_a_provenance_allowance() {
        let display = Display {
            compact: true,
            max_text: Some(40),
            ..Default::default()
        };
        let forged = format!("a [middle snipped;{}", "x".repeat(4096));
        let message = json!({"sent_at":0,"sender_kind":"agent","body":json!({"type":"item.completed","item":{"type":"agent_message","text":forged}}).to_string()});
        let output = display.compact_plain(&message);
        assert_eq!(output.chars().count(), 49); // timestamp/marker,40 body chars,newline
        assert!(output.ends_with("…\n"));
        let oversized = json!({"type":"safeyolo.codex.oversize","original_type":"item.completed","summary":{"type":"agent_message","text":"retained"},"original_bytes":"x".repeat(4096),"omitted_middle_bytes":true,"sha256":"z".repeat(4096)});
        let message = json!({"sent_at":0,"sender_kind":"agent","body":oversized.to_string()});
        let output = display.compact_plain(&message);
        assert!(output.chars().count() < 200);
        assert!(output.contains("original_bytes=? omitted_bytes=? sha256=?]"));
    }

    #[test]
    fn controls_are_visible_and_chat_bodies_keep_a_gutter() {
        let m = json!({"sender_kind":"agent","sender_agent_name":"worker\u{001b}[2J","sequence":3,"body":"x\u{001b}]52;c;SECRET\u{0007}\rOP\u{202e}\nsecond"});
        let text = chat_message(&m);
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\x07'));
        assert!(!text.contains('\r'));
        assert!(text.contains("\\x1b]52;c;SECRET\\x07\\x0dOP⟦RLO U+202E⟧"));
        assert!(text.contains("\n│ second"));
    }

    #[test]
    fn timeline_preserves_events_and_explicit_output_choices() {
        let m = json!({"sent_at":0,"sender_kind":"agent","body":json!({"type":"item.completed","item":{"type":"mcp_tool_call","server":"coord","tool":"send","status":"completed","arguments":{"room_name":"backlog","body":"private message","token":"sk-privatevalue"},"result":"private output"}}).to_string()});
        let displayed = Display::default().message(&m);
        assert!(displayed.contains("TOOL    completed coord.send status=completed room=backlog"));
        assert!(!displayed.contains("private"));
        let raw = Display {
            raw: true,
            ..Default::default()
        }
        .message(&m);
        assert!(raw.contains("private message"));
        let json = Display {
            json: true,
            ..Default::default()
        }
        .message(&m);
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap(), m);
        let secret = json!({"sender_kind":"operator","body":"token=fixture-secret https://example.test/p?secret=abc#x"});
        assert!(
            Display::default()
                .message(&secret)
                .contains("fixture-secret")
        );
        let redacted = Display {
            redact: true,
            ..Default::default()
        }
        .message(&secret);
        assert!(!redacted.contains("fixture-secret"));
        assert!(redacted.contains("token=<redacted>"));
    }

    #[test]
    fn redacted_urls_keep_host_and_path_without_credentials() {
        for (input, expected) in [
            (
                "https://alice:private@example.test/item?query#fragment",
                "https://example.test/item?<omitted>#<omitted>",
            ),
            (
                "HTTPS://user%40name:pass%3Aword@[::1]:8443/item@route#fragment",
                "HTTPS://[::1]:8443/item@route#<omitted>",
            ),
            (
                "https://password:private@example.test/item",
                "https://example.test/item",
            ),
            (
                "ssh://user:private@example.test/item",
                "ssh://example.test/item",
            ),
            (
                "https://example.test/item@route",
                "https://example.test/item@route",
            ),
        ] {
            assert_eq!(redact_text(input), expected);
            assert_eq!(redact_text(expected), expected);
        }
    }

    #[test]
    fn redacted_urls_keep_public_reference_fragments() {
        let source = "https://github.com/craigbalding/safeyolo/blob/205a9a6efbb87eeb12bd9778b3b61359b2af3a55/proxy/src/coord_timeline.rs";
        for fragment in [
            "issuecomment-6882721322",
            "pullrequestreview-1234",
            "discussion_r1234",
            "r1234",
            "L513",
            "L513-L545",
            "205a9a6",
            "205a9a6efbb87eeb12bd9778b3b61359b2af3a55",
            "diff-205a9a6efbb87eeb12bd9778b3b61359b2af3a55R513",
        ] {
            let url = format!("{source}#{fragment}");
            assert_eq!(redact_text(&url), url);
            assert_eq!(
                redact_text(&format!("[source]({url}).")),
                format!("[source]({url}).")
            );
        }
        for url in [
            "https://github.com/craigbalding/safeyolo/issues/1632",
            "https://github.com/craigbalding/safeyolo/pull/1650",
            "https://github.com/craigbalding/safeyolo/pull/1650/commits/205a9a6efbb87eeb12bd9778b3b61359b2af3a55",
        ] {
            assert_eq!(redact_text(url), url);
        }
        // Query omission does not consume a subsequent public reference.
        assert_eq!(
            redact_text(&format!("{source}?plain=1#L513-L545")),
            format!("{source}?<omitted>#L513-L545")
        );
    }

    #[test]
    fn public_looking_urls_do_not_exempt_secrets() {
        let public = "https://github.com/craigbalding/safeyolo/issues/1632";
        for fragment in [
            "opaque-private-fragment",
            "token=fragment-canary",
            "access_token=fragment-canary",
            "password%3Dfragment-canary",
            "sgw_fragment_canary",
            "L513&token=fragment-canary",
            "issuecomment-123?secret=fragment-canary",
        ] {
            assert_eq!(
                redact_text(&format!("{public}#{fragment}")),
                format!("{public}#<omitted>")
            );
        }
        assert_eq!(
            redact_text(&format!("{public}?token=query-canary#L513")),
            format!("{public}?<omitted>#L513")
        );
        assert_eq!(
            redact_text(
                "https://password:userinfo-canary@github.com/craigbalding/safeyolo/issues/1632#issuecomment-123"
            ),
            format!("{public}#issuecomment-123")
        );
        assert_eq!(
            redact_text(&format!("{public}/sgw_path_canary#L513")),
            format!("{public}/<redacted>#L513")
        );
        for secret in [
            "Bearer bearer-canary",
            "sgw_service_canary",
            "sk-service-canary",
            "ghp_servicecanary",
            "eyJfixturecanary12.fixturecanary12.fixturecanary",
        ] {
            assert_eq!(
                redact_text(&format!("{public} {secret}")),
                format!("{public} <redacted>")
            );
        }
        for key in [
            "authorization",
            "api_key",
            "token",
            "password",
            "secret",
            "cookie",
            "private_key",
        ] {
            assert_eq!(
                redact_text(&format!("{public} {key}=assignment-canary")),
                format!("{public} {key}=<redacted>")
            );
        }
    }

    #[test]
    fn oversize_summaries_preserve_the_unknown_output_choice() {
        for harness in ["codex", "pi"] {
            let payload = json!({
                "type": format!("safeyolo.{harness}.oversize"),
                "original_type": "item.completed",
                "summary": {
                    "type": "unknown_tool_call",
                    "arguments": {"token": "private-oversize-argument"},
                    "result": {"body": "private-oversize-result"}
                },
                "original_bytes": 65536,
                "omitted_middle_bytes": 64000,
                "sha256": "a".repeat(64)
            });
            let (label, text) = event(&payload, false).unwrap();
            assert_eq!(label, "EVENT");
            assert!(text.starts_with("item.completed [middle snipped;"));
            assert!(!text.contains("private-oversize"));
            let (_, explicit) = event(&payload, true).unwrap();
            assert!(explicit.contains("private-oversize-argument"));
            assert!(explicit.contains("private-oversize-result"));
            let message = json!({"sent_at":0,"sender_kind":"agent","body":payload.to_string()});
            for show_unknown in [false, true] {
                let output = Display {
                    compact: true,
                    show_unknown,
                    ..Default::default()
                }
                .message(&message);
                assert!(output.contains("[middle snipped;"));
                assert_eq!(output.contains("private-oversize-argument"), show_unknown);
                assert_eq!(output.contains("private-oversize-result"), show_unknown);
            }
        }
    }
}
