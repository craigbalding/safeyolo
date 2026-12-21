//! Shared display redaction for client diagnostics.
use regex::Regex;

pub fn redact_text(text: &str) -> String {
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

pub fn visible(text: &str) -> String {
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
