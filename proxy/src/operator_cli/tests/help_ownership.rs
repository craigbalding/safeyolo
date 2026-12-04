//! Run locally with cargo test --manifest-path proxy/Cargo.toml -p safeyolo-operator-cli --test help_ownership.
use proc_macro2::{Span, TokenStream, TokenTree};
use quote::ToTokens;
use safeyolo_operator_cli::cli_spec;
use std::{fs, path::Path};
use syn::{
    Arm, Attribute, Expr, ExprIf, Item, Lit, LitStr, Macro, Token,
    parse::Parser,
    punctuated::Punctuated,
    visit::{self, Visit},
};

fn strings(tokens: TokenStream, found: &mut Vec<LitStr>) {
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        match token {
            TokenTree::Ident(name)
                if name == "concat"
                    && matches!(tokens.peek(), Some(TokenTree::Punct(p)) if p.as_char() == '!') =>
            {
                tokens.next();
                if let Some(TokenTree::Group(group)) = tokens.next() {
                    let mut parts = Vec::new();
                    strings(group.stream(), &mut parts);
                    let value: String = parts.iter().map(LitStr::value).collect();
                    found.push(LitStr::new(&value, name.span()));
                }
            }
            TokenTree::Group(group) => strings(group.stream(), found),
            TokenTree::Literal(literal) => {
                if let Ok(value) = syn::parse_str::<LitStr>(&literal.to_string()) {
                    let mut value = value;
                    value.set_span(literal.span());
                    found.push(value);
                }
            }
            _ => {}
        }
    }
}

fn prose(text: &str) -> bool {
    if text.starts_with("safeyolo-") || text.starts_with("repo-map ") {
        return false;
    }
    let words: Vec<_> = text
        .split_whitespace()
        .filter(|w| !w.starts_with(['{', '-']))
        .collect();
    !words.is_empty()
        && text.split_whitespace().count() > 1
        && words.iter().any(|w| {
            !matches!(w.to_ascii_lowercase().as_str(), "usage:" | "example:")
                && w.trim_matches(|c: char| !c.is_alphabetic())
                    .chars()
                    .any(char::is_alphabetic)
        })
}

/// Match complete, contract-owned copy even when an output branch has an unrelated name.
fn copied_from(text: &str) -> Option<&'static String> {
    static COPY: std::sync::LazyLock<std::collections::BTreeMap<String, String>> =
        std::sync::LazyLock::new(|| {
            let spec: serde_json::Value = serde_json::from_str(cli_spec::source()).unwrap();
            let mut copy = std::collections::BTreeMap::new();
            for cmd in spec["commands"].as_array().unwrap() {
                let owner = cmd["path"].as_str().unwrap();
                copy.insert(
                    format!("safeyolo {}", cmd["example"].as_str().unwrap()),
                    owner.to_owned(),
                );
                for field in ["purpose", "effects"]
                    .into_iter()
                    .map(|key| &cmd[key])
                    .chain(
                        cmd["options"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|option| &option[2]),
                    )
                {
                    if let Some(value) = field.as_str()
                        && prose(value)
                    {
                        copy.entry(value.split_whitespace().collect::<Vec<_>>().join(" "))
                            .or_insert_with(|| owner.to_owned());
                    }
                }
            }
            copy
        });
    COPY.get(&text.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn usage(text: &str) -> bool {
    text.lines().any(|line| {
        let lower = line.trim_start().to_ascii_lowercase();
        let Some(rest) = ["usage:", "example:", "use "]
            .iter()
            .find_map(|prefix| lower.strip_prefix(prefix))
        else {
            return false;
        };
        let rest = rest.trim_start();
        if rest.starts_with("safeyolo ") {
            return true;
        }
        let first = rest.split_whitespace().next().unwrap_or("");
        cli_spec::COMMANDS
            .iter()
            .any(|cmd| cmd.path.split_whitespace().next() == Some(first))
            && (lower.starts_with("usage:")
                || lower.starts_with("example:")
                || line.split_whitespace().any(|word| {
                    word.starts_with("--")
                        || word.len() > 1
                            && word.chars().all(|c| c.is_ascii_uppercase() || c == '_')
                }))
    })
}

fn help_test(expr: &impl ToTokens) -> bool {
    let mut literals = Vec::new();
    strings(expr.to_token_stream(), &mut literals);
    literals
        .iter()
        .any(|s| matches!(s.value().as_str(), "--help" | "-h"))
}

fn tests_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().segments.last().is_some_and(|s| s.ident == "test")
            || (a.path().is_ident("cfg")
                && a.meta
                    .require_list()
                    .is_ok_and(|list| list.tokens.to_string() == "test"))
    })
}

fn help_name(name: &str) -> bool {
    name.split('_')
        .any(|word| word.eq_ignore_ascii_case("help") || word.eq_ignore_ascii_case("usage"))
}

#[derive(Default)]
struct Check {
    in_help: bool,
    constants: std::collections::BTreeMap<String, Expr>,
    findings: Vec<(usize, String)>,
}

impl Check {
    fn collect_constants(&mut self, items: &[Item]) {
        for item in items {
            match item {
                Item::Const(c) if !tests_only(&c.attrs) => {
                    self.constants.insert(c.ident.to_string(), *c.expr.clone());
                }
                Item::Static(s) if !tests_only(&s.attrs) => {
                    self.constants.insert(s.ident.to_string(), *s.expr.clone());
                }
                Item::Mod(m) if !tests_only(&m.attrs) && m.ident != "tests" => {
                    if let Some((_, items)) = &m.content {
                        self.collect_constants(items);
                    }
                }
                _ => {}
            }
        }
    }

    fn check_constant_definition(&mut self, name: &str, expr: &Expr) {
        let mut literals = Vec::new();
        strings(expr.to_token_stream(), &mut literals);
        for literal in literals {
            let value = literal.value();
            if help_name(name) && prose(&value) || usage(&value) || copied_from(&value).is_some() {
                self.report(literal.span(), &value);
            }
        }
    }

    fn check_constant_reference(&mut self, name: &str) {
        if let Some(expr) = self.constants.remove(name) {
            self.return_value(&expr);
            self.constants.insert(name.to_owned(), expr);
        }
    }

    fn check_format_constants(&mut self, mut format: &str) {
        while let Some((_, rest)) = format.split_once('{') {
            if let Some(rest) = rest.strip_prefix('{') {
                format = rest;
                continue;
            }
            let Some((field, rest)) = rest.split_once('}') else {
                break;
            };
            self.check_constant_reference(field.split(':').next().unwrap());
            format = rest;
        }
    }

    fn report(&mut self, span: Span, value: &str) {
        let words = value
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let owner = copied_from(value).map(String::as_str).or_else(|| {
            cli_spec::COMMANDS
                .iter()
                .filter(|command| format!(" {words} ").contains(&format!(" {} ", command.path)))
                .max_by_key(|command| command.path.len())
                .map(|cmd| cmd.path)
        });
        self.findings.push((
            span.start().line,
            owner.map_or_else(
                || "missing or unidentified contract entry".into(),
                |cmd| format!("move help to the contract entry for `{cmd}`"),
            ),
        ));
    }
}

impl Check {
    /// Follow the displayed value. A diagnostic on an inner lookup (e.g. expect)
    /// is not text being returned to the operator.
    fn return_value(&mut self, expr: &Expr) {
        match expr {
            Expr::Lit(x) => {
                if let Lit::Str(s) = &x.lit
                    && prose(&s.value())
                {
                    self.report(s.span(), &s.value());
                }
            }
            Expr::Macro(x) => self.visit_macro(&x.mac),
            Expr::Path(x) => {
                self.check_constant_reference(&x.path.segments.last().unwrap().ident.to_string());
            }
            Expr::Paren(x) => self.return_value(&x.expr),
            Expr::Reference(x) => self.return_value(&x.expr),
            Expr::MethodCall(x)
                if matches!(
                    x.method.to_string().as_str(),
                    "into" | "to_string" | "to_owned" | "as_str"
                ) =>
            {
                self.return_value(&x.receiver)
            }
            Expr::Call(x) if matches!(x.func.as_ref(),Expr::Path(p) if p.path.is_ident("Ok") || p.path.is_ident("Err") || p.path.is_ident("Some")) => {
                for arg in &x.args {
                    self.return_value(arg);
                }
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for Check {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Mod(m) if tests_only(&m.attrs) || m.ident == "tests" => return,
            Item::Fn(f) if tests_only(&f.attrs) => return,
            Item::Const(c) if tests_only(&c.attrs) => return,
            Item::Static(s) if tests_only(&s.attrs) => return,
            Item::Const(c) => {
                self.check_constant_definition(&c.ident.to_string(), &c.expr);
                return;
            }
            Item::Static(s) => {
                self.check_constant_definition(&s.ident.to_string(), &s.expr);
                return;
            }
            Item::Fn(f) if help_name(&f.sig.ident.to_string()) => {
                let previous = self.in_help;
                self.in_help = true;
                visit::visit_item_fn(self, f);
                self.in_help = previous;
                return;
            }
            _ => {}
        }
        visit::visit_item(self, item);
    }

    fn visit_impl_item_fn(&mut self, method: &'ast syn::ImplItemFn) {
        if tests_only(&method.attrs) {
            return;
        }
        let previous = self.in_help;
        self.in_help |= help_name(&method.sig.ident.to_string());
        visit::visit_impl_item_fn(self, method);
        self.in_help = previous;
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        let previous = self.in_help;
        self.in_help |= help_test(&node.cond);
        self.visit_block(&node.then_branch);
        self.in_help = previous;
        if let Some((_, otherwise)) = &node.else_branch {
            self.visit_expr(otherwise);
        }
    }

    fn visit_arm(&mut self, arm: &'ast Arm) {
        let previous = self.in_help;
        self.in_help |= help_test(&arm.pat)
            || arm
                .guard
                .as_ref()
                .is_some_and(|(_, guard)| help_test(guard));
        if self.in_help {
            self.return_value(&arm.body);
        }
        self.visit_expr(&arm.body);
        self.in_help = previous;
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if let Expr::Lit(x) = expr
            && let Lit::Str(s) = &x.lit
            && usage(&s.value())
        {
            self.report(s.span(), &s.value());
        }
        visit::visit_expr(self, expr);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(),Expr::Path(p) if p.path.is_ident("Err")) {
            let mut values = Vec::new();
            strings(call.args.to_token_stream(), &mut values);
            for literal in values {
                let value = literal.value();
                if value.trim_start().starts_with("safeyolo ") || copied_from(&value).is_some() {
                    self.report(literal.span(), &value);
                }
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_macro(&mut self, m: &'ast Macro) {
        let name = m.path.segments.last().unwrap().ident.to_string();
        let mut literals = Vec::new();
        strings(m.to_token_stream(), &mut literals);
        for literal in literals {
            if usage(&literal.value())
                || (matches!(
                    name.as_str(),
                    "println" | "eprintln" | "print" | "eprint" | "write" | "writeln"
                ) && copied_from(&literal.value()).is_some())
            {
                self.report(literal.span(), &literal.value());
            }
        }
        if self.in_help
            && matches!(
                name.as_str(),
                "println"
                    | "eprintln"
                    | "print"
                    | "eprint"
                    | "format"
                    | "format_args"
                    | "write"
                    | "writeln"
                    | "concat"
            )
            && let Ok(args) =
                Punctuated::<Expr, Token![,]>::parse_terminated.parse2(m.tokens.clone())
        {
            for (index, arg) in args
                .iter()
                .skip(usize::from(matches!(name.as_str(), "write" | "writeln")))
                .enumerate()
            {
                if index == 0 && name != "concat" {
                    let mut formats = Vec::new();
                    strings(arg.to_token_stream(), &mut formats);
                    if let Some(format) = formats.first() {
                        self.check_format_constants(&format.value());
                    }
                }
                self.return_value(arg);
            }
        }
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        if self.in_help
            && let Some(syn::Stmt::Expr(value, None)) = block.stmts.last()
        {
            self.return_value(value);
        }
        visit::visit_block(self, block);
    }

    fn visit_expr_return(&mut self, expr: &'ast syn::ExprReturn) {
        if self.in_help
            && let Some(value) = &expr.expr
        {
            self.return_value(value);
        }
        visit::visit_expr_return(self, expr);
    }
}

fn scan(source: &str) -> Vec<(usize, String)> {
    let file = syn::parse_file(source).expect("parse Rust source");
    let mut check = Check::default();
    check.collect_constants(&file.items);
    check.visit_file(&file);
    check.findings.sort();
    check.findings.dedup();
    check.findings
}

fn walk(path: &Path, issues: &mut Vec<String>) {
    for entry in fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if !matches!(path.file_name().unwrap().to_str(), Some("tests" | "target")) {
                walk(&path, issues);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let source = fs::read_to_string(&path).unwrap();
            // The operator contract owns safeyolo. Other executables have their own interfaces.
            if path.components().any(|c| c.as_os_str() == "bin")
                && !path
                    .components()
                    .any(|c| c.as_os_str() == "safeyolo" || c.as_os_str() == "safeyolo.rs")
            {
                continue;
            }
            for (line, message) in scan(&source) {
                issues.push(format!("{}:{line}: {message}", path.display()));
            }
        }
    }
}

#[test]
fn operator_help_comes_from_the_contract() {
    let mut issues = Vec::new();
    walk(
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(),
        &mut issues,
    );
    assert!(issues.is_empty(), "{}", issues.join("\n"));
}

#[test]
fn rejects_authored_pages_but_accepts_contract_rendering_and_diagnostics() {
    let duplicate = format!(
        "fn run(flag:&str) {{if flag == \"--help\" {{println!(\"{{}}\", {:?});}}}}",
        cli_spec::find(&["approvals", "list"])
            .unwrap()
            .help()
            .lines()
            .next()
            .unwrap()
    );
    for source in [
        &duplicate,
        &format!(
            "fn list() {{ println!({:?}); }}",
            cli_spec::find(&["approvals", "list"])
                .unwrap()
                .help()
                .lines()
                .next()
                .unwrap()
        ),
        &format!(
            "fn list() {{ std::println!({:?}); }}",
            cli_spec::find(&["approvals", "list"])
                .unwrap()
                .help()
                .lines()
                .next()
                .unwrap()
        ),
        &format!(
            "const PAGE: &str = {:?}; fn list() {{ std::println!(\"{{PAGE}}\"); }}",
            cli_spec::find(&["approvals", "list"])
                .unwrap()
                .help()
                .lines()
                .next()
                .unwrap()
        ),
        r#"const PAGE: &str = "Read one record."; fn leaf_help() -> &'static str { PAGE }"#,
        r#"struct Leaf; impl Leaf { fn leaf_help(&self) { println!("Read one detached lantern record."); } } fn main() { Leaf.leaf_help(); }"#,
        r#"const TEXT: &str = "Inspect the detached lantern record."; const PAGE: &str = TEXT; fn leaf_help() { println!("{PAGE}"); } fn main() { leaf_help(); }"#,
        r#"const PAGE: &str = "Read one record."; fn run(flag:&str) {if flag=="--help" {println!("{}", PAGE);}}"#,
        r#"const PAGE: &str = "Read one record."; fn run(flag:&str) {if flag=="--help" {std::println!("{PAGE}");}}"#,
        r#"static PAGE: &str = concat!("Read ", "one record."); fn run(flag:&str) {if flag=="--help" {println!("{PAGE}");}}"#,
        r#"fn run() { return Err("safeyolo invented ACTION --flag VALUE".into()); }"#,
        r#"fn leaf_help() -> String { "Read one record.".to_owned() }"#,
        r#"fn run(flag:&str) {if flag=="--help" {println!("{}", concat!("Read ", "this record."));}}"#,
        r#"fn run() {return Err("Use agent add NAME FOLDER.");}"#,
        r#"fn run(flag: &str) {if flag=="--help" {println!("List pending approval requests.");}}"#,
        "const FAMILY_HELP: &str = concat!(r#\"Choose an operation\"#, \"\\n  list     List records\");",
        r#"fn run() {return Err("Usage: safeyolo coord signal list ROOM");}"#,
        r#"fn run() {return Err(concat!("Us", "age: safe", "yolo invented ACTION"));}"#,
        r#"const PAGE: &str = concat!("Us", "age: safeyolo invented ACTION");"#,
        r#"fn run() {return Err(concat!("Use agent ", "add NAME FOLDER."));}"#,
        r#"fn run(flag: &str) {match flag {"-h" => print!("Options for this action"), _=>()}}"#,
    ] {
        assert!(!scan(source).is_empty(), "{source}");
    }
    for source in [
        r#"fn run(flag:&str) {if flag=="--help" {print!("{}", contract.page());}}"#,
        r#"fn run() {return Err("Cannot read the selected configuration.");}"#,
        r#"fn run() {eprintln!("{}", concat!("Cannot ", "read the configuration."));}"#,
        r#"const PAGE: &str = "Cannot read the selected configuration."; fn run() {eprintln!("{PAGE}");}"#,
        r#"const TEXT: &str = "Cannot read the selected configuration."; const PAGE: &str = TEXT; fn run() {eprintln!("{PAGE}");}"#,
        r#"const PAGE: &str = "Ordinary diagnostic."; fn leaf_help() -> String { format!("{{PAGE}}") }"#,
        r#"struct Leaf; impl Leaf { fn run(&self) { eprintln!("Cannot read the selected configuration."); } }"#,
        r#"struct Leaf; impl Leaf { #[cfg(test)] fn leaf_help(&self) { println!("Independent expected text"); } }"#,
        r#"#[cfg(test)] mod tests { const HELP: &str="Independent expected text"; }"#,
    ] {
        assert!(scan(source).is_empty(), "{source}");
    }
}
