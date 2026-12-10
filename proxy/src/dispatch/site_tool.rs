//! The website build consumes the same validator and reference as the full CLI.
fn main() {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let result = match arguments.first().map(String::as_str) {
        Some("check-site") => safeyolo_dispatch::check_site(&arguments[1..]),
        Some("cli-reference") if arguments.len() == 1 => {
            print!("{}", safeyolo_operator_cli::cli_spec::reference());
            Ok(())
        }
        _ => Err("usage: safeyolo-site check-site [OPTIONS] | cli-reference".into()),
    };
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
