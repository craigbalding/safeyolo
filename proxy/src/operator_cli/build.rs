#[path = "../../operator_cli_codegen.rs"]
mod operator_cli_codegen;

fn main() {
    println!("cargo:rerun-if-changed=../../operator-cli.json");
    println!("cargo:rerun-if-changed=../../operator_cli_codegen.rs");
    operator_cli_codegen::emit();
}
