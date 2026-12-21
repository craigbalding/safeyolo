#![no_std]
#![no_main]
extern crate alloc;
use alloc::string::String;
use hyperlight_guest_bin::{error::Result, guest_function};

#[unsafe(no_mangle)]
pub extern "C" fn hyperlight_main() {}

#[guest_function("Edit")]
fn edit(input: String) -> Result<String> {
    let mut result = String::new();
    for line in input.split_inclusive('\n') {
        result.push_str(if line == "timeout=30\n" {
            "timeout=120\n"
        } else {
            line
        });
    }
    Ok(result)
}
