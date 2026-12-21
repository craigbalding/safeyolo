#[inline(never)]
fn controlled_panic() {
    panic!("controlled production backtrace probe");
}

fn main() {
    controlled_panic();
}
