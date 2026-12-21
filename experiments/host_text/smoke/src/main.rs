mod preview;
mod snapshot;
mod stage;
use hyperlight_unikraft::SandboxBuilder;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).is_some_and(|s| s == "snapshot") {
        return snapshot::suite(args.get(2).ok_or("supply driver initrd")?);
    }
    if args.get(1).is_some_and(|s| s == "compare") {
        return stage::compare();
    }
    if args.get(1).is_some_and(|s| s == "preview") {
        return preview::main(&args[2..], false);
    }
    if args.get(1).is_some_and(|s| s == "restored-preview") {
        return preview::main(&args[2..], true);
    }
    if std::env::args().nth(1).as_deref() == Some("stage") {
        return stage::suite();
    }
    if std::env::args().nth(1).as_deref() == Some("core") {
        let mut guest = hyperlight_host::SandboxBuilder::from_file("/core-edit").build()?;
        let result = guest.call::<String>("Edit", "name=example\ntimeout=30\n".to_string())?;
        println!("Core output={result:?}");
        assert_eq!(result, "name=example\ntimeout=120\n");
        return Ok(());
    }
    let mut guest = SandboxBuilder::from_initrd("/tools.cpio")
        .scratch_mb(64)
        .entry(std::env::args().nth(1).expect("guest entry point"))
        .boot()?;
    let status = guest.join()?;
    let out = guest.drain_output();
    let err = guest.drain_stderr();
    println!("guest exit={status} output={out:?} stderr={err:?}");
    if status != 0 || !err.is_empty() || out != "timeout=120\n" {
        return Err("unexpected guest result".into());
    }
    Ok(())
}
