import Darwin
import Foundation
import Virtualization

// MARK: - Argument parsing

struct RunConfig {
    var kernelPath: String = ""
    var initrdPath: String = ""
    var rootfsPath: String = ""
    var overlayPath: String = ""     // optional per-agent writable upper disk (ext4 img). When set, attached as /dev/vdb and the guest's initramfs layers overlayfs(upper=/dev/vdb) over the read-only rootfs.
    var disks: [(path: String, identifier: String, readOnly: Bool)] = [] // optional Virtio-blk data disks attached after rootfs/overlay with explicit Virtio blockDeviceIdentifier
    var cpus: Int = 2
    var memoryMB: Int = 2048
    var cmdline: String = "console=hvc0 root=/dev/vda rw loglevel=5 printk.time=1"
    var shares: [(hostPath: String, tag: String, readOnly: Bool)] = []
    var console: Bool = true
    var noTerminal: Bool = false     // detach mode: skip vsock terminal, keep VM alive
    var serialLogPath: String = ""   // optional per-agent serial console log path
    var incidentContextPath: String = ""
    var incidentOptions: String = ""
    var proxySocketPath: String = "" // host UDS the vsock proxy relay connects to (per-agent bridge socket)
    var shellSocketPath: String = "" // host UDS the shell bridge listens on; connects to guest vsock:2220
    var controlSocketPath: String = "" // private host-only diagnostic/control UDS
    var snapshotOnSignal: String = "" // path to write snapshot to on SIGUSR1
    var restoreFrom: String = ""      // path to snapshot file to restore from
}

let helperVersion = "0.3.1"

func printUsage() {
    let usage = """
    Usage: safeyolo-vm run [OPTIONS]
           safeyolo-vm check
           safeyolo-vm version

    Commands:
      check               Verify that Apple Virtualization.framework is supported.
      version             Print helper build/signing identity; accepts --json.
      --version           Alias for version; does not require VZ support.
      verify --profile PROFILE --source COMMIT
                          Verify signed bytes, source and running debug posture.

    Options:
      --kernel PATH       Path to kernel Image (required)
      --initrd PATH       Path to initramfs (required)
      --rootfs PATH       Path to root disk image (ext4 or erofs) (required)
      --overlay PATH      Optional writable ext4 image attached as /dev/vdb.
                          When set, the guest layers overlayfs(upper=ext4-on-
                          vdb) over the (typically read-only) rootfs, so
                          runtime writes to / persist across agent stops.
                          For tmpfs upper (ephemeral writes), omit this option
                          and set --cmdline with safeyolo.ephemeral_upper=1.
      --disk PATH:ID[:ro|rw]
                          Optional Virtio-blk data disk attached with Virtio
                          serial ID (1-20 ASCII alnum/hyphen/underscore chars,
                          repeatable; defaults to rw). Requires --overlay or
                          safeyolo.ephemeral_upper=1 in --cmdline.
      --cpus N            Number of CPUs (default: 2)
      --memory N          Memory in MB (default: 2048)
      --cmdline STRING    Kernel command line (default: console=hvc0 root=/dev/vda rw loglevel=5 printk.time=1)
      --share HOST:TAG:MODE  VirtioFS share (MODE = ro or rw, repeatable)
      --serial-log PATH   Path for the VZ serial console log.
      --incident-context PATH  Host-staged owning instance, durable agent and run.
      --incident-options JSON  Capture and retention limits from config.toml.
      --proxy-socket PATH Host UDS the in-VM proxy forwarder reaches via vsock.
                          Enables vsock→UDS relay; bridges each flow to
                          mitmproxy with agent-attributed upstream source.
      --shell-socket PATH Host UDS the shell bridge listens on; forwards
                          each connection to guest vsock:2220 (sshd-via-socat
                          in the guest). Used by `safeyolo agent shell` when
                          the VM has no network interface.
      --no-terminal       Detach mode: skip vsock terminal, keep VM alive for SSH
      --control-socket PATH Private host-only JSON diagnostic/control socket.
      --snapshot-on-signal PATH
                          Write a VM snapshot to PATH when SIGUSR1 is received.
                          Sidecar metadata is written to PATH.meta.json.
      --restore-from PATH Restore VM from a previously-saved snapshot at PATH
                          instead of cold-booting. Must pass the same
                          --kernel / --initrd / --memory / --cpus values that
                          were used when the snapshot was created.
      --help              Show this help

    Example:
      safeyolo-vm run \\
        --kernel ~/.safeyolo/share/Image \\
        --initrd ~/.safeyolo/share/initramfs.cpio.gz \\
        --rootfs ~/.safeyolo/agents/test/rootfs.ext4 \\
        --cpus 4 --memory 4096 \\
        --share /Users/me/code:workspace:rw \\
        --proxy-socket ~/.safeyolo/data/sockets/test.sock \\
        --shell-socket ~/.safeyolo/data/shell-sockets/test.sock
    """
    fputs(usage, stderr)
}

func parseDiskSpec(_ raw: String) -> (path: String, identifier: String, readOnly: Bool)? {
    guard let lastColon = raw.lastIndex(of: ":") else { return nil }
    let tail = String(raw[raw.index(after: lastColon)...])
    let prefix = String(raw[..<lastColon])
    let path: String
    let identifier: String
    let readOnly: Bool
    if tail == "ro" || tail == "rw" {
        guard let idColon = prefix.lastIndex(of: ":") else { return nil }
        path = String(prefix[..<idColon])
        identifier = String(prefix[prefix.index(after: idColon)...])
        readOnly = (tail == "ro")
    } else {
        path = prefix
        identifier = tail
        readOnly = false
    }
    guard !path.isEmpty,
          !identifier.isEmpty,
          identifier.count <= 20,
          identifier.unicodeScalars.allSatisfy({
              ($0 >= "a" && $0 <= "z") || ($0 >= "A" && $0 <= "Z") ||
              ($0 >= "0" && $0 <= "9") || $0 == "-" || $0 == "_"
          }) else {
        return nil
    }
    return (path: path, identifier: identifier, readOnly: readOnly)
}

func parseArguments() -> RunConfig? {
    let args = CommandLine.arguments
    guard args.count > 1, args[1] == "run" else {
        if args.count > 1 && args[1] == "--help" {
            printUsage()
            return nil
        }
        fputs("Error: expected 'run' subcommand\n", stderr)
        printUsage()
        return nil
    }

    var config = RunConfig()
    var i = 2
    while i < args.count {
        switch args[i] {
        case "--kernel":
            i += 1; guard i < args.count else { fputs("Error: --kernel requires a value\n", stderr); return nil }
            config.kernelPath = args[i]
        case "--initrd":
            i += 1; guard i < args.count else { fputs("Error: --initrd requires a value\n", stderr); return nil }
            config.initrdPath = args[i]
        case "--rootfs":
            i += 1; guard i < args.count else { fputs("Error: --rootfs requires a value\n", stderr); return nil }
            config.rootfsPath = args[i]
        case "--overlay":
            i += 1; guard i < args.count else { fputs("Error: --overlay requires a value\n", stderr); return nil }
            config.overlayPath = args[i]
        case "--disk":
            i += 1; guard i < args.count else { fputs("Error: --disk requires PATH:ID[:ro|rw]\n", stderr); return nil }
            guard let parsed = parseDiskSpec(args[i]) else {
                fputs("Error: --disk format is PATH:ID[:ro|rw] with 1-20 ASCII ID chars\n", stderr)
                return nil
            }
            if config.disks.contains(where: { $0.identifier == parsed.identifier }) {
                fputs("Error: duplicate --disk identifier '\(parsed.identifier)'\n", stderr)
                return nil
            }
            let normalizedPath = (parsed.path as NSString).expandingTildeInPath
            if config.disks.contains(where: { ($0.path as NSString).expandingTildeInPath == normalizedPath }) {
                fputs("Error: duplicate --disk path '\(parsed.path)'\n", stderr)
                return nil
            }
            config.disks.append(parsed)
        case "--cpus":
            i += 1; guard i < args.count, let n = Int(args[i]), n > 0 else { fputs("Error: --cpus requires a positive integer\n", stderr); return nil }
            config.cpus = n
        case "--memory":
            i += 1; guard i < args.count, let n = Int(args[i]), n > 0 else { fputs("Error: --memory requires a positive integer\n", stderr); return nil }
            config.memoryMB = n
        case "--cmdline":
            i += 1; guard i < args.count else { fputs("Error: --cmdline requires a value\n", stderr); return nil }
            config.cmdline = args[i]
        case "--share":
            i += 1; guard i < args.count else { fputs("Error: --share requires HOST:TAG:MODE\n", stderr); return nil }
            let parts = args[i].split(separator: ":", maxSplits: 2).map(String.init)
            guard parts.count == 3, (parts[2] == "ro" || parts[2] == "rw") else {
                fputs("Error: --share format is HOST_PATH:TAG:ro|rw\n", stderr)
                return nil
            }
            config.shares.append((hostPath: parts[0], tag: parts[1], readOnly: parts[2] == "ro"))
        case "--serial-log":
            i += 1; guard i < args.count else { fputs("Error: --serial-log requires a path\n", stderr); return nil }
            config.serialLogPath = args[i]
        case "--incident-context":
            i += 1; guard i < args.count else { return nil }
            config.incidentContextPath = args[i]
        case "--incident-options":
            i += 1; guard i < args.count else { return nil }
            config.incidentOptions = args[i]
        case "--proxy-socket":
            i += 1; guard i < args.count else { fputs("Error: --proxy-socket requires a path\n", stderr); return nil }
            config.proxySocketPath = args[i]
        case "--shell-socket":
            i += 1; guard i < args.count else { fputs("Error: --shell-socket requires a path\n", stderr); return nil }
            config.shellSocketPath = args[i]
        case "--no-terminal":
            config.noTerminal = true
        case "--control-socket":
            i += 1; guard i < args.count else { fputs("Error: --control-socket requires a path\n", stderr); return nil }
            config.controlSocketPath = args[i]
        case "--snapshot-on-signal":
            i += 1; guard i < args.count else { fputs("Error: --snapshot-on-signal requires a path\n", stderr); return nil }
            config.snapshotOnSignal = args[i]
        case "--restore-from":
            i += 1; guard i < args.count else { fputs("Error: --restore-from requires a path\n", stderr); return nil }
            config.restoreFrom = args[i]
        case "--help":
            printUsage()
            return nil
        default:
            fputs("Error: unknown option '\(args[i])'\n", stderr)
            printUsage()
            return nil
        }
        i += 1
    }

    // Validate required args
    if config.kernelPath.isEmpty {
        fputs("Error: --kernel is required\n", stderr)
        return nil
    }
    if config.initrdPath.isEmpty {
        fputs("Error: --initrd is required\n", stderr)
        return nil
    }
    if config.rootfsPath.isEmpty {
        fputs("Error: --rootfs is required\n", stderr)
        return nil
    }
    if !config.disks.isEmpty && (!config.snapshotOnSignal.isEmpty || !config.restoreFrom.isEmpty) {
        fputs("Error: --disk cannot be combined with --snapshot-on-signal or --restore-from\n", stderr)
        return nil
    }
    // The initramfs otherwise treats the first data disk (/dev/vdb) as the
    // root upper layer and can format it before guest-init checks its contents.
    // Match the initramfs's space-delimited kernel argument exactly.
    if !config.disks.isEmpty && config.overlayPath.isEmpty &&
        !config.cmdline.split(separator: " ").contains("safeyolo.ephemeral_upper=1") {
        fputs("Error: --disk requires --overlay or safeyolo.ephemeral_upper=1 in --cmdline to keep data disks separate from the root upper layer\n", stderr)
        return nil
    }

    return config
}

// MARK: - Main

if CommandLine.arguments.count >= 2 {
    switch CommandLine.arguments[1] {
    case "verify":
        let args = CommandLine.arguments
        guard args.count == 6, args[2] == "--profile", args[4] == "--source" else {
            fputs("Error: verify requires --profile production|development --source COMMIT\n", stderr)
            exit(1)
        }
        do { try BuildIdentity.verify(profile: args[3], source: args[5]); exit(0) }
        catch { fputs("Error: \(error.localizedDescription)\n", stderr); exit(1) }
    case "version", "--version":
        guard CommandLine.arguments.count == 2 ||
              (CommandLine.arguments.count == 3 && CommandLine.arguments[2] == "--json") else {
            fputs("Error: version accepts only --json\n", stderr)
            exit(1)
        }
        BuildIdentity.printVersion(json: CommandLine.arguments.contains("--json"))
        exit(0)
    case "check":
        guard CommandLine.arguments.count == 2 else {
            fputs("Error: check accepts no arguments\n", stderr)
            exit(1)
        }
        guard VZVirtualMachine.isSupported else {
            fputs("Error: Virtualization is not supported on this machine\n", stderr)
            exit(1)
        }
        print("safeyolo-vm check: ok")
        exit(0)
    default:
        break
    }
}

guard VZVirtualMachine.isSupported else {
    fputs("Error: Virtualization is not supported on this machine\n", stderr)
    exit(1)
}

guard var config = parseArguments() else {
    exit(1)
}

// Ignore SIGPIPE — the vsock bridges' pump threads write to socket
// fds whose peers can hang up asynchronously (ssh client disconnects,
// guest vsock EOF). Default action for SIGPIPE is terminating the
// process; we want EPIPE as a regular error return from write()
// instead, caught in _forward's except block.
signal(SIGPIPE, SIG_IGN)

// Diagnostic: log every fatal signal before default action fires, so
// we can tell "crashed with SIGBUS" from "exited cleanly from main".
for sig in [SIGABRT, SIGBUS, SIGSEGV, SIGILL, SIGFPE, SIGTRAP] {
    signal(sig) { s in
        fputs("[vm] caught fatal signal \(s), about to die\n", stderr)
        // Re-raise with default handler so normal crash machinery still fires
        signal(s, SIG_DFL)
        raise(s)
    }
}

atexit {
    fputs("[vm] atexit\n", stderr)
}

do {
    Log.info("vm", BuildIdentity.summary)
    // Determine the machine identifier BEFORE building the VM config.
    // It defaults to random-per-process, so without pinning it VZ
    // rejects any cross-process restore with EINVAL. On restore we
    // read the sidecar to recover it; on cold boot we mint a fresh
    // one and persist it via the save-time sidecar.
    let machineIdentifier: VZGenericMachineIdentifier
    if !config.restoreFrom.isEmpty {
        let snapURL = URL(fileURLWithPath: NSString(string: config.restoreFrom).expandingTildeInPath)
        let sidecarURL = VMSnapshot.sidecarURL(for: snapURL)
        guard FileManager.default.fileExists(atPath: sidecarURL.path) else {
            throw VMSnapshot.Error.sidecarMissing(sidecarURL)
        }
        let sidecarData = try Data(contentsOf: sidecarURL)
        let savedFingerprint: VMSnapshot.Fingerprint
        do {
            savedFingerprint = try JSONDecoder().decode(VMSnapshot.Fingerprint.self, from: sidecarData)
        } catch {
            throw VMSnapshot.Error.sidecarParseFailed(error)
        }
        guard let idData = Data(base64Encoded: savedFingerprint.machineIdentifier),
              let decoded = VZGenericMachineIdentifier(dataRepresentation: idData) else {
            throw VMSnapshot.Error.sidecarParseFailed(NSError(
                domain: "VMSnapshot",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: "sidecar machineIdentifier is not a valid VZGenericMachineIdentifier"]
            ))
        }
        machineIdentifier = decoded
    } else {
        machineIdentifier = VZGenericMachineIdentifier()
    }

    var incidentCapture: VMIncidentCapture?
    if !config.incidentContextPath.isEmpty {
        let context = URL(fileURLWithPath: config.incidentContextPath)
        var boot = try JSONSerialization.jsonObject(with: VMIncidentCapture.read(context, limit: 256 * 1024)) as! [String: Any]
        // Hash boot inputs before VZ opens them. These captured identities are
        // retained even when an on-disk kernel is replaced after this boot.
        var hashes = [String: String]()
        for (name,path) in [("kernel",config.kernelPath),("initrd",config.initrdPath),("guest",config.rootfsPath),("helper",Bundle.main.executableURL!.path)] {
            hashes[name] = try VMSnapshot.sha256(ofFileAt:path)
        }
        if let share = config.shares.first(where: { $0.tag == "config" }) {
            hashes["guest_helper"] = try VMSnapshot.sha256(ofFileAt: URL(fileURLWithPath:share.hostPath).appendingPathComponent("safeyolo-guest").path)
        }
        boot["boot_artifacts_sha256"] = hashes
        boot["helper_build"] = BuildIdentity.current
        boot["outer_vm_id"] = machineIdentifier.dataRepresentation.base64EncodedString()
        boot["effective_kernel_command_line"] = config.cmdline
        boot["boot_kind"] = config.restoreFrom.isEmpty ? "cold_boot" : "snapshot_restore; console coverage starts at restore, not original boot"
        try JSONSerialization.data(withJSONObject:boot,options:[.sortedKeys]).write(to:context,options:.atomic)
        guard let status = config.shares.first(where: { $0.tag == "status" }),
              let share = config.shares.first(where: { $0.tag == "config" }) else {
            throw NSError(domain:"VMIncidentCapture",code:1,userInfo:[NSLocalizedDescriptionKey:"managed capture requires the existing config and status observation shares"])
        }
        incidentCapture = try VMIncidentCapture(context:context,console:URL(fileURLWithPath:config.serialLogPath),
            status:URL(fileURLWithPath:status.hostPath),probe:URL(fileURLWithPath:share.hostPath).appendingPathComponent("incident-probe.json"),options:config.incidentOptions)
        incidentCapture?.start()
    }
    let vmConfig = try VMConfiguration.build(
        from: config,
        machineIdentifier: machineIdentifier,
        consoleCapture: incidentCapture
    )
    try vmConfig.validate()

    let vmQueue = DispatchQueue(label: "com.safeyolo.vm", qos: .userInteractive)
    let vm = VZVirtualMachine(configuration: vmConfig, queue: vmQueue)
    let runner = VMRunner(vm: vm, cpus: vmConfig.cpuCount, queue: vmQueue)
    runner.beforeExit = { incidentCapture?.finish() }

    // Compute the hardware fingerprint we'll need for save (sidecar) and
    // restore (sidecar validation). Done once here so a SIGUSR1 mid-run
    // doesn't have to recompute kernel/initrd hashes.
    let fingerprint = VMSnapshot.Fingerprint(
        memoryMB: config.memoryMB,
        cpus: config.cpus,
        kernelSHA256: try VMSnapshot.sha256(ofFileAt: config.kernelPath),
        initrdSHA256: try VMSnapshot.sha256(ofFileAt: config.initrdPath),
        vmHelperVersion: helperVersion,
        machineIdentifier: machineIdentifier.dataRepresentation.base64EncodedString()
    )

    if !config.snapshotOnSignal.isEmpty {
        let url = URL(fileURLWithPath: NSString(string: config.snapshotOnSignal).expandingTildeInPath)
        // Writable-disk pairing: clone the overlay image if one is
        // attached (persistent mode). In ephemeral mode config.overlayPath
        // is empty — nothing to clone; the tmpfs upper is captured in
        // the memory image alongside VM state.
        //
        // Rootfs (shared read-only erofs) is never paired — it doesn't
        // change, nothing to snapshot.
        //
        // Clone naming: <snapshot>.overlay. Restore uses this clone via
        // --overlay <X>.overlay.run (cloned again to keep the pristine
        // copy reusable across restores) and --restore-from <X>. See
        // cli/src/safeyolo/vm.py.
        var overlayURL: URL? = nil
        var overlayCloneURL: URL? = nil
        if !config.overlayPath.isEmpty {
            overlayURL = URL(fileURLWithPath: NSString(string: config.overlayPath).expandingTildeInPath)
            overlayCloneURL = url.appendingPathExtension("overlay")
        }
        runner.configureSnapshotOnSignal(
            url: url,
            writableDiskURL: overlayURL,
            writableDiskCloneURL: overlayCloneURL,
            fingerprint: fingerprint
        )
    }

    runner.installSignalHandlers()

    let isRestoring = !config.restoreFrom.isEmpty
    if isRestoring {
        let url = URL(fileURLWithPath: NSString(string: config.restoreFrom).expandingTildeInPath)
        try runner.restoreFromSnapshot(url: url, expectedFingerprint: fingerprint)
    } else {
        try runner.start()
    }

    // Start the vsock proxy relay if a host UDS path was provided.
    // This is the primary egress path — each guest-initiated flow
    // lands on the host-side UDS and is forwarded to mitmproxy with
    // the agent-attributed upstream source IP.
    let relayLedger = RelayLedger()
    var proxyRelay: VSockProxyRelay? = nil
    if !config.proxySocketPath.isEmpty {
        proxyRelay = try VSockProxyRelay(
            vm: vm, queue: vmQueue,
            socketPath: config.proxySocketPath,
            ledger: relayLedger,
        )
        proxyRelay?.start()
    }

    // Start the host-side shell bridge if a socket path was provided.
    // Each accept on the host UDS dials guest:2220 where socat proxies
    // to the guest's sshd. `safeyolo agent shell` uses this via
    // `ssh -o ProxyCommand='nc -U <path>'`.
    var shellBridge: VSockShellBridge? = nil
    if !config.shellSocketPath.isEmpty {
        shellBridge = try VSockShellBridge(
            vm: vm, queue: vmQueue,
            socketPath: config.shellSocketPath,
            ledger: relayLedger,
        )
        do {
            try shellBridge?.start()
        } catch {
            fputs("[shell-bridge] failed to start: \(error)\n", stderr)
        }
    }

    let relayLoops = [proxyRelay?.loop, shellBridge?.loop].compactMap { $0 }
    var control: VMControl?
    let extraDirectories = ExtraDirectories(vm: vm, queue: vmQueue)
    if !config.controlSocketPath.isEmpty {
        control = try VMControl(path: config.controlSocketPath, ledger: relayLedger,
            runtime: runner.runtimeStatus, refreshVM: { runner.refreshRuntimeStatus() },
            wakeRelays: { relayLoops.forEach { $0.wake() } },
            changeShare: { request, completion in extraDirectories.request(request, completion: completion) },
            captureStatus: { incidentCapture?.snapshot() ?? ["available":false] })
        control?.start()
    }

    incidentCapture?.started {
        let encoder = JSONEncoder(); encoder.keyEncodingStrategy = .convertToSnakeCase
        let loops = (try? JSONSerialization.jsonObject(with:encoder.encode(relayLedger.loopStatuses()))) ?? []
        let snapshot = relayLedger.snapshot()
        let active = Array(snapshot.active.sorted { $0.acceptedAt < $1.acceptedAt }.prefix(256))
        let relays = (try? JSONSerialization.jsonObject(with:encoder.encode(active))) ?? []
        return ["helper":BuildIdentity.current,"pid":getpid(),"runtime":runner.runtimeStatus.snapshot(),
                "loops":loops,"oldest_relays":relays,"active_relays":snapshot.active.count,
                "shell_listener_path_present":config.shellSocketPath.isEmpty ? NSNull() : FileManager.default.fileExists(atPath:config.shellSocketPath) as Any,
                "captured_at":VMIncidentCapture.timestamp()]
    }

    // In detach mode (--no-terminal), the VM stays alive until SIGTERM and
    // is accessed via SSH (`safeyolo agent shell <name>`); no vsock-term.
    // Otherwise, attach the vsock terminal once the guest's per-run init
    // has spawned it.
    if !config.noTerminal {
        let terminal = VSockTerminal(vm: vm, queue: vmQueue)

        DispatchQueue.global().async {
            // Retry vsock connection until guest is ready (up to 120s for first boot with npm install).
            // On restore, sshd + per-run init are nearly instant — skip the
            // first 2s sleep so the terminal attaches as fast as possible.
            //
            // Only break on terminal states (.stopped / .error), NOT on
            // transient .pausing/.paused/.saving/.restoring/.resuming —
            // those happen mid-snapshot and the VM will be back to .running
            // momentarily.
            var connected = false
            for attempt in 1...60 {
                if !(isRestoring && attempt == 1) {
                    sleep(2)
                }
                if vm.state == .stopped || vm.state == .error { break }

                if vm.state == .running && terminal.tryConnect() {
                    connected = true
                    break
                }
            }

            if connected {
                terminal.run()
            }
            // Terminal session ended — stop VM
            runner.requestStopFromMain()
        }
    }

    // Run until VM exits.
    //
    // NOTE: in --no-terminal mode the signal DispatchSources on .main
    // appear to be serviced unreliably (SIGUSR1 default action terminates
    // the process before the dispatch source fires). The vsock-term retry
    // loop on the global queue happens to keep things lively in the
    // common case. dispatchMain() didn't fix it cleanly either. For now
    // the snapshot test runs in vsock-term mode where SIGUSR1 works; a
    // proper fix for --no-terminal SIGUSR1 is tracked separately and not
    // load-bearing for the CLI orchestration in PR 4.
    //
    // Detach + bridges: RunLoop.main returns once it has no input
    // sources. The vsock bridges run on GCD, not on the main runloop —
    // so once the initial setup work drains, the runloop would exit
    // and the whole process with it. Keep a recurring Timer attached
    // so RunLoop.main stays alive for the VM's lifetime.
    let keepalive = Timer(timeInterval: 30.0, repeats: true) { _ in }
    RunLoop.main.add(keepalive, forMode: .default)
    withExtendedLifetime((runner, proxyRelay, shellBridge, control)) {
        RunLoop.main.run()
    }
} catch {
    fputs("Error: \(error.localizedDescription)\n", stderr)
    // Use sysexits.h EX_TEMPFAIL (75) for snapshot-related errors so the CLI
    // can detect this case and fall back to cold-boot capture cleanly.
    if error is VMSnapshot.Error {
        exit(75)
    }
    exit(1)
}
