import Foundation
import Darwin
import CryptoKit

/// The VZ serial attachment feeds this host-owned recorder directly. It does
/// not use a shell, proxy, relay executor or guest filesystem to retain console
/// output. Guest-authored ring/progress observations are supplemental sources.
final class VMIncidentCapture {
    struct Limits: Codable {
        var context_bytes = 1024 * 1024
        var incident_bytes = 4 * 1024 * 1024
        var retain_count = 8
        var retain_seconds = 7 * 86400
        var retain_bytes = 64 * 1024 * 1024
        var probe_seconds = 10
        var progress_timeout_seconds = 30
        var capture_seconds = 5
    }
    let pipe = Pipe()
    private var directory: URL
    private let runDirectory: URL
    private let incidentRoot: URL
    private let consoleURL: URL
    private let statusURL: URL
    private let probeURL: URL
    private let limits: Limits
    private var boot: [String: Any]
    private var rolling = Data()
    private var line = Data()
    private var consoleBytes: UInt64 = 0
    private var consoleChanged = false
    private var truncatedBytes: UInt64 = 0
    private var incident: [String: Any]?
    private var incidentConsole: FileHandle?
    private var incidentBytes = 0
    private var incidentDiscarded: UInt64 = 0
    private var captureDeadline = Double.infinity
    private var nextFlush = 0.0
    private var nextProbe = Double.infinity
    private var nextRetention = 0.0
    private var outstanding: (id: String, started: Double)?
    private var lastProgress: Double?
    private var guest: [String: Any]?
    private var ring: [String: Any]?
    private var incidentRingBefore: [String: Any]?
    private var incidentFirstKernelReport: [String: Any]?
    private var kernelSequence: UInt64?
    private var kernelGaps: UInt64 = 0
    private var repeatedReports: UInt64 = 0
    private var recentReports: [String: [Data]] = [:]
    private var helperObservation: [String: Any]?
    private var errors: [String] = []
    private var helperDump: (() -> [String: Any])?
    private let stateLock = NSLock()
    private var live: [String: Any] = [:]
    private var stopping = false
    private let exited = DispatchSemaphore(value: 0)

    init(context: URL, console: URL, status: URL, probe: URL, options: String) throws {
        boot = try JSONSerialization.jsonObject(with: Self.read(context, limit: 256 * 1024)) as! [String: Any]
        runDirectory = context.deletingLastPathComponent()
        incidentRoot = runDirectory.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("incidents")
        directory = runDirectory
        try FileManager.default.createDirectory(at:incidentRoot,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        consoleURL = console; statusURL = status; probeURL = probe
        limits = try JSONDecoder().decode(Limits.self, from: Data(options.utf8))
        guard limits.context_bytes > 0, limits.incident_bytes >= limits.context_bytes,
              limits.retain_count > 0, limits.retain_seconds > 0, limits.retain_bytes > 0,
              limits.probe_seconds > 0, limits.progress_timeout_seconds > 0, limits.capture_seconds > 0 else {
            throw Self.invalid("incident limits must be positive; incident_bytes must cover context_bytes")
        }
        boot["capture_started_at"] = Self.timestamp()
        boot["host_monotonic_start"] = ProcessInfo.processInfo.systemUptime
        boot["capture_coverage"] = "serial attachment installed before VZ start; guest ring collection begins later and reports its own start"
        boot["limits"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(limits))
        try Self.write(boot, to: runDirectory.appendingPathComponent("boot.json"))
        let fd = pipe.fileHandleForReading.fileDescriptor
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw Self.invalid("cannot configure incident console pipe") }
        try retain()
    }

    func start() {
        let thread = Thread { [self] in run() }
        thread.name = "safeyolo.vm.incidents"; thread.start()
    }
    func started(helperDump: @escaping () -> [String: Any]) {
        stateLock.lock()
        self.helperDump = helperDump
        nextProbe = ProcessInfo.processInfo.systemUptime + Double(limits.probe_seconds)
        stateLock.unlock()
    }
    func snapshot() -> [String: Any] { stateLock.lock(); defer { stateLock.unlock() }; return live }
    func finish() {
        stateLock.lock(); stopping = true; stateLock.unlock()
        // A deadline does not claim that the recorder thread stopped. Already
        // fsynced first-fault evidence remains readable after an abrupt exit.
        _ = exited.wait(timeout: .now() + 1)
    }
    private func run() {
        defer { exited.signal() }
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        let fd = pipe.fileHandleForReading.fileDescriptor
        while true {
            var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            _ = poll(&descriptor, 1, 250)
            // One bounded read per turn keeps a console flood from starving
            // progress timers, persistence and capture completion.
            let count = Darwin.read(fd, &buffer, buffer.count)
            if count > 0 { consume(Data(buffer.prefix(count))) }
            else if count < 0 && errno != EAGAIN && errno != EINTR { recordError("console read errno=\(errno)") }
            stateLock.lock(); let stop = stopping; stateLock.unlock()
            tick(now: ProcessInfo.processInfo.systemUptime)
            if stop {
                if incident?["phase"] as? String == "collecting" { finalize(reason: "helper exit before capture deadline; available evidence preserved") }
                flush(); break
            }
        }
    }

    private func consume(_ bytes: Data) {
        consoleBytes += UInt64(bytes.count)
        // Detect in stream order. Appending a whole flood chunk before finding
        // its first warning could evict that warning from the rolling context.
        var start = bytes.startIndex
        while start < bytes.endIndex {
            let end = bytes[start...].firstIndex(of:10).map { bytes.index(after:$0) } ?? bytes.endIndex
            let part = bytes[start..<end]
            appendConsole(Data(part)); line.append(part)
            if part.last == 10 || line.count >= 16 * 1024 {
                classify(String(decoding:line,as:UTF8.self)); line.removeAll(keepingCapacity:true)
            }
            start = end
        }
    }
    private func appendConsole(_ bytes: Data) {
        consoleChanged = true
        rolling.append(bytes)
        if rolling.count > limits.context_bytes {
            let count = rolling.count - limits.context_bytes
            rolling.removeFirst(count); truncatedBytes += UInt64(count)
        }
        if let handle = incidentConsole {
            let count = min(bytes.count, max(0, limits.incident_bytes - incidentBytes))
            do { if count > 0 { try handle.write(contentsOf: bytes.prefix(count)); incidentBytes += count } }
            catch { recordError("incident console write failed: \(error.localizedDescription)") }
            incidentDiscarded += UInt64(bytes.count - count)
        }
    }
    @discardableResult
    private func classify(_ text: String) -> Bool {
        let fault = ["Kernel panic", "Oops:", "BUG:", "Unable to handle kernel"].contains { text.contains($0) }
        let warning = ["WARNING:", "blocked for more than", "rcu_preempt detected stalls", "rcu_sched detected stalls", "EXT4-fs error", "I/O error"].contains { text.contains($0) }
        if fault || warning {
            // Serial timestamps differ from the ring's sequence/time header.
            // Compare the report itself so repeated observations coalesce.
            let message = text.replacingOccurrences(of: #"^\s*\[\s*\d+(?:\.\d+)?\]\s*"#, with: "", options: .regularExpression)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            detect(fault ? "kernel_fault" : "kernel_warning", finding: fault ? "Explicit kernel fault reported in guest console or kernel ring" : "New kernel warning or filesystem error reported", report: message)
        }
        return fault || warning
    }
    private func detect(_ kind: String, finding: String, report: String? = nil) {
        // Keep recent signatures within the existing retention count. Ring
        // collection can report a serial warning after a later console fault.
        // Neither a repeated report nor its severity determines a new failure.
        let signature = Data(SHA256.hash(data: Data((report ?? kind).utf8)))
        if recentReports[kind, default: []].contains(signature) { repeatedReports += 1; return }
        var previous: String?
        if let current = incident {
            if incidentConsole != nil { finalize(reason:"a distinct observation followed; preceding incident retained") }
            previous = current["incident_id"] as? String
        }
        directory = incidentRoot.appendingPathComponent(UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased())
        do { try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700]) }
        catch { recordError("incident directory creation failed: \(error.localizedDescription)"); return }
        recentReports[kind, default: []].append(signature)
        if recentReports[kind]!.count > limits.retain_count { recentReports[kind]!.removeFirst() }
        repeatedReports = 0; incidentDiscarded = 0
        incidentRingBefore = ring; incidentFirstKernelReport = nil
        var value = boot
        value["schema_version"] = 1
        value["incident_id"] = directory.lastPathComponent
        value["preceding_incident_id"] = previous.map { $0 as Any } ?? NSNull()
        value["detected_at"] = Self.timestamp()
        value["detected_host_monotonic"] = ProcessInfo.processInfo.systemUptime
        value["classification"] = kind; value["finding"] = finding
        value["phase"] = "collecting"; value["artifacts"] = [String: Any]()
        value["missing_evidence"] = ["matching symbols and vmcore are not supplied by this capture path", "console stacks/registers include only what the guest emitted; all-CPU capture is not established"]
        incident = value
        captureDeadline = ProcessInfo.processInfo.systemUptime + Double(limits.capture_seconds)
        do {
            let path = directory.appendingPathComponent("incident-console.log")
            try rolling.write(to: path, options: .atomic)
            incidentConsole = try FileHandle(forWritingTo: path)
            try incidentConsole?.seekToEnd(); incidentBytes = rolling.count
            try incidentConsole?.synchronize()
            try Self.write(value, to: directory.appendingPathComponent("incident.json"))
        } catch { recordError("first-fault persistence failed: \(error.localizedDescription)") }
    }

    private func tick(now: Double) {
        if now < nextFlush { return }
        nextFlush = now + 1
        collectGuest()
        stateLock.lock(); let dump = helperDump; stateLock.unlock()
        helperObservation = dump?()
        let relayUnavailable = (helperObservation?["loops"] as? [[String:Any]] ?? []).contains(where: {
            $0["state"] as? String == "stopped" || ($0["last_turn"] as? Double).map { now - $0 > 2 } == true
        })
        if relayUnavailable || helperObservation?["shell_listener_path_present"] as? Bool == false {
            detect(lastProgress.map {now-$0<Double(limits.progress_timeout_seconds)} == true ? "transport_only_failure" : "transport_failure",
                finding:"Host relay execution or its shell listener path is unavailable; guest progress is a separate observation and a kernel crash is unproved")
        } else {
            recentReports.removeValue(forKey: "transport_only_failure")
            recentReports.removeValue(forKey: "transport_failure")
        }
        stateLock.lock(); let probeAt = nextProbe; stateLock.unlock()
        if let pending = outstanding {
            if guest?["probe_id"] as? String == pending.id && guest?["lookup_completed"] as? Bool == true {
                lastProgress = now; outstanding = nil
                stateLock.lock(); nextProbe = now + Double(limits.probe_seconds); stateLock.unlock()
            } else if now - pending.started >= Double(limits.progress_timeout_seconds) {
                detect("inferred_loss_of_progress", finding: "Fresh pathname-lookup probe has not answered; guest termination and kernel crash are unproved", report: pending.id)
                // Do not replace the unresolved probe or spawn another command.
            }
        } else if now >= probeAt {
            let id = UUID().uuidString
            do {
                try Self.write(["probe_id":id,"run_id":boot["run_id"]!], to: probeURL)
                outstanding = (id, now)
            } catch { recordError("guest progress request unavailable: \(error.localizedDescription)"); stateLock.lock(); nextProbe = now + Double(limits.probe_seconds); stateLock.unlock() }
        }
        if incident?["phase"] as? String == "collecting" && now >= captureDeadline { finalize(reason: nil) }
        if now >= nextRetention {
            do { try retain() } catch { recordError("incident retention failed: \(error.localizedDescription)") }
            nextRetention = now + 60
        }
        flush()
    }
    private func collectGuest() {
        for (name, limit) in [("incident-progress.json", 128 * 1024), ("incident-kernel.json", 256 * 1024)] {
            do {
                let raw = try Self.read(statusURL.appendingPathComponent(name), limit: limit)
                guard let value = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
                      value["run_id"] as? String == boot["run_id"] as? String else { continue }
                if name == "incident-progress.json" { guest = value }
                else {
                    ring = value
                    let initial = kernelSequence == nil
                    for record in value["records"] as? [[String:Any]] ?? [] {
                        guard let sequence = record["sequence"] as? UInt64, kernelSequence == nil || sequence > kernelSequence! else { continue }
                        if let previous = kernelSequence, sequence > previous + 1 { kernelGaps += sequence - previous - 1 }
                        // First-snapshot history is retained as raw evidence.
                        // It is not a newly observed report after a restore or
                        // late collector start. The boot serial path captures
                        // new faults before guest collection is available.
                        let display = record["display"] as? String ?? ""
                        let message = display.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).last.map(String.init) ?? display
                        if !initial, classify(message), incidentFirstKernelReport == nil,
                           incident?["phase"] as? String == "collecting" {
                            incidentFirstKernelReport = record
                        }
                        kernelSequence = sequence
                    }
                }
            } catch {
                // Missing guest sources are explicitly reported in the host
                // observation; boot console remains independent and active.
                if (error as NSError).code != ENOENT { recordError("\(name) unavailable: \(error.localizedDescription)") }
            }
        }
    }
    private func observation() -> [String: Any] {
        let now = ProcessInfo.processInfo.systemUptime
        return ["host_observed_at": Self.timestamp(), "host_monotonic": now,
                "helper_execution": "incident recorder thread made this observation",
                "helper_runtime":helperObservation?["runtime"] ?? [:],
                "transport_loops":helperObservation?["loops"] ?? [],
                "shell_listener_path_present":helperObservation?["shell_listener_path_present"] ?? NSNull(),
                "guest_progress": lastProgress.map { ["last_response_host_monotonic":$0,"age_seconds":now-$0] as [String:Any] } ?? ["state":"not_observed"],
                "outstanding_probe": outstanding.map { ["id":$0.id,"age_seconds":now-$0.started,"termination":"unverified"] as [String:Any] } ?? [:],
                "transport": "shell and relay observations are separately labelled in helper_dump; no shell command is used by this collector",
                "console_bytes_seen":consoleBytes,"context_bytes_overwritten":truncatedBytes,
                "kernel_ring_available":ring != nil,"kernel_sequence_gaps":kernelGaps,
                "guest_observation_available":guest != nil,"collection_errors":errors]
    }
    private func finalize(reason: String?) {
        do { try incidentConsole?.synchronize(); try incidentConsole?.close() }
        catch { recordError("incident console flush failed: \(error.localizedDescription)") }
        incidentConsole = nil
        guard incident != nil else { return }
        var artifacts = [String: Any]()
        func save(_ key: String, _ file: String, _ value: [String: Any]?, _ provenance: String) {
            guard let value else { return }
            do { try Self.write(value, to: directory.appendingPathComponent(file)); artifacts[key] = try artifact(file, format: "json", provenance: provenance) }
            catch { recordError("\(key) capture failed: \(error.localizedDescription)") }
        }
        do { artifacts["console"] = try artifact("incident-console.log", format: "raw console bytes", provenance: "host VZ serial attachment; contents are guest-authored") }
        catch { recordError("console identity unavailable: \(error.localizedDescription)") }
        let kernel: [String:Any]? = ring.map { ["at_detection":incidentRingBefore ?? [:],"first_new_report":incidentFirstKernelReport ?? [:],"at_deadline":$0] }
        save("kernel", "incident-kernel.json", kernel, "guest-authored /dev/kmsg snapshots; raw records, sequence/severity/monotonic timestamps and overwrite errors")
        save("guest_context", "incident-guest.json", guest, "guest-authored correlated progress response and responsive process/mount context")
        save("helper_dump", "incident-helper.json", helperObservation, "host helper runtime and relay ledger; helper liveness does not establish guest progress")
        incident?["artifacts"] = artifacts
        incident?["phase"] = "retained"
        incident?["capture_completed_at"] = Self.timestamp()
        incident?["capture_limit_reason"] = reason ?? "capture deadline reached; available sources retained"
        incident?["console_bytes_discarded_after_limit"] = incidentDiscarded
        incident?["observations"] = observation()
        incident?["repeated_reports_coalesced"] = repeatedReports
        incident?["guest_boot_id"] = guest?["boot_id"] ?? NSNull()
        var missing = incident?["missing_evidence"] as? [String] ?? []
        for key in ["kernel", "guest_context", "helper_dump"] where artifacts[key] == nil { missing.append("\(key) unavailable at capture deadline") }
        if incidentFirstKernelReport == nil { missing.append("first fault's raw kernel-ring record was not observed; retained console and ring coverage must be assessed separately") }
        incident?["missing_evidence"] = missing
        do { try Self.write(incident!, to: directory.appendingPathComponent("incident.json")); try retain() }
        catch { recordError("incident manifest persistence failed: \(error.localizedDescription)") }
    }
    private func artifact(_ file: String, format: String, provenance: String) throws -> [String: Any] {
        let url = directory.appendingPathComponent(file)
        return ["size":try url.resourceValues(forKeys:[.fileSizeKey]).fileSize!,
                "sha256":try Self.sha256(url),"format":format,"provenance":provenance]
    }
    private func flush() {
        do {
            if consoleChanged { try rolling.write(to: consoleURL, options: .atomic); consoleChanged = false }
            try incidentConsole?.synchronize()
            let value = observation()
            try Self.write(value, to: runDirectory.appendingPathComponent("observation.json"))
            stateLock.lock(); live = value; stateLock.unlock()
        } catch { recordError("console/observation persistence failed: \(error.localizedDescription)") }
    }
    private func recordError(_ error: String) {
        let bounded = String(error.prefix(512))
        if !errors.contains(bounded) { errors.append(bounded); if errors.count > 16 { errors.removeFirst() } }
    }

    private func retain() throws {
        try retainDirectories(at:incidentRoot,preserve:incident?["phase"] as? String == "collecting" ? directory : nil)
        try retainDirectories(at:runDirectory.deletingLastPathComponent(),preserve:runDirectory)
    }
    private func retainDirectories(at root: URL, preserve: URL?) throws {
        let keys: Set<URLResourceKey> = [.isDirectoryKey,.isSymbolicLinkKey,.contentModificationDateKey,.fileSizeKey]
        let runs = try FileManager.default.contentsOfDirectory(at:root,includingPropertiesForKeys:Array(keys))
            .filter { $0.lastPathComponent.count == 32 && $0.lastPathComponent.allSatisfy(\.isHexDigit) }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        var retained: [(URL, Date, Int)] = []
        for run in runs {
            let info = try run.resourceValues(forKeys:keys)
            guard info.isDirectory == true, info.isSymbolicLink != true else { continue }
            let files = try FileManager.default.contentsOfDirectory(at:run,includingPropertiesForKeys:Array(keys))
            let size = try files.reduce(0) { try $0 + ($1.resourceValues(forKeys:keys).fileSize ?? 0) }
            retained.append((run,info.contentModificationDate ?? .distantPast,size))
        }
        retained.sort { $0.1 < $1.1 }
        var count = retained.count; var bytes = retained.reduce(0) { $0 + $1.2 }
        for (url,date,size) in retained where url != preserve {
            if count > limits.retain_count || bytes > limits.retain_bytes || Date().timeIntervalSince(date) > Double(limits.retain_seconds) {
                try FileManager.default.removeItem(at:url); count -= 1; bytes -= size
                // A bounded receipt makes expiry observable without retaining
                // another unbounded catalogue of deleted incidents.
                try Self.write(["expired_run":url.lastPathComponent,"expired_at":Self.timestamp(),"reason":"configured incident age/count/size retention"], to:root.appendingPathComponent("last-expiry.json"))
            }
        }
    }
    static func read(_ url: URL, limit: Int) throws -> Data {
        let fd = open(url.path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue:errno) ?? .EIO) }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd,&info)==0, info.st_mode & S_IFMT == S_IFREG, info.st_size <= limit else { throw invalid("observation must be a bounded regular file") }
        var data = Data(); var buffer = [UInt8](repeating:0,count:16384)
        while true {
            let count = Darwin.read(fd,&buffer,min(buffer.count,limit+1-data.count))
            if count == 0 { return data }
            if count < 0 { if errno==EINTR { continue }; throw invalid("observation read failed errno=\(errno)") }
            data.append(contentsOf:buffer.prefix(count))
            if data.count>limit { throw invalid("observation exceeds its byte limit") }
        }
    }
    private static func write(_ value: [String: Any], to url: URL) throws {
        let data = try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys])
        try data.write(to:url,options:.atomic)
        try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:url.path)
        let file = try FileHandle(forWritingTo:url); try file.synchronize(); try file.close()
    }
    private static func sha256(_ url: URL) throws -> String {
        let file = try FileHandle(forReadingFrom:url); defer { try? file.close() }
        var hash = SHA256()
        while let data = try file.read(upToCount:64*1024), !data.isEmpty { hash.update(data:data) }
        return hash.finalize().map { String(format:"%02x",$0) }.joined()
    }
    static func timestamp() -> String { ISO8601DateFormatter().string(from:Date()) }
    private static func invalid(_ text: String) -> NSError { NSError(domain:"VMIncidentCapture",code:1,userInfo:[NSLocalizedDescriptionKey:text]) }
}
