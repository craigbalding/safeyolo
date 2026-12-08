import Foundation
import Darwin

@main
struct VMIncidentCaptureTests {
    static func wait(_ reason: String, _ predicate: () throws -> Bool) throws {
        let deadline = ProcessInfo.processInfo.systemUptime + 8
        while try !predicate() {
            precondition(ProcessInfo.processInfo.systemUptime < deadline, reason)
            usleep(10000)
        }
    }
    static func json(_ path: URL) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with:Data(contentsOf:path)) as! [String:Any]
    }
    static func manifests(_ root: URL) throws -> [[String:Any]] {
        let path = root.appendingPathComponent("incidents")
        return try FileManager.default.contentsOfDirectory(at:path,includingPropertiesForKeys:nil)
            .filter { $0.lastPathComponent.count == 32 }
            .compactMap { try? json($0.appendingPathComponent("incident.json")) }
    }
    static func capture(_ root: URL, run: String, count: Int = 8) throws -> VMIncidentCapture {
        let directory = root.appendingPathComponent("runs/\(run)")
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:true)
        for name in ["status","config"] { try FileManager.default.createDirectory(at:root.appendingPathComponent(name),withIntermediateDirectories:true) }
        let context = directory.appendingPathComponent("boot.json")
        try JSONSerialization.data(withJSONObject:["instance_id":"test-instance","agent_id":"ag-11111111111111111111111111111111","agent":"test","run_id":run,"boot_artifacts_sha256":["kernel":"captured-before-replacement"]]).write(to:context)
        var limits = VMIncidentCapture.Limits()
        limits.context_bytes = 4096; limits.incident_bytes = 8192
        limits.capture_seconds = 1; limits.probe_seconds = 1; limits.progress_timeout_seconds = 2
        limits.retain_count = count
        let options = String(decoding:try JSONEncoder().encode(limits),as:UTF8.self)
        return try VMIncidentCapture(context:context,console:directory.appendingPathComponent("console.log"),status:root.appendingPathComponent("status"),probe:root.appendingPathComponent("config/incident-probe.json"),options:options)
    }
    static func main() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("safeyolo-incidents-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at:root,withIntermediateDirectories:true)
        defer { try? FileManager.default.removeItem(at:root) }
        let first = try capture(root,run:String(repeating:"1",count:32))
        first.start()
        let output = first.pipe.fileHandleForWriting
        // The initiating warning and its preceding context must survive a
        // flood delivered in the same serial read, and later rolling rotation.
        try output.write(contentsOf:Data(("preceding context\nWARNING: first fault\n"+String(repeating:"rcu_preempt detected stalls\n",count:3000)).utf8))
        try wait("first incidents reach their capture deadlines") { let values = try manifests(root); return values.count == 2 && values.allSatisfy { $0["phase"] as? String == "retained" } }
        let initial = try manifests(root).first { $0["preceding_incident_id"] is NSNull }!
        let initialID = initial["incident_id"] as! String
        let preserved = root.appendingPathComponent("incidents/\(initialID)/incident-console.log")
        let bytes = try Data(contentsOf:preserved)
        precondition(bytes.count <= 8192)
        precondition(String(decoding:bytes,as:UTF8.self).contains("preceding context\nWARNING: first fault"))
        // A later explicit fault must not overwrite the immutable warning
        // artifact already selected by a diagnostic snapshot.
        try output.write(contentsOf:Data("Oops: later explicit kernel fault\nregisters and stack\n".utf8))
        try wait("a stronger observation has separately retained evidence") { try manifests(root).count == 3 && manifests(root).contains { $0["classification"] as? String == "kernel_fault" && $0["phase"] as? String == "retained" } }
        let afterEscalation = try Data(contentsOf:preserved)
        precondition(afterEscalation == bytes)
        first.finish()
        let second = try capture(root,run:String(repeating:"2",count:32))
        second.start(); second.started { ["loops":[]] }
        let request = root.appendingPathComponent("config/incident-probe.json")
        try wait("host submits its one progress probe") { FileManager.default.fileExists(atPath:request.path) }
        let probe = try json(request)["probe_id"] as! String
        try wait("unresolved probe yields honest inferred loss of progress") { try manifests(root).contains { $0["classification"] as? String == "inferred_loss_of_progress" } }
        usleep(2500000)
        let stillPending = try json(request)["probe_id"] as? String
        precondition(stillPending == probe, "a host timeout must not submit another guest command")
        second.finish()
        let afterRestart = try Data(contentsOf:preserved)
        precondition(afterRestart == bytes, "a subsequent run must not truncate previous incident evidence")
        let third = try capture(root,run:String(repeating:"3",count:32),count:1)
        third.start(); third.finish()
        let remaining = try manifests(root)
        precondition(remaining.count <= 1)
        precondition(FileManager.default.fileExists(atPath:root.appendingPathComponent("incidents/last-expiry.json").path))
        let transport = try capture(root,run:String(repeating:"4",count:32))
        let listener = root.appendingPathComponent("listener")
        try Data().write(to:listener)
        try? FileManager.default.removeItem(at:request)
        transport.start(); transport.started { ["loops":[],"shell_listener_path_present":FileManager.default.fileExists(atPath:listener.path)] }
        try wait("transport run submits its progress probe") { FileManager.default.fileExists(atPath:request.path) }
        let response = try json(request).merging(["lookup_completed":true]) { _,new in new }
        try JSONSerialization.data(withJSONObject:response).write(to:root.appendingPathComponent("status/incident-progress.json"),options:.atomic)
        try wait("a correlated response establishes guest progress") { transport.snapshot()["guest_progress"] as? [String:Any] != nil && (transport.snapshot()["guest_progress"] as? [String:Any])?["age_seconds"] != nil }
        try FileManager.default.removeItem(at:listener)
        try wait("a missing listener with fresh progress is transport-only") { try manifests(root).contains { $0["run_id"] as? String == String(repeating:"4",count:32) && $0["classification"] as? String == "transport_only_failure" } }
        transport.finish()
        try distinctLaterObservations(root.appendingPathComponent("distinct"))
        print("PASS first fault/flood, immutable distinct reports, single unresolved progress probe, subsequent run, bounded retention and transport-only listener failure")
    }

    static func distinctLaterObservations(_ root: URL) throws {
        let run = String(repeating: "5", count: 32)
        let recorder = try capture(root, run: run)
        let ring = root.appendingPathComponent("status/incident-kernel.json")
        try JSONSerialization.data(withJSONObject: ["run_id": run, "records": [["sequence": 1, "display": "4,1,1000,-;ordinary boot output\n"]]]).write(to: ring, options: .atomic)
        recorder.start()
        defer { recorder.finish() }
        let output = recorder.pipe.fileHandleForWriting
        try output.write(contentsOf: Data("[ 1.000] WARNING: first driver failure\n".utf8))
        try wait("first warning is retained") { try manifests(root).first?["phase"] as? String == "retained" }
        let first = try manifests(root).first!
        let firstDirectory = root.appendingPathComponent("incidents/\(first["incident_id"] as! String)")
        let firstManifest = try Data(contentsOf: firstDirectory.appendingPathComponent("incident.json"))
        let firstConsole = try Data(contentsOf: firstDirectory.appendingPathComponent("incident-console.log"))
        // A repeat with a later serial timestamp is coalesced; a distinct
        // filesystem error of the same class must create retained evidence.
        try output.write(contentsOf: Data("[ 2.000] WARNING: first driver failure\nEXT4-fs error: unrelated filesystem failure\n".utf8))
        try wait("later equal-ranked error is retained separately") { try manifests(root).count == 2 && manifests(root).allSatisfy { $0["phase"] as? String == "retained" } }
        let later = try manifests(root).first { $0["incident_id"] as? String != first["incident_id"] as? String }!
        let laterConsole = try Data(contentsOf: root.appendingPathComponent("incidents/\(later["incident_id"] as! String)/incident-console.log"))
        precondition(String(decoding: laterConsole, as: UTF8.self).contains("EXT4-fs error: unrelated filesystem failure"))
        // A delayed ring observation of the earlier serial warning is still
        // a repeat even though another warning has since been retained.
        try JSONSerialization.data(withJSONObject: ["run_id": run, "records": [["sequence": 2, "display": "4,2,2000,-;WARNING: first driver failure\n"]]]).write(to: ring, options: .atomic)
        recorder.started { ["loops": []] }
        try wait("later lower-ranked progress failure is retained separately") { try manifests(root).count == 3 && manifests(root).contains { $0["classification"] as? String == "inferred_loss_of_progress" && $0["phase"] as? String == "retained" } }
        usleep(1250000)
        let finalCount = try manifests(root).count
        let finalManifest = try Data(contentsOf: firstDirectory.appendingPathComponent("incident.json"))
        let finalConsole = try Data(contentsOf: firstDirectory.appendingPathComponent("incident-console.log"))
        precondition(finalCount == 3, "an unresolved probe must not create repeated incidents")
        precondition(finalManifest == firstManifest)
        precondition(finalConsole == firstConsole)
    }
}
