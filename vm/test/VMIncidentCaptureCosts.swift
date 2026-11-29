import Foundation
import Darwin

// Run the actual recorder with production defaults. CPU includes this process's
// synthetic console producer. This isolates collection cost; it is not total VM
// resource use or proof of real guest progress. Physical proof supplies those.
@main
struct VMIncidentCaptureCosts {
    static func usage() -> (Double, Int64) {
        var value = rusage()
        precondition(getrusage(RUSAGE_SELF, &value) == 0)
        let cpu = Double(value.ru_utime.tv_sec + value.ru_stime.tv_sec)
            + Double(value.ru_utime.tv_usec + value.ru_stime.tv_usec) / 1e6
        return (cpu, Int64(value.ru_maxrss))
    }
    static func main() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("incident-cost-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at:root) }
        let run = String(repeating:"1",count:32)
        let directory = root.appendingPathComponent("runs/\(run)")
        let status = root.appendingPathComponent("status")
        let probe = root.appendingPathComponent("config/incident-probe.json")
        for path in [directory,status,probe.deletingLastPathComponent()] {
            try FileManager.default.createDirectory(at:path,withIntermediateDirectories:true)
        }
        let context = directory.appendingPathComponent("boot.json")
        try JSONSerialization.data(withJSONObject:["instance_id":"cost-fixture","agent_id":"ag-11111111111111111111111111111111","run_id":run]).write(to:context)
        let limits = VMIncidentCapture.Limits()
        let capture = try VMIncidentCapture(context:context,console:directory.appendingPathComponent("console.log"),
            status:status,probe:probe,options:String(decoding:try JSONEncoder().encode(limits),as:UTF8.self))
        capture.start(); capture.started { ["loops":[]] }
        var rows = [[String:Any]]()
        func measure(_ label: String, _ work: () throws -> Void) rethrows {
            let start = ProcessInfo.processInfo.systemUptime, before = usage()
            try work()
            let after = usage()
            let files = FileManager.default.enumerator(at:root,includingPropertiesForKeys:[.fileSizeKey,.isRegularFileKey])!
            var bytes = 0
            for case let file as URL in files {
                if let info = try? file.resourceValues(forKeys:[.fileSizeKey,.isRegularFileKey]), info.isRegularFile == true { bytes += info.fileSize ?? 0 }
            }
            rows.append(["phase":label,"wall_seconds":ProcessInfo.processInfo.systemUptime-start,
                "process_cpu_seconds":after.0-before.0,"process_peak_rss_bytes":after.1,"retained_bytes":bytes,
                "observation":capture.snapshot()])
        }
        measure("idle_before_first_probe") { sleep(5) }
        let line = Data((String(repeating:"ordinary console context ",count:160)+"\n").utf8)
        try measure("paced_console_approximately_2MiB") {
            for _ in 0..<512 { try capture.pipe.fileHandleForWriting.write(contentsOf:line); usleep(1000) }
            sleep(1)
        }
        try measure("warning_then_approximately_16MiB_flood") {
            try capture.pipe.fileHandleForWriting.write(contentsOf:Data("pre-fault context\nWARNING: controlled cost fixture\n".utf8))
            for _ in 0..<4096 { try capture.pipe.fileHandleForWriting.write(contentsOf:line) }
            sleep(6)
        }
        let pending = capture.snapshot()["outstanding_probe"] as? [String:Any]
        precondition(pending?["id"] != nil, "default progress probe has not been observed")
        capture.finish()
        print(String(decoding:try JSONSerialization.data(withJSONObject:["defaults":try JSONSerialization.jsonObject(with:JSONEncoder().encode(limits)),
            "scope":"actual recorder plus synthetic producer in one process; no VZ or real guest response",
            "samples":rows],options:[.sortedKeys]),as:UTF8.self))
    }
}
