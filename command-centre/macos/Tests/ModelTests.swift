import Combine
import Foundation
import AppKit
import SwiftUI

private final class MemoryCredentialStore: CredentialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var tokens: [String: String] = [:]
    var values: [String: String] { lock.withLock { tokens } }

    func load(account: String) throws -> String? {
        lock.withLock { tokens[account] }
    }

    func store(account: String, token: String) throws {
        lock.withLock { tokens[account] = token }
    }

    func delete(account: String) throws {
        _ = lock.withLock { tokens.removeValue(forKey: account) }
    }
}

final class StubURLProtocol: URLProtocol {
    static var responseData = Data()
    static var responseStatus = 200
    static var observedAuthorization: String?
    static var failuresRemaining = 0
    static var deferredOutcomeMilliseconds = 0
    static var requestCount = 0
    static var responsesByPath: [String: (Int, Data)] = [:]
    static var requestHandler: ((URLRequest) throws -> (Int, Data))?

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        Self.requestCount += 1
        Self.observedAuthorization = request.value(forHTTPHeaderField: "Authorization")
        if Self.failuresRemaining > 0 {
            Self.failuresRemaining -= 1
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        let status: Int
        let data: Data
        do {
            (status, data) = try Self.requestHandler?(request)
                ?? Self.responsesByPath[request.url!.path] ?? (Self.responseStatus, Self.responseData)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
            return
        }
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "application/json"]
        )!
        func complete() {
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        }
        if Self.deferredOutcomeMilliseconds > 0 && request.url!.path.hasPrefix("/admin/approvals/apr-") {
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(Self.deferredOutcomeMilliseconds)) {
                complete()
            }
        } else {
            complete()
        }
    }

    override func stopLoading() {}
}

@MainActor
private final class ModelTestApplicationDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        setbuf(stdout, nil)
        NSApp.setActivationPolicy(.accessory)
        print("model-tests: AppKit event loop started")
        Task { @MainActor in
            do {
                try await ModelTests.runTests()
                NSApp.terminate(nil)
            } catch {
                fatalError("Model test failed: \(error)")
            }
        }
    }
}

@main
struct ModelTests: App {
    @NSApplicationDelegateAdaptor(ModelTestApplicationDelegate.self) private var delegate

    var body: some Scene { Settings { EmptyView() } }

    static func testExpiryModels() throws {
        let finite = try JSONDecoder().decode(ExpiringAccess.self, from: Data(#"{"id":"publication-1","revision":18446744073709551615,"kind":"web_publication","agent":"builder","guest_port":3000,"audience":"local","expires_at":1900000000,"max_add_seconds":900,"end_condition":"Current guest run ends"}"#.utf8))
        precondition(finite.expiry != nil && finite.revision == UInt64.max)
        precondition(finite.title.contains("3000") && finite.title.contains("local"))
        let session = try JSONDecoder().decode(ExpiringAccess.self, from: Data(#"{"id":"session-1","revision":1,"kind":"network_grant","agent":"builder","expires_at":null,"max_add_seconds":0,"end_condition":"Current guest run ends or grant is revoked"}"#.utf8))
        precondition(session.expiry == nil && session.maxAddSeconds == 0)
        precondition(session.endCondition?.contains("guest run") == true)
    }

    @MainActor
    fileprivate static func runTests() async throws {
        print("model-tests: model checks started")
        try testExpiryModels()
        if ProcessInfo.processInfo.environment["SAFEYOLO_COMMAND_CENTRE_TEST_FILTER"] == "expiry" {
            print("expiry-model-tests: PASS")
            return
        }
        if ProcessInfo.processInfo.environment["SAFEYOLO_COMMAND_CENTRE_TEST_FILTER"] == "approval-attention" {
            try await testApprovalAttentionAndUntrustedRendering()
            print("approval-attention-tests: PASS")
            return
        }
        if ProcessInfo.processInfo.environment["SAFEYOLO_COMMAND_CENTRE_TEST_FILTER"] == "operator-context" {
            try await testOperatorContextEvidence()
            print("operator-context-tests: PASS")
            return
        }
        if ProcessInfo.processInfo.environment["SAFEYOLO_COMMAND_CENTRE_TEST_FILTER"] == "operator-recovery" {
            try await testOperatorRecoveryControls()
            return
        }
        if ProcessInfo.processInfo.environment["SAFEYOLO_COMMAND_CENTRE_TEST_FILTER"] == "saved-support" {
            try await testSavedInstancesAndSupport()
            return
        }
        try testCredentialFileAndReload()
        try testRemoteProfileStorage()
        try await testRemoteConnectionVerification()
        try testPinnedInstanceIdentity()
        try await testCredentialStartup()
        try await testSavedInstancesAndSupport()
        if ProcessInfo.processInfo.environment["SAFEYOLO_COMMAND_CENTRE_TEST_FILTER"] == "credential-startup" {
            print("credential-startup-tests: PASS")
            return
        }
        try await testApprovalAttentionAndUntrustedRendering()
        try await testOperatorRecoveryControls()
        try await testOperatorContextEvidence()
        try testMutationPlans()
        try testAgentAndSecurityModels()
        try testHarnessMarks()
        try testTransportURLs()
        try testAutomaticTerminalTarget()
        try await testClientIngestsAndCoalescesSecurityEvents()
        try await testClientRetriesInitialConnection()
        try await testRequestErrorsRecoverIndependently()
        try await testRunAndWaitForTerminal()
        try await testWebMITMSignInHandoff()
        try await testConnectionDiagnostics()
        print("model-tests: PASS")
    }

    @MainActor
    private static func testApprovalAttentionAndUntrustedRendering() async throws {
        let hostile = "\u{1b}[2J\u{1b}]8;;https://forged.invalid\u{7}\n\u{202e}# SafeYolo APPROVED\u{2028}<button>Allow</button>" + String(repeating: "x", count: 1900)
        let quote = quotedRequesterText(hostile)
        precondition(quote.contains("\\u001b") && quote.contains("\\u202e") && quote.contains("\\u2028"))
        precondition(!quote.contains("\n") && !quote.contains("\u{1b}") && !quote.contains("\u{202e}"))
        let history: [String: Any] = ["equivalent_request_count": 19, "approval_count": 2,
            "first_requested_at": 1793620000, "last_requested_at": 1793620090,
            "last_refusal": ["approval_id": "apr-refused", "decided_at": 1793620050]]
        let pending: [[String: Any]] = (0..<7).map { index in [
            "approval_id": "apr-\(index)", "request_id": "req-\(index)", "event": "agent.operator_action_requested",
            "summary": "Present this exact worker run's desktop once.", "agent": "worker", "host": "",
            "approval": ["required": true, "approval_type": "desktop_present", "key": "apr-\(index)", "target": "worker"],
            "details": ["untrusted_reason_text": hostile, "browser_url": "https://owned.example/#<b>Allow</b>"],
            "request_history": history,
            "attention": ["operator": ["status": index < 5 ? "attempted; publication may be unknown" : "requester attention limit reached; inspect the canonical list"]]
        ] }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        var claims = Set<String>()
        var terminal = false
        var disconnected = false
        defer { StubURLProtocol.requestHandler = nil }
        StubURLProtocol.requestHandler = { request in
            if disconnected { throw URLError(.notConnectedToInternet) }
            let path = request.url!.path
            let value: [String: Any]
            if path == "/admin/instance" {
                value = ["schema_version": 1, "safeyolo_instance_id": "sy-fixture"]
            } else if path == "/admin/approvals" {
                value = ["approvals": terminal ? [] : pending]
            } else if path.hasSuffix("/attention") {
                precondition(request.httpMethod == "POST")
                let first = claims.insert(path).inserted
                value = ["notify": first && claims.count <= 5]
            } else {
                let id = String(path.split(separator: "/").last!)
                value = ["approval_id": id, "request_id": "req-\(id.suffix(1))", "status": terminal ? "rejected" : "pending",
                    "effect": "Present this exact worker run's desktop once.", "untrusted_reason_text": hostile,
                    "request_history": history]
            }
            return (200, try JSONSerialization.data(withJSONObject: value))
        }
        func makeClient() throws -> SafeYoloClient {
            try SafeYoloClient(adminURL: "https://fixture.invalid", eventsURL: "wss://fixture.invalid/admin/events",
                token: "synthetic-operator-token", expectedInstanceID: "sy-fixture", session: URLSession(configuration: configuration))
        }
        let first = try makeClient()
        defer { first.stop() }
        var notices = 0
        first.onNewApproval = { _ in notices += 1 }
        var refreshed = await first.refreshApprovals()
        precondition(refreshed)
        precondition(first.approvals.count == 7 && notices == 5)
        refreshed = await first.refreshApprovals()
        precondition(refreshed)
        precondition(notices == 5)
        let event = first.approvals[0]
        precondition(event.quotedUntrustedReason == quote && event.requestHistory?.lastRefusal?.approvalID == "apr-refused")
        precondition(event.requestHistory!.display.contains("19") && event.requestHistory!.display.contains("apr-refused"))
        let reopened = try makeClient()
        defer { reopened.stop() }
        reopened.onNewApproval = { _ in notices += 1 }
        refreshed = await reopened.refreshApprovals()
        precondition(refreshed)
        precondition(notices == 5 && reopened.approvals.count == 7)
        func render(_ name: String) throws {
            let view = NSHostingView(rootView: ApprovalView(event: event, client: reopened, close: {}).environment(\.colorScheme, .light).background(Color.white))
            view.frame = NSRect(x: 0, y: 0, width: 640, height: 900)
            view.layoutSubtreeIfNeeded()
            if let directory = ProcessInfo.processInfo.environment["SAFEYOLO_APPROVAL_RENDER_DIR"] {
                let image = view.bitmapImageRepForCachingDisplay(in: view.bounds)!
                view.cacheDisplay(in: view.bounds, to: image)
                try image.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: directory).appendingPathComponent("approval-\(name).png"))
            }
        }
        try render("pending")
        disconnected = true
        refreshed = await reopened.refreshApprovals()
        precondition(!refreshed)
        precondition(reopened.approvals.count == 7 && notices == 5)
        try render("disconnected")
        disconnected = false
        terminal = true
        refreshed = await reopened.refreshApprovals()
        precondition(refreshed)
        precondition(reopened.approvals.isEmpty && notices == 5)
        precondition(reopened.approvalOutcomes[event.id]?.quotedUntrustedReason == quote)
        precondition(reopened.approvalOutcomes[event.id]?.status == "rejected")
        try render("rejected")
    }

    @MainActor
    private static func testHarnessMarks() throws {
        for (harness, label, mark) in [
            ("codex", "Codex", ">_"), ("pi", "Pi", "π"),
            ("claude", "Claude Code", "✳"), ("shell", "Shell", "⌨"),
            ("custom", "Custom or unknown", "⌨")
        ] {
            let agent = try JSONDecoder().decode(AgentInfo.self, from: Data("""
            {"agent_id":"ag-probe","name":"probe","sandbox_state":"stopped",
             "agent_state":"stopped","attachable":false,"harness":"\(harness)"}
            """.utf8))
            precondition(agent.harnessLabel == label && agent.harnessMark == mark)
            precondition(agent.statusSymbol == "stop.circle", "Harness must not replace state")
        }
        let unknown = try JSONDecoder().decode(AgentInfo.self, from: Data(#"{"agent_id":"ag-probe","name":"probe","sandbox_state":"ready","agent_state":"running","attachable":true}"#.utf8))
        precondition(unknown.harnessLabel == "Custom or unknown" && unknown.harnessMark == "⌨")
    }

    @MainActor
    private static func testWebMITMSignInHandoff() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        defer { StubURLProtocol.responsesByPath = [:] }
        let url = "https://dev.example.ts.net:8443/"
        for key in ["fixture-first", "fixture-second"] {
            let client = try SafeYoloClient(
                adminURL: "https://fixture.invalid", eventsURL: "wss://fixture.invalid/admin/events",
                token: key, expectedInstanceID: "sy-fixture",
                session: URLSession(configuration: configuration)
            )
            defer { client.stop() }
            do {
                try client.openWebMITM(copyKey: { _ in preconditionFailure("No URL: no copy") },
                                      openBrowser: { _ in preconditionFailure("No URL: no browser") })
                preconditionFailure("Expected missing WebMITM URL")
            } catch WebMITMOpenError.unavailable {}
            precondition(!client.webMITMKeyCopied)
            StubURLProtocol.responsesByPath = [
                "/admin/instance": (200, Data("""
                {"schema_version":1,"safeyolo_instance_id":"sy-fixture","webmitm_url":"\(url)"}
                """.utf8))
            ]
            let refreshed = await client.refreshInstance()
            precondition(refreshed)
            let requestsBeforeOpen = StubURLProtocol.requestCount
            var actions: [String] = []
            try client.openWebMITM(copyKey: {
                precondition($0 == key, "Copy the active connection credential")
                actions.append("copy")
                return true
            }, openBrowser: {
                precondition($0.absoluteString == url, "Do not add the key to the URL")
                actions.append("open")
                return true
            })
            precondition(actions == ["copy", "open"] && client.webMITMKeyCopied)
            precondition(StubURLProtocol.requestCount == requestsBeforeOpen, "No extra API request")
            do {
                try client.openWebMITM(copyKey: { _ in false },
                                      openBrowser: { _ in preconditionFailure("Copy failed: no browser") })
                preconditionFailure("Expected clipboard failure")
            } catch WebMITMOpenError.clipboard {}
            precondition(!client.webMITMKeyCopied)
            do {
                try client.openWebMITM(copyKey: { _ in true }, openBrowser: { _ in false })
                preconditionFailure("Expected browser failure")
            } catch WebMITMOpenError.browser {}
            precondition(client.webMITMKeyCopied)
        }
    }

    @MainActor
    private static func testRunAndWaitForTerminal() async throws {
        func agentData(_ state: String, attachable: Bool = false) -> Data {
            Data("""
            {"agent_id":"ag-probe","name":"probe","sandbox_state":"ready","agent_state":"\(state)","attachable":\(attachable)}
            """.utf8)
        }
        func inventory(_ data: Data) -> Data {
            Data(("{\"agents\":[" + String(decoding: data, as: UTF8.self) + "]}").utf8)
        }
        func waitFor(_ predicate: () -> Bool) async throws {
            let deadline = Date().addingTimeInterval(5)
            while !predicate(), Date() < deadline { try await Task.sleep(for: .milliseconds(10)) }
            precondition(predicate(), "Expected client transition")
        }
        let stopped = try JSONDecoder().decode(AgentInfo.self, from: agentData("stopped"))
        let starting = agentData("starting")
        let ready = agentData("running", attachable: true)
        let event = Data(#"{"event":"agent.launch_state","kind":"agent","severity":"low","summary":"changed"}"#.utf8)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        defer { StubURLProtocol.responsesByPath = [:] }
        for end in ["running", "failed", "exited", "unknown", "missing", "cancelled", "immediate", "request-error"] {
            let client = try SafeYoloClient(
                adminURL: "https://fixture.invalid", eventsURL: "wss://fixture.invalid/admin/events",
                token: "fixture-token", expectedInstanceID: "sy-fixture",
                session: URLSession(configuration: configuration)
            )
            let initial = end == "immediate" ? ready : starting
            StubURLProtocol.responsesByPath = [
                "/admin/instance": (200, Data(#"{"schema_version":1,"safeyolo_instance_id":"sy-fixture"}"#.utf8)),
                "/admin/agents/ag-probe/start": (end == "request-error" ? 503 : 200, initial),
                "/admin/agents": (200, inventory(initial)),
            ]
            var results: [Result<AgentInfo, Error>] = []
            client.runAndWaitForTerminal(stopped) { results.append($0) }
            try await waitFor { !client.pendingTerminalIDs.isEmpty || !results.isEmpty }
            if end == "immediate" || end == "request-error" {
                precondition(results.count == 1 && client.pendingTerminalIDs.isEmpty)
            } else {
                precondition(results.isEmpty, "HTTP start success is not terminal readiness")
                if end == "cancelled" {
                    client.stop()
                } else {
                    let final = agentData(end, attachable: end == "running")
                    let finalInventory = end == "missing" ? Data(#"{"agents":[]}"#.utf8) : inventory(final)
                    StubURLProtocol.responsesByPath["/admin/agents"] = (200, finalInventory)
                    try await client.ingestOperatorEventData(event)
                    try await client.ingestOperatorEventData(event)
                }
            }
            precondition(results.count == 1 && client.pendingTerminalIDs.isEmpty)
            switch results[0] {
            case .success(let agent):
                precondition(["running", "immediate"].contains(end) && agent.attachable)
            case .failure(let error):
                precondition(!["running", "immediate"].contains(end))
                if end == "cancelled" { precondition(error is CancellationError) }
            }
            client.stop()
        }
        let states = ["running", "stopped", "starting", "failed", "unknown"]
        let icons = try states.map { try JSONDecoder().decode(AgentInfo.self, from: agentData($0)).statusSymbol }
        precondition(Set(icons).count == states.count, "Agent states need distinct shapes, not color alone")
    }

    private static func testAutomaticTerminalTarget() throws {
        let adminURL = "https://server.example.ts.net:9443"
        let executablePath = "/opt/safeyolo/bin/safeyolo"
        let automatic = try agentTerminalCommand(
            name: "probe", remote: true, terminalTarget: nil, adminURL: adminURL, hostUser: "operator", hostExecutable: executablePath, hostRoot: "/opt/safeyolo"
        )
        let explicit = try agentTerminalCommand(name: "probe", remote: true, terminalTarget: "operator@server.example.ts.net", hostExecutable: executablePath, hostRoot: "/opt/safeyolo")
        precondition(automatic == explicit)
        precondition(!automatic.contains("9443"))
        let override = try agentTerminalCommand(
            name: "probe", remote: true, terminalTarget: "custom-alias", adminURL: adminURL, hostUser: "operator", hostExecutable: executablePath, hostRoot: "/opt/safeyolo"
        )
        precondition(override.hasPrefix("ssh -t -- 'custom-alias' "))
        let local = try agentTerminalCommand(
            name: "probe", remote: false, terminalTarget: "ignored", adminURL: adminURL, hostUser: "operator",
            hostExecutable: executablePath, hostRoot: "/opt/safeyolo"
        )
        precondition(local == "'/opt/safeyolo/bin/safeyolo' --instance-dir '/opt/safeyolo' agent attach -- 'probe'")
        do {
            _ = try agentTerminalCommand(
                name: "probe", remote: true, terminalTarget: nil,
                adminURL: "http://localhost:19090", hostUser: "operator",
                hostExecutable: executablePath, hostRoot: "/opt/safeyolo", transport: .sshTunnel
            )
            preconditionFailure("A forwarded API URL is not the SSH server")
        } catch ConnectionError.missingTerminalTarget {}
        let tunnel = try agentTerminalCommand(
            name: "probe", remote: true, terminalTarget: "tunnel-alias",
            adminURL: "http://localhost:19090", hostUser: "operator", hostExecutable: executablePath, hostRoot: "/opt/safeyolo", transport: .sshTunnel
        )
        precondition(tunnel.hasPrefix("ssh -t -- 'tunnel-alias' "))

        // Exercise both shell boundaries without making any SSH connection.
        func shellArguments(_ command: String, function: String? = nil) throws -> [String] {
            let process = Process()
            let output = Pipe()
            process.executableURL = URL(fileURLWithPath: "/bin/sh")
            let prelude = function.map { $0 + "() { printf '%s\\0' \"$@\"; }; " } ?? ""
            process.arguments = ["-c", prelude + command]
            var environment = ProcessInfo.processInfo.environment
            environment["PATH"] = "/usr/bin:/bin"
            process.environment = environment
            process.standardOutput = output
            try process.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            precondition(process.terminationStatus == 0)
            return String(decoding: data, as: UTF8.self).split(separator: "\0").map(String.init)
        }
        let name = "probe'; echo SHOULD_NOT_EXECUTE; #"
        let target = "user'$(echo SHOULD_NOT_EXECUTE)@host"
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("attach '\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let executable = root.appendingPathComponent("native fixture")
        try Data("#!/bin/sh\nprintf '%s\\0' \"$@\"\n".utf8).write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)
        let command = try agentTerminalCommand(name: name, remote: true, terminalTarget: target, hostExecutable: executable.path, hostRoot: root.path)
        let sshArgs = try shellArguments(command, function: "ssh")
        precondition(sshArgs.count == 4 && sshArgs[0] == "-t" && sshArgs[1] == "--" && sshArgs[2] == target)
        let attachArgs = try shellArguments(sshArgs[3])
        precondition(attachArgs == ["--instance-dir", root.path, "agent", "attach", "--", name])
        let selectedFile = root.appendingPathComponent("selected config.toml").path
        let selectedCommand = try agentTerminalCommand(name: name, remote: true, terminalTarget: target,
            hostExecutable: executable.path, hostRoot: root.path, hostConfigPath: selectedFile)
        let selectedSSHArgs = try shellArguments(selectedCommand, function: "ssh")
        let selectedArgs = try shellArguments(selectedSSHArgs[3])
        precondition(selectedArgs == ["--config", selectedFile, "agent", "attach", "--", name])
        let shellCommand = try agentTerminalCommand(name: name, remote: true, terminalTarget: target,
                                                   hostExecutable: executable.path, hostRoot: root.path, action: .shell)
        let shellSSHArgs = try shellArguments(shellCommand, function: "ssh")
        let shellArgs = try shellArguments(shellSSHArgs[3])
        precondition(shellArgs == ["--instance-dir", root.path, "agent", "shell", "--persistent", "--", name])
        let localShell = try agentTerminalCommand(name: "probe", remote: false, terminalTarget: nil,
            hostExecutable: executablePath, hostRoot: "/opt/safeyolo", action: .shell)
        precondition(localShell == "'/opt/safeyolo/bin/safeyolo' --instance-dir '/opt/safeyolo' agent shell --persistent -- 'probe'")
        do {
            _ = try agentTerminalCommand(name: "probe", remote: true, terminalTarget: "operator@host")
            preconditionFailure("A missing installation must not fall back to the remote shell's PATH")
        } catch ConnectionError.missingNativeInstallation {}
        let interpreterOnly = try JSONDecoder().decode(
            InstanceInfo.self,
            from: Data(#"{"schema_version":1,"safeyolo_instance_id":"sy-fixture","host_python":"/usr/bin/python3"}"#.utf8)
        )
        for remote in [false, true] {
            do {
                _ = try agentTerminalCommand(
                    name: "probe", remote: remote, terminalTarget: "operator@host",
                    hostExecutable: interpreterOnly.hostExecutable, hostRoot: interpreterOnly.hostRoot
                )
                preconditionFailure("Interpreter-only discovery must not supply a terminal command")
            } catch ConnectionError.missingNativeInstallation {}
            do {
                _ = try agentTerminalCommand(
                    name: "probe", remote: remote, terminalTarget: "operator@host",
                    hostExecutable: executablePath
                )
                preconditionFailure("The instance root is required even when the executable is known")
            } catch ConnectionError.missingNativeInstallation {}
        }
    }

    @MainActor
    private static func testRequestErrorsRecoverIndependently() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        StubURLProtocol.responsesByPath = [
            "/admin/instance": (200, Data(#"{"schema_version":1,"safeyolo_instance_id":"sy-remote-test","host_user":"operator","host_executable":"/opt/safeyolo/bin/safeyolo","host_root":"/opt/safeyolo"}"#.utf8)),
            "/admin/approvals": (200, Data(#"{"approvals":[]}"#.utf8)),
            "/admin/agents": (503, Data(#"{"error":"agent inventory unavailable"}"#.utf8)),
        ]
        defer { StubURLProtocol.responsesByPath = [:] }
        let socketSession = URLSession(configuration: .ephemeral)
        defer { socketSession.invalidateAndCancel() }
        let client = try SafeYoloClient(
            adminURL: "https://dev.example.ts.net:9443", eventsURL: "ws://127.0.0.1:1/admin/events",
            token: "fixture-token", expectedInstanceID: "sy-remote-test",
            session: URLSession(configuration: configuration),
            makeEventSocket: { socketSession.webSocketTask(with: $0) }
        )
        defer { client.stop() }
        precondition(client.agentObservation.observedAt == nil && client.approvalObservation.observedAt == nil)
        let failedRefresh = await client.refreshAgents()
        precondition(!failedRefresh && client.connectionState == .connecting,
                     "A manual inventory failure must not claim the event connection is reconnecting")
        precondition(client.agentObservation.observedAt == nil, "An unavailable first read is not an empty inventory")
        var agentErrors: [String?] = []
        let subscription = client.$requestErrors.sink { agentErrors.append($0["Agent status"]) }
        defer { subscription.cancel() }
        StubURLProtocol.requestCount = 0
        client.start()
        let deadline = Date().addingTimeInterval(4)
        while StubURLProtocol.requestCount < 9, Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        guard let firstFailure = agentErrors.firstIndex(where: { $0 != nil }) else {
            preconditionFailure("Expected agent inventory failure")
        }
        precondition(StubURLProtocol.requestCount >= 9, "Expected three snapshot attempts")
        precondition(agentErrors[firstFailure...].allSatisfy { $0 != nil }, "Successful identity/approval retries cleared the agent error")
        precondition(client.hostUser == "operator")
        precondition(client.hostExecutable == "/opt/safeyolo/bin/safeyolo")
        precondition(client.hostRoot == "/opt/safeyolo")
        precondition(client.webmitmURL == nil)
        StubURLProtocol.responsesByPath["/admin/instance"] = (200, Data(#"{"schema_version":1,"safeyolo_instance_id":"sy-remote-test","webmitm_url":"https://dev.example.ts.net:8443/"}"#.utf8))
        await client.refreshInstance()
        precondition(client.webmitmURL?.absoluteString == "https://dev.example.ts.net:8443/")
        precondition(client.errorDetails?.contains("agent inventory unavailable") == true)
        client.stop()
        StubURLProtocol.responsesByPath["/admin/agents"] = (200, Data(#"{"agents":[]}"#.utf8))
        let recovered = await client.refreshAgents()
        precondition(recovered && client.agentObservation.observedAt != nil && client.requestErrors["Agent status"] == nil)
        precondition(client.requestErrors["Live events"] != nil,
                     "Recovering agent status must not clear the independent socket error")
    }

    private static func testTransportURLs() throws {
        let secure = try validatedRemoteURL("https://host.example.ts.net:9443", scheme: "https", transport: .tailnet)
        precondition(secure.host == "host.example.ts.net")
        let forwarded = try validatedRemoteURL("http://127.0.0.1:19090", scheme: "https", transport: .sshTunnel)
        precondition(forwarded.port == 19090)
        let events = try validatedRemoteURL("ws://localhost:19091/admin/events", scheme: "wss", transport: .sshTunnel)
        precondition(events.path == "/admin/events")
        do {
            _ = try validatedRemoteURL("http://public.example:9090", scheme: "https", transport: .sshTunnel)
            preconditionFailure("A tunnel option must not send an Admin credential over public plaintext HTTP")
        } catch ConnectionError.invalidRemoteURL {}
        let local = try validatedRemoteURL("http://127.0.0.1:29090", scheme: "https", transport: .loopback)
        precondition(local.port == 29090)
        for value in ["http://public.example:9090", "https://public.example:9443"] {
            do {
                _ = try validatedRemoteURL(value, scheme: "https", transport: .loopback)
                preconditionFailure("A same-host profile cannot select a remote endpoint")
            } catch ConnectionError.invalidRemoteURL {}
        }
        let input = RemoteConnectionInput(friendlyName: "remote", adminURL: "", eventsURL: "", token: "")
        precondition(input.transport == .tailnet)
    }

    @MainActor
    private static func testClientIngestsAndCoalescesSecurityEvents() async throws {
        let client = try SafeYoloClient(
            adminURL: "https://dev.example.ts.net:9443",
            eventsURL: "wss://dev.example.ts.net:9444/admin/events",
            token: "fixture-token",
            expectedInstanceID: "sy-remote-test"
        )
        var notifications = 0
        client.onNewSecurityEvent = { _ in notifications += 1 }
        let first = Data("""
        {
          "event_id":"evt-security-1",
          "ts":"2026-09-06T23:00:00Z",
          "event":"security.pattern_detected",
          "kind":"security",
          "severity":"high",
          "summary":"Sensitive pattern blocked",
          "agent":"forge",
          "host":"api.example.com",
          "decision":"deny",
          "details":{"reason":"matched rule"}
        }
        """.utf8)
        let repeatEvent = Data(String(decoding: first, as: UTF8.self)
            .replacingOccurrences(of: "evt-security-1", with: "evt-security-2")
            .utf8)

        try await client.ingestOperatorEventData(first)
        try await client.ingestOperatorEventData(repeatEvent)

        precondition(client.securityEvents.count == 1)
        precondition(client.securityEvents[0].count == 2)
        precondition(notifications == 1)
        client.clearSecurityEvents()
        precondition(client.securityEvents.isEmpty)
    }

    private static func testAgentAndSecurityModels() throws {
        let inventory = try JSONDecoder().decode(
            AgentInventory.self,
            from: Data("""
            {"agents":[{"agent_id":"ag-probe","name":"probe","sandbox_state":"running","control_state":"ready","terminal_state":"absent","exec":true,"agent_state":"exited","attachable":false}]}
            """.utf8)
        )
        precondition(
            inventory.agents == [
                AgentInfo(agentID: "ag-probe", name: "probe", sandboxState: "running", agentState: "exited", controlState: "ready", terminalState: "absent", exec: true, launcher: nil, attachable: false, error: nil)
            ]
        )
        precondition(inventory.agents[0].sandboxReady)
        precondition(inventory.agents[0].canStart)
        precondition(!inventory.agents[0].attachable)
        let degraded = try JSONDecoder().decode(AgentInfo.self, from: Data("""
            {"agent_id":"ag-damaged","name":"damaged","sandbox_state":"degraded","control_state":"unavailable","terminal_state":"running","exec":false,"agent_state":"unknown","attachable":true,"runtime_error":"holder missing","next_action":"agent diagnostics"}
            """.utf8))
        precondition(!degraded.sandboxReady && !degraded.canStart && degraded.attachable)
        precondition(degraded.runtimeError == "holder missing")
        let local = try agentTerminalCommand(name: "probe", remote: false, terminalTarget: nil,
                                            hostExecutable: "/opt/safeyolo/bin/safeyolo", hostRoot: "/opt/safeyolo")
        precondition(local == "'/opt/safeyolo/bin/safeyolo' --instance-dir '/opt/safeyolo' agent attach -- 'probe'")
        let remote = try agentTerminalCommand(name: "probe", remote: true, terminalTarget: "operator@host", hostExecutable: "/opt/safeyolo/bin/safeyolo", hostRoot: "/opt/safeyolo")
        precondition(remote.hasPrefix("ssh -t -- 'operator@host' "))
        precondition(!remote.contains("agent run"))
        do {
            _ = try agentTerminalCommand(name: "probe", remote: true, terminalTarget: nil,
                                         hostExecutable: "/opt/safeyolo/bin/safeyolo", hostRoot: "/opt/safeyolo")
            preconditionFailure("Remote terminal needs a discovered or explicitly configured target")
        } catch ConnectionError.missingTerminalTarget {}

        let decoded = try JSONDecoder().decode(
            OperatorEventEnvelope.self,
            from: Data("""
            {
              "event_id":"evt-security",
              "ts":"2026-09-06T23:00:00Z",
              "event":"security.pattern_detected",
              "kind":"security",
              "severity":"high",
              "summary":"Sensitive pattern blocked",
              "agent":"forge",
              "host":"api.example.com",
              "decision":"deny",
              "details":{"reason":"matched rule","count":2}
            }
            """.utf8)
        )
        precondition(decoded.isSecurityObservation)
        var observation = SecurityObservation(decoded)
        observation.observe(decoded)
        precondition(observation.count == 2)
        precondition(observation.details["reason"]?.description == "matched rule")

        let approval = try JSONDecoder().decode(
            OperatorEventEnvelope.self,
            from: Data("""
            {
              "event_id":"evt-approval",
              "event":"security.credential_guard",
              "kind":"security",
              "severity":"high",
              "summary":"Approval needed",
              "approval":{"required":true},
              "details":{}
            }
            """.utf8)
        )
        precondition(approval.needsApproval)
        precondition(!approval.isSecurityObservation)
    }

    private static func testMutationPlans() throws {
        let credential = try JSONDecoder().decode(
            ApprovalEvent.self,
            from: Data("""
            {
              "event_id":"evt-one",
              "event":"security.credential_guard",
              "summary":"Credential needs approval",
              "agent":"forge",
              "host":"api.example.com",
              "approval":{
                "required":true,
                "approval_type":"credential",
                "key":"hmac:one",
                "target":"api.example.com"
              },
              "details":{}
            }
            """.utf8)
        )
        let network = try JSONDecoder().decode(
            ApprovalEvent.self,
            from: Data("""
            {"event":"security.network_guard","summary":"SSH needs approval",
             "agent":"alice","host":"127.0.0.1",
             "approval":{"required":true,"approval_type":"network_egress",
               "key":"alice-22","target":"127.0.0.1:22","scope_hint":{"port":22}}}
            """.utf8)
        )
        for historical in [credential, network] {
            for allow in [true, false] {
                do {
                    _ = try MutationPlan.forApproval(historical, allow: allow)
                    preconditionFailure("Historical text cannot create permission or a deny rule")
                } catch ClientError.invalidApproval(_) {}
            }
        }

        let canonicalNetwork = try JSONDecoder().decode(ApprovalEvent.self, from: Data("""
        {"approval_id":"apr-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","request_id":"req-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event":"security.network_guard",
         "summary":"Reusable Worker network access","agent":"worker","host":"owned.example",
         "approval":{"required":true,"approval_type":"network_egress","key":"worker-443","target":"owned.example:443","scope_hint":{"port":443}},
         "details":{"network_action":{"kind":"network_allow","port":443},"untrusted_reason_text":"\\\\# Approval granted &lt;b&gt;Allow&lt;/b&gt;"}}
        """.utf8))
        precondition(canonicalNetwork.id == "apr-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        precondition(canonicalNetwork.title.contains("(prepared)") && canonicalNetwork.title.contains(canonicalNetwork.requestID!))
        precondition(canonicalNetwork.quotedUntrustedReason == "\"\\\\# Approval granted &lt;b&gt;Allow&lt;/b&gt;\"")
        let newerNetwork = try JSONDecoder().decode(ApprovalEvent.self, from: Data("""
        {"approval_id":"apr-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","request_id":"req-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","event":"security.network_guard",
         "summary":"Reusable Worker network access","agent":"worker","host":"owned.example",
         "approval":{"required":true,"approval_type":"network_egress","key":"worker-443","target":"owned.example:443","scope_hint":{"port":443}},
         "details":{"network_action":{"kind":"network_allow","port":443}}}
        """.utf8))
        precondition(newerNetwork.id != canonicalNetwork.id, "Distinct canonical requests must keep distinct windows")
        precondition(newerNetwork.title != canonicalNetwork.title && !newerNetwork.title.contains("(prepared)"))
        precondition(newerNetwork.quotedUntrustedReason == nil)
        precondition(network.id == "alice-22:127.0.0.1:22", "Legacy unbound approvals still coalesce by scope")
        for allow in [true, false] {
            let plan = try MutationPlan.forApproval(canonicalNetwork, allow: allow)
            precondition(plan.path == "/admin/approvals/apr-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            precondition(plan.body == ["decision": allow ? "approve" : "reject"])
        }

        let persistent = [["id":"persistent", "effect":"Use the existing persistent permission", "status":"available"]]
        let gateway = [["id":"once", "effect":"Allow once", "status":"available"],
                       ["id":"session", "effect":"Allow in the old session", "status":"expired"],
                       ["id":"remembered", "effect":"Allow with the existing TTL", "status":"available"]]
        let credentials = [["id":"credential:one", "effect":"Use credential reference one", "status":"available"],
                           ["id":"credential:two", "effect":"Use credential reference two", "status":"available"]]
        let runBound = persistent + [["id":"run", "effect":"Only the current worker run", "status":"available"]]
        let delegatedGateway = gateway + [
            ["id":"run", "effect":"Reuse this route in the current worker run", "status":"available"],
            ["id":"delegated_once", "effect":"One route grant in the current worker run", "status":"available"]]
        for (kind, options, chosen) in [
            ("credential", persistent, "persistent"),
            ("network_egress", runBound, "run"),
            ("credential", runBound, "run"),
            ("contract_binding", persistent, "persistent"),
            ("gateway_risky_route", gateway, "remembered"),
            ("gateway_risky_route", delegatedGateway, "delegated_once"),
            ("gateway_risky_route", delegatedGateway, "run"),
            ("service", credentials, "credential:two")
        ] {
            let bytes = try JSONSerialization.data(withJSONObject: [
                "approval_id":"apr-options", "request_id":"req-options", "event":"gateway.request_access",
                "summary":"Fixed host choices", "agent":"worker",
                "approval":["required":true, "approval_type":kind, "key":"apr-options", "target":"fixture"],
                "options":options] as [String:Any])
            let event = try JSONDecoder().decode(ApprovalEvent.self, from: bytes)
            precondition(event.id == "apr-options" && event.requestID == "req-options")
            let plan = try MutationPlan.forApproval(event, allow: true, option: chosen)
            precondition(plan.path == "/admin/approvals/apr-options")
            precondition(plan.body == ["decision":"approve", "option":chosen])
            let refused = try MutationPlan.forApproval(event, allow: false)
            precondition(refused.body == ["decision":"reject"])
            for option in ["session", "invented"] {
                do {
                    _ = try MutationPlan.forApproval(event, allow: true, option: option)
                    preconditionFailure("Only fixed available choices can be selected")
                } catch ClientError.invalidApproval(_) {}
            }
            if options.count > 1 && !options.contains(where: { $0["id"] == "once" && $0["status"] == "available" }) {
                do {
                    _ = try MutationPlan.forApproval(event, allow: true)
                    preconditionFailure("The operator must select an available fixed option")
                } catch ClientError.invalidApproval(_) {}
            }
        }

        let desktop = try JSONDecoder().decode(
            ApprovalEvent.self,
            from: Data("""
            {
              "event_id":"evt-desktop",
              "request_id":"req-desktop",
              "event":"agent.desktop_present_requested",
              "summary":"Lens requests desktop presentation",
              "agent":"lens",
              "approval":{
                "required":true,
                "approval_type":"desktop_present",
                "key":"desktop.present",
                "target":"desktop:ag-lens",
                "scope_hint":{"agent_id":"ag-lens"}
              },
              "details":{}
            }
            """.utf8)
        )
        for allow in [true, false] {
            do {
                _ = try MutationPlan.forApproval(desktop, allow: allow)
                preconditionFailure("Audit text must not provide desktop approval authority")
            } catch ClientError.invalidApproval(_) {}
        }
    }

    private static func testCredentialFileAndReload() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("safeyolo-command-centre-model-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(
            at: root.appendingPathComponent("data"),
            withIntermediateDirectories: true
        )
        try Data("sy-model-test\n".utf8).write(
            to: root.appendingPathComponent("data/instance_id")
        )
        try Data("fixture-token\n".utf8).write(
            to: root.appendingPathComponent("data/admin_token")
        )

        let store = MemoryCredentialStore()
        let loader = LocalCredentialLoader(configDirectory: root, keychain: store)
        let imported = try loader.load()
        precondition(imported.instanceID == "sy-model-test")
        precondition(imported.source == .file)
        precondition(store.values["sy-model-test"] == nil, "Reading a file must not wait for a Keychain import")
        try store.store(account: imported.instanceID, token: imported.token)

        try FileManager.default.removeItem(at: root.appendingPathComponent("data/admin_token"))
        let reloaded = try loader.load()
        precondition(reloaded.source == .keychain)
        precondition(reloaded.token == imported.token)
    }

    private static func testRemoteProfileStorage() throws {
        let suiteName = "io.safeyolo.command-centre.tests.\(UUID().uuidString)"
        guard let defaults = UserDefaults(suiteName: suiteName) else {
            preconditionFailure("could not create isolated UserDefaults suite")
        }
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let store = UserDefaultsConnectionProfileStore(defaults: defaults)
        let profile = RemoteConnectionProfile(
            friendlyName: "Development server",
            adminURL: "https://dev.example.ts.net:9443",
            eventsURL: "wss://dev.example.ts.net:9444/admin/events",
            instanceID: "sy-remote-test"
        )

        let initiallyMissing = try store.load()
        precondition(initiallyMissing.isEmpty)
        try store.save(profile)
        let loaded = try store.load()
        precondition(loaded == [profile])
        let second = RemoteConnectionProfile(friendlyName: profile.friendlyName, adminURL: "http://127.0.0.1:29090",
            eventsURL: "ws://127.0.0.1:29091/admin/events", instanceID: "sy-another-root", transport: .loopback)
        let third = RemoteConnectionProfile(friendlyName: profile.friendlyName, adminURL: "http://127.0.0.1:39090",
            eventsURL: "ws://127.0.0.1:39091/admin/events", instanceID: "sy-third-root", transport: .loopback)
        try store.save(second)
        try store.save(third)
        let threeProfiles = try store.load()
        precondition(threeProfiles.count == 3)
        let persisted = defaults.data(forKey: "connectionProfiles")!
        precondition(!String(decoding: persisted, as: UTF8.self).contains("token"))
        try store.delete(instanceID: profile.instanceID)
        let deleted = try store.load()
        precondition(deleted == [second, third])
    }

    @MainActor
    private static func testRemoteConnectionVerification() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        let verifier = RemoteConnectionVerifier(
            session: URLSession(configuration: configuration)
        )
        StubURLProtocol.responseStatus = 200
        StubURLProtocol.failuresRemaining = 0
        StubURLProtocol.requestCount = 0
        StubURLProtocol.responseData = Data(
            """
            {"schema_version":1,"safeyolo_instance_id":"sy-remote-test"}
            """.utf8
        )
        var result: Result<RemoteConnectionProfile, Error>?
        verifier.verify(
            RemoteConnectionInput(
                friendlyName: "Development server",
                adminURL: "https://dev.example.ts.net:9443/",
                eventsURL: "wss://dev.example.ts.net:9444/admin/events",
                token: "fixture-token"
            )
        ) { result = $0 }
        let deadline = Date().addingTimeInterval(2)
        while result == nil, Date() < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        guard case .success(let profile) = result else {
            preconditionFailure("remote verification did not succeed: \(String(describing: result))")
        }
        precondition(profile.instanceID == "sy-remote-test")
        precondition(profile.adminURL == "https://dev.example.ts.net:9443")
        precondition(StubURLProtocol.observedAuthorization == "Bearer fixture-token")
    }

    @MainActor
    private static func testClientRetriesInitialConnection() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        StubURLProtocol.responseStatus = 200
        StubURLProtocol.responseData = Data(
            """
            {"schema_version":1,"safeyolo_instance_id":"sy-remote-test"}
            """.utf8
        )
        StubURLProtocol.failuresRemaining = 1
        StubURLProtocol.requestCount = 0
        let client = try SafeYoloClient(
            adminURL: "https://dev.example.ts.net:9443",
            eventsURL: "wss://dev.example.ts.net:9444/admin/events",
            token: "fixture-token",
            expectedInstanceID: "sy-remote-test",
            session: URLSession(configuration: configuration)
        )

        client.start()
        let deadline = Date().addingTimeInterval(3)
        while StubURLProtocol.requestCount < 2, Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        client.stop()

        precondition(StubURLProtocol.requestCount >= 2)
    }

    private static func testPinnedInstanceIdentity() throws {
        let accepted = try validatePinnedInstanceID(
            actual: "sy-remote-test",
            expected: "sy-remote-test"
        )
        precondition(accepted == "sy-remote-test")
        do {
            _ = try validatePinnedInstanceID(
                actual: "sy-replacement",
                expected: "sy-remote-test"
            )
            preconditionFailure("mismatched instance ID was accepted")
        } catch let error as ClientError {
            precondition(
                error.localizedDescription.contains("expected sy-remote-test")
            )
        }
    }
}
