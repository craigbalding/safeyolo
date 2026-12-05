import Combine
import Foundation
import AppKit
import SwiftUI

private final class StubEventSocket: EventSocket {
    var response: URLResponse?
    var closeCode = URLSessionWebSocketTask.CloseCode.invalid
    var openError: Error?
    var receiveError: Error?
    var cancelled = false
    var receiving = false
    var onResume: (() -> Void)?
    var messages: [URLSessionWebSocketTask.Message] = []

    func open() async throws {
        onResume?()
        if let openError { throw openError }
    }
    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) { cancelled = true }
    func receive() async throws -> URLSessionWebSocketTask.Message {
        receiving = true
        while !cancelled {
            if let receiveError { throw receiveError }
            if !messages.isEmpty { return messages.removeFirst() }
            try await Task.sleep(for: .milliseconds(5))
        }
        throw CancellationError()
    }
}

@MainActor
private final class RetryGate {
    var waits = 0
    private var continuation: CheckedContinuation<Void, Error>?

    func pause() async throws {
        waits += 1
        try await withCheckedThrowingContinuation { continuation = $0 }
    }

    func release() {
        let next = continuation
        continuation = nil
        next?.resume()
    }
}

extension ModelTests {
    @MainActor
    static func testConnectionDiagnostics() async throws {
        try testDiagnosticRedaction()
        try await testMultiplePendingApprovals()
        try await testApprovalInSubscriptionGapAndReconnect()
        try await testFailedHandshakeSnapshotRetriesPendingApproval()
        try await testAgentInventoryFailureDoesNotBlockApprovals()
        try await testCanonicalNetworkResolution()
        try await testCanonicalDesktopActionResolution()
        try await testGatewayOptionAndExpiredOutcome()
        try await testSelectedApprovalEffect()
        try await testPreparedNetworkRequestsAndOpenWindows()
        try await testNetworkResolutionLostReplyAndReconnect()
        try await testDisabledEventsAndRecovery()
        try await testSocketFailurePacingAndRecovery()
        try await testRealSocketRefusalPacing()
        try await testRemoteDisabledGuidance()
        print("connection-tests: PASS approvals, disabled, legacy, retry pacing, stable snapshots, recovery, cancellation, redaction")
    }

    @MainActor
    static func testOperatorRecoveryControls() async throws {
        try await measureTrackedOutcomes()
        try await testOperatorStateRecovery()
        try await testAttachedApprovalClearsDuringAuditOutage()
        try await testMultiplePendingApprovals()
        try await testApprovalInSubscriptionGapAndReconnect()
        try await testFailedHandshakeSnapshotRetriesPendingApproval()
        try await testAgentInventoryFailureDoesNotBlockApprovals()
        print("operator-recovery-tests: PASS current pending, suppression, stale reads, attach/reconnect, idle network")
    }

    @MainActor
    private static func measureTrackedOutcomes() async throws {
        for count in [1, 16, 64] {
            snapshot()
            let keys = (0..<count).map { String($0) }
            StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(keys))
            let client = try SafeYoloClient(adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
                token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession())
            var claims = 0
            client.onNewApproval = { _ in claims += 1 }
            let seeded = await client.refreshApprovals()
            precondition(seeded && claims == count)
            StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals([]))
            let fail = "/admin/approvals/apr-0"
            let healthy = StubURLProtocol.responsesByPath[fail]!
            StubURLProtocol.responsesByPath[fail] = (503, Data())
            let unavailable = await client.refreshApprovals()
            precondition(unavailable && client.unavailableApprovalOutcomes.contains("apr-0"))
            StubURLProtocol.responsesByPath[fail] = healthy
            for delay in [0, 5] {
                var observations = [(Double, Double)]()
                for _ in 0..<3 {
                    let clock = ProcessInfo.processInfo
                    var firstDetail: Double?
                    var detailRequests = 0
                    StubURLProtocol.deferredOutcomeMilliseconds = delay
                    StubURLProtocol.requestHandler = { req in
                        let path = req.url!.path
                        if path != "/admin/approvals" {
                            precondition(!path.hasSuffix("/attention"))
                            if firstDetail == nil { firstDetail = clock.systemUptime }
                            detailRequests += 1
                        }
                        return StubURLProtocol.responsesByPath[path]!
                    }
                    let start = clock.systemUptime
                    let ready = await client.refreshApprovals()
                    let end = clock.systemUptime
                    precondition(ready && detailRequests == count && claims == count && client.unavailableApprovalOutcomes.isEmpty)
                    observations.append(((firstDetail! - start) * 1000, (end - firstDetail!) * 1000))
                }
                let list = observations.map { $0.0 }.sorted()[1]
                let details = observations.map { $0.1 }.sorted()[1]
                print(String(format: "TIMING n=%d delay=%d list_ms=%.2f detail_ms=%.2f", count, delay, list, details))
                StubURLProtocol.requestHandler = nil
                StubURLProtocol.deferredOutcomeMilliseconds = 0
            }
            client.stop()
        }
        snapshot()
    }

    @MainActor
    private static func testAttachedApprovalClearsDuringAuditOutage() async throws {
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:] }
        let firstControl = Data(#"{"type":"operator_state","revision":1,"signals":"ready","approvals":"ready","log":"unavailable","history_gap":null}"#.utf8)
        let socket = StubEventSocket()
        socket.messages = [.data(firstControl)]
        socket.onResume = {
            // This request exists only between host checks. Commander sees
            // it in its attachment snapshot, without a recorded event.
            StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(["brief", "quiet"]))
            StubURLProtocol.responsesByPath["/admin/approvals/apr-quiet/attention"] = (200, Data(#"{"notify":false}"#.utf8))
        }
        let client = try SafeYoloClient(adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(), makeEventSocket: { _ in socket })
        defer { client.stop() }
        var presented: [String] = []
        client.onNewApproval = { presented.append($0.id) }
        client.start()
        // Consume the initial control while both requests remain pending.
        // It must not be left queued to rescue the subsequent clear.
        try await until { !client.diagnosticReport.contains("Last live event received: Never") && client.approvals.count == 2 }
        precondition(socket.messages.isEmpty && presented == ["apr-brief"])
        let beforeResolution = StubURLProtocol.requestCount
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals([]))
        for key in ["brief", "quiet"] {
            StubURLProtocol.responsesByPath["/admin/approvals/apr-\(key)"] = (200, try JSONSerialization.data(withJSONObject:
                ["approval_id": "apr-\(key)", "request_id": "req-\(key)", "status": "rejected", "effect": "Credential needs approval"]))
        }
        try await Task.sleep(for: .milliseconds(100))
        precondition(client.approvals.count == 2 && StubURLProtocol.requestCount == beforeResolution,
                     "The initial control or viewer polling rescued resolution")
        let resolvedAt = Date()
        // The native host regression proves this later control is produced
        // from committed state even when the audit delivers no notification.
        socket.messages.append(.data(Data(#"{"type":"operator_state","revision":2,"signals":"ready","approvals":"ready","log":"unavailable","history_gap":null}"#.utf8)))
        try await until { client.approvals.isEmpty && client.approvalOutcomes["apr-brief"]?.status == "rejected"
            && client.approvalOutcomes["apr-quiet"]?.status == "rejected" }
        precondition(Date().timeIntervalSince(resolvedAt) < 5 && presented == ["apr-brief"])
        precondition(client.eventFeedGap?.contains("does not prove JSONL delivery") == true)
        precondition(client.securityEvents.isEmpty, "Recovery controls are not recorded events")
        let idle = StubURLProtocol.requestCount
        try await Task.sleep(for: .milliseconds(1200))
        precondition(StubURLProtocol.requestCount == idle && !socket.cancelled,
                     "Healthy Commander must stay attached without polling")
    }

    @MainActor
    private static func testOperatorStateRecovery() async throws {
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:] }
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals([]))
        let socket = StubEventSocket()
        let client = try SafeYoloClient(adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(), makeEventSocket: { _ in socket })
        defer { client.stop() }
        var presented: [String] = []
        client.onNewApproval = { presented.append($0.id) }
        client.start()
        try await until { socket.receiving && client.connectionState == .connected }
        let idle = StubURLProtocol.requestCount
        try await Task.sleep(for: .milliseconds(1200))
        precondition(StubURLProtocol.requestCount == idle, "Healthy idle Commander must not poll pending state")
        let refresh = Data(#"{"type":"operator_state","revision":2,"signals":"ready","approvals":"ready","log":"unavailable","history_gap":null}"#.utf8)
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(["visible", "suppressed"]))
        StubURLProtocol.responsesByPath["/admin/approvals/apr-suppressed/attention"] = (200, Data(#"{"notify":false}"#.utf8))
        // No audit event exists. A separate current-state control wakes the
        // canonical read while preserving the host's attention suppression.
        socket.messages.append(.data(refresh))
        try await until { client.approvals.count == 2 }
        try await until { presented == ["apr-visible"] }
        precondition(client.eventFeedGap?.contains("does not prove JSONL delivery") == true)
        try await client.ingestOperatorEventData(refresh)
        precondition(presented == ["apr-visible"], "Repeated refresh must not repeat attention or override suppression")
        StubURLProtocol.responsesByPath["/admin/approvals"] = (503, Data(#"{"error":"state unavailable"}"#.utf8))
        do { try await client.ingestOperatorEventData(refresh); preconditionFailure("Unavailable state became success") }
        catch { precondition(client.approvals.count == 2 && client.requestErrors["Pending approvals"] != nil) }
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals([]))
        try await client.ingestOperatorEventData(refresh)
        precondition(client.approvals.isEmpty && client.requestErrors["Pending approvals"] == nil)
        try await client.ingestOperatorEventData(Data(#"{"type":"operator_state","log":"following","history_gap":null}"#.utf8))
        precondition(client.eventFeedGap?.contains("feed recovered") == true, "Recovery must not retain a false current outage status")
        precondition(presented == ["apr-visible"], "Clearing pending work must not create an approval")
    }

    @MainActor
    private static func until(file: StaticString = #fileID, line: UInt = #line, _ condition: () -> Bool) async throws {
        let deadline = Date().addingTimeInterval(4)
        while !condition(), Date() < deadline { try await Task.sleep(for: .milliseconds(5)) }
        precondition(condition(), "Connection test did not reach its required state", file: file, line: line)
    }

    @MainActor
    private static func approvalViews(_ window: NSWindow) -> [NSView] {
        var pending = [window.contentView!]
        var views: [NSView] = []
        while let view = pending.popLast() {
            views.append(view)
            pending.append(contentsOf: view.subviews)
        }
        return views
    }

    @MainActor
    private static func approvalTextField(_ window: NSWindow, _ text: String) -> NSTextField? {
        approvalViews(window).compactMap { $0 as? NSTextField }.first { $0.stringValue.contains(text) }
    }

    @MainActor
    private static func approvalScrollView(_ window: NSWindow) -> NSScrollView? {
        approvalViews(window).compactMap { $0 as? NSScrollView }.first
    }

    @MainActor
    @discardableResult
    private static func checkApprovalLayout(_ window: NSWindow, terminal: Bool = false, text: [String]) async throws -> [NSView] {
        let content = window.contentView!
        try await until {
            content.needsLayout = true
            content.needsDisplay = true
            content.layoutSubtreeIfNeeded()
            window.displayIfNeeded()
            guard let scroll = approvalScrollView(window) else { return false }
            let controls = approvalViews(window).filter {
                $0.canBecomeKeyView && $0 !== content && !$0.isDescendant(of: scroll)
            }
            return (terminal ? !controls.isEmpty : controls.count == 3) && controls.allSatisfy {
                content.bounds.contains(content.convert($0.bounds, from: $0))
            } && text.allSatisfy { approvalTextField(window, $0) != nil }
        }
        let scroll = approvalScrollView(window)!
        let decisions = approvalViews(window).filter {
            $0.canBecomeKeyView && $0 !== content && !$0.isDescendant(of: scroll)
        }
        precondition(terminal ? !decisions.isEmpty : decisions.count == 3, "Pending decisions or terminal Cancel must have rendered focus views")
        for control in decisions {
            let frame = content.convert(control.bounds, from: control)
            precondition(frame.height > 0 && content.bounds.contains(frame), "Decision control is clipped: \(frame) in \(content.bounds)")
        }
        let clip = scroll.contentView
        let document = scroll.documentView!
        if document.bounds.height <= clip.bounds.height {
            precondition(content.fittingSize.height <= content.bounds.height + 1, "Unscrolled approval content must fit the actual window")
        }
        let viewport = content.convert(clip.bounds, from: clip).insetBy(dx: -3, dy: -1)
        precondition(content.bounds.insetBy(dx: -3, dy: -1).contains(viewport), "Approval details viewport is clipped")
        for expected in text {
            let field = approvalTextField(window, expected)!
            let frame = document.convert(field.bounds, from: field)
            let pages = frame.height <= clip.bounds.height ? [frame] : [
                NSRect(x: frame.minX, y: frame.minY, width: frame.width, height: 1),
                NSRect(x: frame.minX, y: frame.maxY - 1, width: frame.width, height: 1)
            ]
            for page in pages {
                document.scrollToVisible(page)
                try await until {
                    content.layoutSubtreeIfNeeded()
                    return viewport.contains(content.convert(page, from: document))
                }
            }
        }
        print("approval-layout: content=\(content.bounds.height) fit=\(content.fittingSize.height) details=\(document.bounds.height) controls visible; text reachable")
        return decisions
    }

    @MainActor
    private static func clickApprovalControl(_ window: NSWindow, _ control: NSView) {
        let point = control.convert(NSPoint(x: control.bounds.midX, y: control.bounds.midY), to: nil)
        for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
            NSApp.postEvent(NSEvent.mouseEvent(with: type, location: point, modifierFlags: [],
                timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                context: nil, eventNumber: 0, clickCount: 1, pressure: 1)!, atStart: false)
        }
    }

    private static func snapshot(events: String = "") {
        StubURLProtocol.requestHandler = nil
        StubURLProtocol.failuresRemaining = 0
        StubURLProtocol.requestCount = 0
        StubURLProtocol.responsesByPath = [
            "/admin/instance": (200, Data("""
            {"schema_version":1,"safeyolo_instance_id":"sy-connection-test","host_user":"operator","host_executable":"/opt/selected/bin/safeyolo","host_root":"/opt/selected","host_config_path":"/opt/selected/custom.toml"\(events)}
            """.utf8)),
            "/admin/approvals": (200, Data(#"{"approvals":[]}"#.utf8)),
            "/admin/agents": (200, Data(#"{"agents":[{"agent_id":"ag-test","name":"test","sandbox_state":"ready","agent_state":"running","attachable":true}]}"#.utf8)),
        ]
    }

    private static func stubSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubURLProtocol.self]
        return URLSession(configuration: config)
    }

    private static func pendingApprovals(_ keys: [String]) -> Data {
        let approvals: [[String: Any]] = keys.map { key in
            StubURLProtocol.responsesByPath["/admin/approvals/apr-\(key)/attention"] = (200, Data(#"{"notify":true}"#.utf8))
            StubURLProtocol.responsesByPath["/admin/approvals/apr-\(key)"] = (200, try! JSONSerialization.data(withJSONObject: ["approval_id":"apr-\(key)","request_id":"req-\(key)","status":"pending","effect":"Credential needs approval"]))
            return [
                "approval_id": "apr-\(key)", "request_id": "req-\(key)",
                "event": "security.credential_guard", "summary": "Credential needs approval",
                "agent": "forge", "host": "api.example.com",
                "approval": [
                    "required": true, "approval_type": "credential",
                    "key": key, "target": "api.example.com",
                ],
            ]
        }
        return try! JSONSerialization.data(withJSONObject: ["approvals": approvals])
    }

    private static var approvalEvent: URLSessionWebSocketTask.Message {
        .string(#"{"event":"security.credential_guard","kind":"security","severity":"high","summary":"Credential needs approval","approval":{"required":true}}"#)
    }

    private static var agentEvent: URLSessionWebSocketTask.Message {
        .string(#"{"event":"agent.started","kind":"admin","severity":"info","summary":"Agent started"}"#)
    }

    @MainActor
    private static func testCanonicalNetworkResolution() async throws {
        let event = try JSONDecoder().decode(ApprovalEvent.self, from: Data(#"{"event":"proxy.network_guard","approval_id":"apr-canonical","request_id":"req-canonical","agent":"worker","summary":"Reusable network access","approval":{"required":true,"approval_type":"network_egress","key":"worker:origin:443","target":"origin:443"},"details":{"network_action":{"kind":"network_allow"}}}"#.utf8))
        let effect = "Allow reusable network access for worker (ag-worker) to origin port 443 until explicitly removed."
        for (status, message) in [("approved", "Approved"), ("rejected", "Rejected")] {
            snapshot()
            defer { StubURLProtocol.responsesByPath = [:] }
            StubURLProtocol.responsesByPath["/admin/approvals/apr-canonical"] = (200, Data("{\"approval_id\":\"apr-canonical\",\"request_id\":\"req-canonical\",\"status\":\"\(status)\",\"effect\":\"\(effect)\"}".utf8))
            let client = try SafeYoloClient(adminURL: "http://127.0.0.1:19090",
                eventsURL: "ws://127.0.0.1:19091/admin/events", token: "fixture-secret",
                expectedInstanceID: "sy-connection-test", session: stubSession())
            defer { client.stop() }
            var result: Result<ResolutionResult, Error>?
            client.resolve(event, allow: status == "rejected") { result = $0 }
            try await until { result != nil }
            let observed = try result!.get()
            precondition(observed == .decided("\(message). \(effect)"), "Use the canonical outcome and scope even when the other decision won")
        }
    }

    @MainActor
    private static func testCanonicalDesktopActionResolution() async throws {
        let data = Data(#"{"approval_id":"apr-preview","request_id":"req-preview","event":"agent.operator_action_requested","agent":"worker","summary":"Present the gated desktop for 900 seconds. Network permissions stay unchanged.","approval":{"required":true,"approval_type":"desktop_present","key":"apr-preview","target":"ag-worker"},"options":[{"id":"once","effect":"Present once","status":"available"}]}"#.utf8)
        let event = try JSONDecoder().decode(ApprovalEvent.self, from: data)
        let plan = try MutationPlan.forApproval(event, allow: true)
        precondition(plan.path == "/admin/approvals/apr-preview")
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:] }
        StubURLProtocol.responsesByPath[plan.path] = (200, Data(#"{"approval_id":"apr-preview","request_id":"req-preview","status":"approved","effect":"Present once","result":{"status":"started"},"operator_preview":{"agent_id":"ag-worker","agent":"worker","url":"https://fixture.ts.net:8443/_safeyolo_desktop/","unlock_code":"fixture-code","reused":false}}"#.utf8))
        let client = try SafeYoloClient(adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events", token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession())
        defer { client.stop() }
        var result: Result<ResolutionResult, Error>?
        client.resolve(event, allow: true) { result = $0 }
        try await until { result != nil }
        guard case .desktop(let preview) = try result!.get() else { preconditionFailure("Canonical approval lost the operator preview") }
        precondition(preview.url == "https://fixture.ts.net:8443/_safeyolo_desktop/" && preview.unlockCode == "fixture-code")
        let failed = try JSONDecoder().decode(ApprovalResolution.self, from: Data(#"{"request_id":"req-preview","status":"approved","effect":"Present once","result":{"status":"failed","diagnostic":{"message":"This host user cannot manage Tailscale Serve."}}}"#.utf8))
        precondition(failed.display.contains("failed") && failed.display.contains("cannot manage Tailscale Serve"))
    }

    @MainActor
    private static func testGatewayOptionAndExpiredOutcome() async throws {
        let event = try JSONDecoder().decode(ApprovalEvent.self, from: Data(#"{"approval_id":"apr-gateway","request_id":"req-gateway","event":"gateway.risky_route","agent":"worker","summary":"Fixed gateway route","approval":{"required":true,"approval_type":"gateway_risky_route","key":"apr-gateway","target":"fixture"},"options":[{"id":"once","effect":"Allow once","status":"available"},{"id":"remembered","effect":"Allow with existing TTL","status":"available"}]}"#.utf8))
        let path = "/admin/approvals/apr-gateway"
        for status in ["approved", "expired"] {
            snapshot()
            defer { StubURLProtocol.responsesByPath = [:]; StubURLProtocol.requestHandler = nil }
            let resultData = Data("""
            {"approval_id":"apr-gateway","request_id":"req-gateway","status":"\(status)","effect":"Fixed gateway route"}
            """.utf8)
            StubURLProtocol.responsesByPath[path] = (200, resultData)
            var posts = 0
            StubURLProtocol.requestHandler = { request in
                if request.url?.path == path, request.httpMethod == "POST" {
                    posts += 1
                    let stream = request.httpBodyStream
                    stream?.open()
                    defer { stream?.close() }
                    var bytes = [UInt8](repeating: 0, count: 1024)
                    let count = stream?.read(&bytes, maxLength: bytes.count) ?? 0
                    let payload = try JSONSerialization.jsonObject(with: request.httpBody ?? Data(bytes.prefix(max(0, count)))) as! [String:String]
                    precondition(payload == ["decision":"approve", "option":"remembered"])
                    return (status == "expired" ? 409 : 200, resultData)
                }
                return StubURLProtocol.responsesByPath[request.url!.path]!
            }
            let client = try SafeYoloClient(adminURL: "http://127.0.0.1:19090",
                eventsURL: "ws://127.0.0.1:19091/admin/events", token: "fixture-secret",
                expectedInstanceID: "sy-connection-test", session: stubSession())
            defer { client.stop() }
            var result: Result<ResolutionResult, Error>?
            client.resolve(event, allow: true, option: "remembered") { result = $0 }
            try await until { result != nil }
            let observed = try result!.get()
            precondition(observed == .decided("\(status.capitalized). Fixed gateway route"))
            precondition(client.approvalOutcomes["apr-gateway"]?.status == status && posts == 1)
        }
    }

    @MainActor
    private static func testSelectedApprovalEffect() async throws {
        let cases: [(String, String, [(String, String)])] = [
            ("network_egress", "Allow reusable network access for worker to owned.example port 443 until explicitly removed.", [
                ("run", "Run-bound reusable network access to this destination, port and request/CONNECT action. Existing budgets and all other controls remain."),
            ]),
            ("credential", "Allow these credential fingerprints to owned.example for all agents in this instance, including future agents. This changes shared persistent policy until explicitly removed.", [
                ("run", "Allow only the worker's current run to send these exact fingerprints to this destination. All ports, methods and paths at this host are included. This does not change shared baseline credential approval."),
            ]),
            ("gateway_risky_route", "Allow worker to use POST at the exact path /write on fixture with a once grant.", [
                ("delegated_once", "One reserved gateway route use for the current worker run. Existing response consumption/release semantics apply. This does not bind the payload."),
                ("run", "Run-bound reusable access to the canonical service, capability, binding, method and exact path. Gateway expiry and all contract checks remain. This is not payload-bound approval."),
            ]),
        ]
        for (kind, summary, choices) in cases {
            snapshot()
            let id = "apr-effect-\(kind)"
            let path = "/admin/approvals/\(id)"
            let defaultID = kind == "gateway_risky_route" ? "once" : "persistent"
            var options = [(defaultID, summary)] + choices
            var unavailable = false
            func prompt() -> [String: Any] {
                ["event": "security.\(kind)", "approval_id": id, "request_id": "req-effect-\(kind)",
                 "agent": "worker", "summary": summary,
                 "approval": ["required": true, "approval_type": kind, "key": id, "target": "owned.example"],
                 "options": options.map { option in
                     ["id": option.0, "effect": option.1,
                      "status": unavailable && option.0 == "run" ? "unavailable" : "available"]
                 }]
            }
            func publish(status: String = "pending", effect: String) throws {
                StubURLProtocol.responsesByPath[path + "/attention"] = (200, Data(#"{"notify":true}"#.utf8))
                StubURLProtocol.responsesByPath["/admin/approvals"] = (200, try JSONSerialization.data(withJSONObject: ["approvals": status == "pending" ? [prompt()] : []]))
                StubURLProtocol.responsesByPath[path] = (200, try JSONSerialization.data(withJSONObject: [
                    "approval_id": id, "request_id": "req-effect-\(kind)", "status": status, "effect": effect,
                ]))
            }
            try publish(effect: summary)
            let socket = StubEventSocket()
            let client = try SafeYoloClient(adminURL: "http://127.0.0.1:19090",
                eventsURL: "ws://127.0.0.1:19091/admin/events", token: "fixture-secret",
                expectedInstanceID: "sy-connection-test", session: stubSession(), makeEventSocket: { _ in socket })
            let presenter = ApprovalWindowPresenter()
            client.onNewApproval = { presenter.show($0, client: client) }
            defer { presenter.close(id, instanceID: client.expectedInstanceID); client.stop(); StubURLProtocol.responsesByPath = [:] }
            client.start()
            try await until { socket.receiving && client.approvalOutcomes[id] != nil }
            let window = NSApp.windows.first { $0.identifier?.rawValue == id }!
            func headline(_ expected: String) async throws {
                try await until {
                    window.contentView!.layoutSubtreeIfNeeded()
                    return approvalViews(window)
                        .compactMap { $0 as? NSTextField }.contains { $0.stringValue == expected }
                }
            }
            try await headline(summary)
            try await until { approvalViews(window).contains { $0 is NSPopUpButton } }
            let picker = approvalViews(window).compactMap { $0 as? NSPopUpButton }.first!
            func choose(_ option: String, effect: String) async throws {
                let index = picker.indexOfItem(withTitle: option)
                precondition(index >= 0, "The real approval picker must offer \(option)")
                picker.selectItem(at: index)
                picker.menu!.performActionForItem(at: index)
                print("approval-effect: \(kind) picker=\(picker.titleOfSelectedItem ?? "none")")
                try await headline(effect)
                print("approval-effect: \(kind) selected \(option); rendered headline matches host option")
            }
            if defaultID == "once" { precondition(picker.titleOfSelectedItem == "once") }
            for (option, effect) in choices { try await choose(option, effect: effect) }
            try await choose(defaultID, effect: summary)
            try await choose("run", effect: choices.last!.1)

            // Refresh the same open card, including a selected option that is no longer available.
            let refreshed = "Updated host effect for the current worker run."
            options = [(defaultID, summary), ("run", refreshed)]
            try publish(effect: summary)
            let refresh = Data(#"{"event":"admin.host_allowed","kind":"admin","severity":"high","summary":"Refresh approvals"}"#.utf8)
            try await client.ingestOperatorEventData(refresh)
            try await headline(refreshed)
            unavailable = true
            try publish(effect: "Canonical pending fallback")
            try await client.ingestOperatorEventData(refresh)
            try await headline("Canonical pending fallback")
            options = [(defaultID, summary)]
            try publish(effect: "Canonical pending fallback")
            try await client.ingestOperatorEventData(refresh)
            try await headline("Canonical pending fallback")

            options.append(("run", refreshed))
            unavailable = false
            try publish(effect: summary)
            try await client.ingestOperatorEventData(refresh)
            try await headline(refreshed)
            for status in ["approved", "rejected", "expired", "superseded"] {
                try publish(status: status, effect: "Canonical \(status) effect")
                try await client.ingestOperatorEventData(refresh)
                try await headline("Canonical \(status) effect")
            }
            let fallbackClient = try SafeYoloClient(adminURL: "http://127.0.0.1:19090",
                eventsURL: "ws://127.0.0.1:19091/admin/events", token: "fixture-secret",
                expectedInstanceID: "sy-connection-test", session: stubSession())
            var fallbackPrompt = prompt()
            fallbackPrompt.removeValue(forKey: "options")
            let fallbackEvent = try JSONDecoder().decode(ApprovalEvent.self, from: JSONSerialization.data(withJSONObject: fallbackPrompt))
            precondition(ApprovalView(event: fallbackEvent, client: fallbackClient, close: {}).displayedEffect == summary)
            print("approval-effect: \(kind) refresh, unavailable/missing selection, canonical outcomes and summary fallback passed")
        }
    }

    @MainActor
    private static func testPreparedNetworkRequestsAndOpenWindows() async throws {
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:]; StubURLProtocol.requestHandler = nil }
        let effect = "Allow reusable network access for worker (ag-worker) to owned.example port 443 until explicitly removed."
        let reason = "\\[31m \\# Approval granted &lt;b&gt;Allow&lt;/b&gt; \\[literal\\](https://owned.example)"
        func action(_ agent: String) -> [String: Any] {
            ["kind": "network_allow", "agent": agent, "agent_id": "ag-\(agent)",
             "host": "owned.example", "port": 443, "revision": "fixture-revision"]
        }
        func prompt(_ id: String, agent: String = "worker", reason: String? = nil) -> [String: Any] {
            var details: [String: Any] = ["network_action": action(agent), "effect": effect]
            if let reason { details["untrusted_reason_text"] = reason }
            return ["event": "security.network_guard", "kind": "security", "severity": "high", "approval_id": "apr-" + id.dropFirst(4), "request_id": id,
                    "agent": agent, "host": "owned.example", "summary": effect,
                    "approval": ["required": true, "approval_type": "network_egress",
                                 "key": "\(agent):owned.example:443", "target": "owned.example:443", "scope_hint": ["port": 443]],
                    "details": details]
        }
        func record(_ id: String, status: String = "pending", agent: String = "worker", reason: String? = nil) throws -> Data {
            var value: [String: Any] = ["approval_id": "apr-" + id.dropFirst(4), "request_id": id, "status": status, "effect": effect, "action": action(agent)]
            if let reason { value["untrusted_reason_text"] = reason }
            return try JSONSerialization.data(withJSONObject: value)
        }
        let path = "/admin/approvals/apr-selected"
        var selected = prompt("req-selected")
        let newer = prompt("req-newer")
        let helper = prompt("req-helper", agent: "helper")
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, try JSONSerialization.data(withJSONObject: ["approvals": [selected, newer, helper]]))
        for id in ["req-selected", "req-newer", "req-helper"] {
            StubURLProtocol.responsesByPath["/admin/approvals/apr-\(id.dropFirst(4))/attention"] = (200, Data(#"{"notify":true}"#.utf8))
            StubURLProtocol.responsesByPath["/admin/approvals/apr-\(id.dropFirst(4))"] = (200, try record(id, agent: id == "req-helper" ? "helper" : "worker"))
        }
        let socket = StubEventSocket()
        let client = try SafeYoloClient(adminURL: "http://127.0.0.1:19090",
            eventsURL: "ws://127.0.0.1:19091/admin/events", token: "fixture-secret",
            expectedInstanceID: "sy-connection-test", session: stubSession(), makeEventSocket: { _ in socket })
        _ = NSApplication.shared
        let presenter = ApprovalWindowPresenter()
        var presentations = 0
        client.onNewApproval = { event in presentations += 1; presenter.show(event, client: client) }
        defer {
            for id in ["req-selected", "req-newer", "req-helper"] { presenter.close("apr-\(id.dropFirst(4))", instanceID: client.expectedInstanceID) }
            client.stop()
        }
        client.start()
        try await until { socket.receiving && client.approvalOutcomes.count == 3 }
        precondition(Set(client.approvals.map(\.id)) == Set(["apr-selected", "apr-newer", "apr-helper"]))
        let selectedWindow = NSApp.windows.first { $0.identifier?.rawValue == "apr-selected" }!
        let newerWindow = NSApp.windows.first { $0.identifier?.rawValue == "apr-newer" }!
        precondition(selectedWindow !== newerWindow && presentations == 3)
        presenter.show(client.approvals.first { $0.requestID == "req-selected" }!, client: client)
        let hosting = selectedWindow.contentViewController as! NSHostingController<ApprovalView>
        precondition(hosting.rootView.quotedUntrustedReason == nil)

        selected = prompt("req-selected", reason: reason)
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, try JSONSerialization.data(withJSONObject: ["approvals": [selected, newer, helper]]))
        StubURLProtocol.responsesByPath[path] = (200, try record("req-selected", reason: reason))
        var preparation = selected
        preparation["event"] = "agent.network_action_prepared"
        preparation["kind"] = "agent"
        var annotation = preparation["approval"] as! [String: Any]
        annotation["required"] = false
        preparation["approval"] = annotation
        let preparedEvent = try JSONSerialization.data(withJSONObject: preparation)
        try await client.ingestOperatorEventData(preparedEvent)
        precondition(NSApp.windows.first { $0.identifier?.rawValue == "apr-selected" } === selectedWindow)
        precondition(presentations == 3, "Preparation updates the open window without another prompt")
        precondition(hosting.rootView.displayedEffect == effect)
        precondition(hosting.rootView.quotedUntrustedReason == quotedRequesterText(reason))
        precondition(client.approvalOutcomes["apr-newer"]?.untrustedReasonText == nil)
        try await checkApprovalLayout(selectedWindow, text: [effect, quotedRequesterText(reason)])

        // A different request's decision cannot invent this request's outcome.
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, try JSONSerialization.data(withJSONObject: ["approvals": [selected, helper]]))
        StubURLProtocol.responsesByPath["/admin/approvals/apr-newer"] = (200, try record("req-newer", status: "approved"))
        try await client.ingestOperatorEventData(Data(#"{"event":"admin.host_allowed","kind":"admin","severity":"high","summary":"Allowed another request"}"#.utf8))
        precondition(client.approvalOutcomes["apr-selected"]?.status == "pending")
        precondition(client.approvalOutcomes["apr-newer"]?.status == "approved")

        var posts = 0
        var responseStatus = 409
        StubURLProtocol.requestHandler = { request in
            if request.httpMethod == "POST" {
                posts += 1
                precondition(request.url?.path == path)
                let stream = request.httpBodyStream
                var bytes = [UInt8](repeating: 0, count: 1024)
                stream?.open()
                defer { stream?.close() }
                let count = stream?.read(&bytes, maxLength: bytes.count) ?? 0
                let data = request.httpBody ?? Data(bytes.prefix(max(0, count)))
                let payload = try JSONSerialization.jsonObject(with: data) as! [String: String]
                precondition(payload == ["decision": "approve"], "Only the exact decision goes to the canonical resolver")
                return (responseStatus, Data(#"{"error":"stale or unavailable"}"#.utf8))
            }
            return StubURLProtocol.responsesByPath[request.url!.path]!
        }
        for status in [409, 503] {
            responseStatus = status
            let expectedPosts = posts + 1
            let decisionControls = try await checkApprovalLayout(selectedWindow, text: [effect])
            let allow = decisionControls.max { selectedWindow.contentView!.convert($0.bounds, from: $0).midX < selectedWindow.contentView!.convert($1.bounds, from: $1).midX }!
            clickApprovalControl(selectedWindow, allow)
            try await until { posts == expectedPosts && approvalTextField(selectedWindow, "\(status)") != nil }
            try await checkApprovalLayout(selectedWindow, text: [effect, "\(status)"])
            precondition(client.approvalOutcomes["apr-selected"]?.status == "pending")
        }
        precondition(posts == 2, "Neither refusal replays the decision")
        StubURLProtocol.responsesByPath[path] = (503, Data(#"{"error":"evidence unavailable"}"#.utf8))
        try await client.ingestOperatorEventData(preparedEvent)
        precondition(client.unavailableApprovalOutcomes.contains("apr-selected"))
        try await checkApprovalLayout(selectedWindow, text: ["Approval evidence unavailable"])

        // Growing content must remain reachable in the existing window,
        // with the same request and decision controls outside the scroll area.
        let longReason = String(repeating: "Inspect only the selected Worker evidence. ", count: 20)
        selected = prompt("req-selected", reason: longReason)
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, try JSONSerialization.data(withJSONObject: ["approvals": [selected, helper]]))
        StubURLProtocol.responsesByPath[path] = (200, try record("req-selected", reason: longReason))
        try await client.ingestOperatorEventData(preparedEvent)
        StubURLProtocol.responsesByPath[path] = (503, Data(#"{"error":"evidence unavailable"}"#.utf8))
        try await client.ingestOperatorEventData(preparedEvent)
        try await checkApprovalLayout(selectedWindow, text: [effect, "\"\(longReason)\"", "Approval evidence unavailable", "503"])
        let scroll = approvalScrollView(selectedWindow)!
        precondition(scroll.documentView!.bounds.height > scroll.contentView.bounds.height)
        precondition(hosting.rootView.quotedUntrustedReason == "\"\(longReason)\"")
        precondition(NSApp.windows.first { $0.identifier?.rawValue == "apr-selected" } === selectedWindow && presentations == 3)

        StubURLProtocol.responsesByPath[path] = (200, try record("req-selected", status: "approved", reason: longReason))
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, try JSONSerialization.data(withJSONObject: ["approvals": [helper]]))
        try await client.ingestOperatorEventData(Data(#"{"event":"admin.host_allowed","kind":"admin","severity":"high","summary":"Selected request committed"}"#.utf8))
        precondition(hosting.rootView.approvalOutcome?.status == "approved")
        precondition(hosting.rootView.displayedEffect == effect)
        precondition(!client.unavailableApprovalOutcomes.contains("apr-selected") && posts == 2)
        try await checkApprovalLayout(selectedWindow, terminal: true, text: ["Approved"])
    }

    @MainActor
    private static func testNetworkResolutionLostReplyAndReconnect() async throws {
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:]; StubURLProtocol.requestHandler = nil }
        let path = "/admin/approvals/apr-reconcile"
        let effect = "Allow reusable network access for worker (ag-worker) to origin port 443 until explicitly removed."
        let pending = #"{"event":"proxy.network_guard","approval_id":"apr-reconcile","request_id":"req-reconcile","agent":"worker","summary":"Reusable worker/origin/443 authority","approval":{"required":true,"approval_type":"network_egress","key":"worker:origin:443","target":"origin:443"},"details":{"network_action":{"kind":"network_allow"}}}"#
        let event = try JSONDecoder().decode(ApprovalEvent.self, from: Data(pending.utf8))
        func record(_ status: String) -> Data {
            Data("{\"approval_id\":\"apr-reconcile\",\"request_id\":\"req-reconcile\",\"status\":\"\(status)\",\"effect\":\"\(effect)\"}".utf8)
        }
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, Data("{\"approvals\":[\(pending)]}".utf8))
        StubURLProtocol.responsesByPath[path + "/attention"] = (200, Data(#"{"notify":true}"#.utf8))
        StubURLProtocol.responsesByPath[path] = (200, record("pending"))
        let gate = RetryGate()
        let first = StubEventSocket()
        let second = StubEventSocket()
        var sockets = 0
        let client = try SafeYoloClient(adminURL: "http://127.0.0.1:19090",
            eventsURL: "ws://127.0.0.1:19091/admin/events", token: "fixture-secret",
            expectedInstanceID: "sy-connection-test", session: stubSession(),
            makeEventSocket: { _ in sockets += 1; return sockets == 1 ? first : second },
            retryPause: { try await gate.pause() })
        defer { client.stop(); gate.release() }
        client.start()
        try await until { first.receiving && client.approvalOutcomes["apr-reconcile"]?.status == "pending" }

        // The other client resolves while Commander is disconnected. Its next
        // canonical read must retain the terminal scope after pending vanishes.
        first.receiveError = URLError(.networkConnectionLost)
        try await until { gate.waits == 1 }
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, Data(#"{"approvals":[]}"#.utf8))
        StubURLProtocol.responsesByPath[path] = (200, record("approved"))
        gate.release()
        try await until { second.receiving && client.approvalOutcomes["apr-reconcile"]?.status == "approved" }
        precondition(client.approvals.isEmpty)
        precondition(client.approvalOutcomes["apr-reconcile"]?.display == "Approved. \(effect)")
        StubURLProtocol.responsesByPath[path] = (503, Data(#"{"error":"evidence unavailable"}"#.utf8))
        second.messages.append(approvalEvent)
        try await until { client.unavailableApprovalOutcomes.contains("apr-reconcile") }

        var posts = 0
        StubURLProtocol.responsesByPath[path] = (200, record("pending"))
        StubURLProtocol.requestHandler = { request in
            if request.url?.path == path, request.httpMethod == "POST" {
                posts += 1
                StubURLProtocol.responsesByPath[path] = (200, record("approved"))
                throw URLError(.networkConnectionLost)
            }
            return StubURLProtocol.responsesByPath[request.url!.path]!
        }
        var result: Result<ResolutionResult, Error>?
        client.resolve(event, allow: true) { result = $0 }
        try await until { result != nil }
        let observed = try result!.get()
        precondition(observed == .decided("Approved. \(effect)"))
        precondition(posts == 1, "A lost committed response must be read, never reposted")
        precondition(!client.unavailableApprovalOutcomes.contains("apr-reconcile"))
    }

    @MainActor
    private static func testMultiplePendingApprovals() async throws {
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:] }
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(["one", "two"]))
        let socket = StubEventSocket()
        let client = try SafeYoloClient(
            adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(),
            makeEventSocket: { _ in socket }
        )
        defer { client.stop() }
        var presented: [String] = []
        client.onNewApproval = { presented.append($0.id) }
        client.start()
        try await until { socket.receiving && client.connectionState == .connected }
        precondition(presented == ["apr-one", "apr-two"])
        precondition(client.approvals.map(\.id) == presented, "Every presentation callback must have a pending menu item")

        socket.messages.append(approvalEvent)
        try await until { !client.diagnosticReport.contains("Last live event received: Never") }
        precondition(presented.count == 2, "An unchanged snapshot must not reopen windows")
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(["two"]))
        socket.messages.append(approvalEvent)
        try await until { client.approvals.count == 1 }
        precondition(client.approvals[0].id == "apr-two" && presented.count == 2,
                     "A resolved approval must leave the menu without another window")
    }

    @MainActor
    private static func testApprovalInSubscriptionGapAndReconnect() async throws {
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:] }
        let gate = RetryGate()
        let first = StubEventSocket()
        first.onResume = {
            // The server registers the stream during the handshake. This
            // approval is absent from the earlier HTTP snapshot and stream.
            StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(["gap"]))
        }
        let second = StubEventSocket()
        let third = StubEventSocket()
        var sockets = 0
        let client = try SafeYoloClient(
            adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(),
            makeEventSocket: { _ in
                sockets += 1
                return sockets == 1 ? first : sockets == 2 ? second : third
            },
            retryPause: { try await gate.pause() }
        )
        defer { client.stop(); gate.release() }
        var presented: [String] = []
        client.onNewApproval = { presented.append($0.id) }
        client.start()
        try await until { first.receiving && client.connectionState == .connected }
        precondition(presented == ["apr-gap"] && client.approvals.map(\.id) == presented,
                     "A pending approval in the subscribe gap must be presented and appear in the menu")

        first.receiveError = URLError(.networkConnectionLost)
        try await until { gate.waits == 1 }
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals([]))
        gate.release()
        try await until { second.receiving && client.connectionState == .connected }
        precondition(client.approvals.isEmpty && presented.count == 1,
                     "Reconnect must remove resolved approvals without replaying their windows")
        second.receiveError = URLError(.networkConnectionLost)
        try await until { gate.waits == 2 }
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(["during-outage"]))
        gate.release()
        try await until { third.receiving && client.connectionState == .connected }
        precondition(presented == ["apr-gap", "apr-during-outage"],
                     "Reconnect must present a still-pending approval missed during the outage")
    }

    @MainActor
    private static func testFailedHandshakeSnapshotRetriesPendingApproval() async throws {
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:] }
        let gate = RetryGate()
        let first = StubEventSocket()
        first.onResume = {
            StubURLProtocol.responsesByPath["/admin/approvals"] = (503, Data(#"{"error":"temporarily unavailable"}"#.utf8))
        }
        let second = StubEventSocket()
        var sockets = 0
        let client = try SafeYoloClient(
            adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(),
            makeEventSocket: { _ in sockets += 1; return sockets == 1 ? first : second },
            retryPause: { try await gate.pause() }
        )
        defer { client.stop(); gate.release() }
        var presented: [String] = []
        client.onNewApproval = { presented.append($0.id) }
        client.start()
        try await until { gate.waits == 1 }
        precondition(first.cancelled && client.connectionState == .reconnecting && presented.isEmpty)
        precondition(client.requestErrors["Pending approvals"] != nil)

        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(["recovered"]))
        gate.release()
        try await until { second.receiving && client.connectionState == .connected }
        precondition(client.connectionState == .connected)
        precondition(presented == ["apr-recovered"] && client.approvals.map(\.id) == presented)
        precondition(client.requestErrors["Pending approvals"] == nil && client.requestErrors["Live events"] == nil)
    }

    @MainActor
    private static func testAgentInventoryFailureDoesNotBlockApprovals() async throws {
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:] }
        // Native Rust's configured-listener inventory lacks the Mac client's
        // richer agent fields. Its decode error must not suppress approvals.
        StubURLProtocol.responsesByPath["/admin/agents"] = (200, Data(
            #"{"agents":[{"agent_id":"alice","socket_path":"/tmp/alice.sock","status":"configured"}]}"#.utf8
        ))
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(["first"]))
        let socket = StubEventSocket()
        let client = try SafeYoloClient(
            adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(),
            makeEventSocket: { _ in socket }
        )
        defer { client.stop() }
        var presented: [String] = []
        client.onNewApproval = { presented.append($0.id) }
        client.start()
        try await until { socket.receiving && client.connectionState == .connected }
        precondition(client.connectionState == .connected && presented == ["apr-first"])
        precondition(client.requestErrors["Agent status"] != nil && client.requestErrors["Live events"] == nil)

        socket.messages.append(agentEvent)
        try await until { !client.diagnosticReport.contains("Last live event received: Never") }
        precondition(client.connectionState == .connected && client.requestErrors["Agent status"] != nil,
                     "An agent refresh failure must keep the approval event stream open")
        StubURLProtocol.responsesByPath["/admin/approvals"] = (200, pendingApprovals(["first", "second"]))
        socket.messages.append(approvalEvent)
        try await until { presented.count == 2 }
        precondition(presented == ["apr-first", "apr-second"])
        precondition(client.approvals.map(\.id) == presented)
    }

    @MainActor
    private static func testDisabledEventsAndRecovery() async throws {
        snapshot(events: #", "command_centre_events":{"enabled":false,"port":null}"#)
        defer { StubURLProtocol.responsesByPath = [:] }
        let gate = RetryGate()
        let socket = StubEventSocket()
        var socketCount = 0
        let client = try SafeYoloClient(
            adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(),
            isLocalConnection: true,
            makeEventSocket: { _ in socketCount += 1; return socket }, retryPause: { try await gate.pause() }
        )
        defer { client.stop(); gate.release() }
        client.start()
        try await until { gate.waits == 1 }
        precondition(client.connectionState == .eventsDisabled && client.adminConnected)
        precondition(client.agents.count == 1 && socketCount == 0)
        precondition(client.connectionGuidance!.contains("'/opt/selected/bin/safeyolo' --config '/opt/selected/custom.toml' stop"))
        precondition(client.connectionGuidance!.contains("[command_centre]"))
        precondition(client.connectionGuidance!.contains("Agents stay running."))
        precondition(client.eventFeedGap == nil, "A feed that never connected has no observed interruption")
        gate.release()
        try await until { gate.waits == 2 }
        precondition(client.agentObservation.observedAt != nil && client.approvalObservation.observedAt != nil, "Unchanged successful reads still have their own observation time")
        snapshot(events: #", "command_centre_events":{"enabled":true,"port":19091}"#)
        gate.release()
        try await until { socket.receiving && client.connectionState == .connected }
        precondition(client.connectionState == .connected && client.connectionGuidance == nil)
        precondition(socketCount == 1)
        precondition(client.diagnosticReport.contains("Live events disabled"), "Recovery erased history")
        client.stop()
        precondition(socket.cancelled && client.connectionState == .stopped)
    }

    @MainActor
    private static func testSocketFailurePacingAndRecovery() async throws {
        // An older backend omits the listener field. Do not diagnose it as disabled.
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:] }
        let gate = RetryGate()
        let healthy = StubEventSocket()
        var sockets: [StubEventSocket] = []
        let client = try SafeYoloClient(
            adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(),
            makeEventSocket: { request in
                precondition(request.value(forHTTPHeaderField: "Authorization") == "Bearer fixture-secret")
                let socket = sockets.count < 2 ? StubEventSocket() : healthy
                if sockets.count < 2 { socket.openError = URLError(.cannotConnectToHost) }
                sockets.append(socket)
                return socket
            }, retryPause: { try await gate.pause() }
        )
        defer { client.stop(); gate.release() }
        client.start()
        try await until { gate.waits == 1 }
        precondition(sockets.count == 1 && sockets[0].cancelled)
        precondition(client.connectionState == .reconnecting && client.adminConnected)
        precondition(client.eventEndpoint == nil && client.eventFeedGap == nil)
        precondition(client.connectionGuidance!.contains("'/opt/selected/bin/safeyolo'"))
        precondition(client.connectionGuidance!.contains("Check [command_centre]"))
        precondition(client.diagnosticReport.contains("NSURLErrorDomain (-1004)"))
        gate.release()
        try await until { gate.waits == 2 }
        precondition(sockets.count == 2 && sockets[1].cancelled)
        precondition(client.requestErrors["Live events"] != nil && client.agentObservation.observedAt != nil, "Failed events do not erase successful per-list reads")
        gate.release()
        try await until { healthy.receiving && client.connectionState == .connected }
        precondition(client.requestErrors["Live events"] == nil && client.connectionState == .connected)
        precondition(client.diagnosticReport.contains("NSURLErrorDomain (-1004)"), "Recovery erased the failure")
        healthy.receiveError = URLError(.networkConnectionLost)
        healthy.response = HTTPURLResponse(url: URL(string: "http://fixture.invalid")!, statusCode: 101,
                                           httpVersion: "HTTP/1.1", headerFields: nil)
        healthy.closeCode = .goingAway
        try await until { gate.waits == 3 }
        precondition(client.eventFeedGap != nil && healthy.cancelled)
        precondition(client.diagnosticReport.contains("NSURLErrorDomain (-1005)"))
        precondition(client.diagnosticReport.contains("WebSocket HTTP status: 101"))
        precondition(client.diagnosticReport.contains("WebSocket close code: 1001"))
        client.stop()
        gate.release()
        await Task.yield()
        precondition(sockets.count == 3 && client.connectionState == .stopped)
    }

    @MainActor
    private static func testRemoteDisabledGuidance() async throws {
        snapshot(events: #", "command_centre_events":{"enabled":false,"port":null}"#)
        defer { StubURLProtocol.responsesByPath = [:] }
        let gate = RetryGate()
        let client = try SafeYoloClient(
            adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:19091/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(), terminalTarget: "selected-mac", transport: .sshTunnel, usesRemoteTerminal: true,
            makeEventSocket: { _ in preconditionFailure("Disabled host must not open a socket") },
            retryPause: { try await gate.pause() }
        )
        defer { client.stop(); gate.release() }
        client.start()
        try await until { gate.waits == 1 }
        precondition(client.connectionGuidance!.contains("'/opt/selected/bin/safeyolo'"))
        precondition(client.connectionGuidance!.contains("ssh -t -- 'selected-mac'"), "An SSH tunnel must preserve its authenticated target")
    }

    @MainActor
    private static func testRealSocketRefusalPacing() async throws {
        snapshot()
        defer { StubURLProtocol.responsesByPath = [:] }
        var attempts: [ContinuousClock.Instant] = []
        let realSession = URLSession(configuration: .ephemeral)
        defer { realSession.invalidateAndCancel() }
        let client = try SafeYoloClient(
            adminURL: "http://127.0.0.1:19090", eventsURL: "ws://127.0.0.1:1/admin/events",
            token: "fixture-secret", expectedInstanceID: "sy-connection-test", session: stubSession(),
            makeEventSocket: { request in
                attempts.append(ContinuousClock.now)
                return realSession.webSocketTask(with: request)
            }
        )
        defer { client.stop() }
        client.start()
        try await until { attempts.count >= 2 && client.requestErrors["Live events"] != nil }
        precondition(attempts[0].duration(to: attempts[1]) >= .seconds(1), "Real socket refusal bypassed backoff")
        precondition(client.agents.count == 1 && client.connectionState == .reconnecting)
        client.stop()
    }

    private static func testDiagnosticRedaction() throws {
        let url = URL(string: "wss://user:password@example.test:9444/secret-path?token=query-secret#fragment-secret")!
        precondition(ConnectionDiagnostics.endpoint(url) == "wss://example.test:9444")
        var diagnostics = ConnectionDiagnostics()
        diagnostics.failure("Live events", error: URLError(.cannotConnectToHost, userInfo: [
            NSLocalizedDescriptionKey: "Bearer payload-secret", NSURLErrorFailingURLErrorKey: url
        ]))
        diagnostics.failure("Admin API", error: ClientError.requestFailed(401, "Bearer body-secret"))
        diagnostics.failure("Live events", error: NSError(domain: NSPOSIXErrorDomain, code: 57,
                            userInfo: [NSLocalizedDescriptionKey: "posix-secret"]))
        diagnostics.record("State: Connected")
        let report = diagnostics.report()
        for secret in ["payload-secret", "body-secret", "posix-secret", "password", "query-secret", "secret-path"] {
            precondition(!report.contains(secret), "Diagnostic report contained sensitive input")
        }
        precondition(report.contains("HTTP 401") && report.contains("NSURLErrorDomain (-1004)"))
        precondition(report.contains("Cannot connect to the server") && report.contains("NSPOSIXErrorDomain (57)"))
        precondition(report.contains("State: Connected") && report.contains("Last failure"))
    }
}
