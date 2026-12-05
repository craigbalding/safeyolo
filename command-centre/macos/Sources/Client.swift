import Combine
import Foundation

protocol EventSocket: AnyObject {
    var response: URLResponse? { get }
    var closeCode: URLSessionWebSocketTask.CloseCode { get }
    func open() async throws
    func receive() async throws -> URLSessionWebSocketTask.Message
    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?)
}

private final class EventSocketHandshake: NSObject, URLSessionWebSocketDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?
    private var cancelled = false

    func open(_ socket: URLSessionWebSocketTask) async throws {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let cancelled = lock.withLock {
                    if self.cancelled { return true }
                    self.continuation = continuation
                    return false
                }
                if cancelled { continuation.resume(throwing: CancellationError()) }
                else {
                    socket.delegate = self
                    socket.resume()
                }
            }
        } onCancel: {
            self.lock.withLock { self.cancelled = true }
            self.finish(.failure(CancellationError()))
            socket.cancel(with: .goingAway, reason: nil)
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        let completion = lock.withLock {
            let current = continuation
            continuation = nil
            return current
        }
        completion?.resume(with: result)
    }

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didOpenWithProtocol protocol: String?) {
        finish(.success(()))
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        finish(.failure(error ?? URLError(.networkConnectionLost)))
    }
}

extension URLSessionWebSocketTask: EventSocket {
    func open() async throws {
        let handshake = EventSocketHandshake()
        defer { withExtendedLifetime(handshake) {} }
        try await handshake.open(self)
    }
}

@MainActor
final class SafeYoloClient: ObservableObject {
    enum ConnectionState: String {
        case connecting = "Connecting…"
        case connected = "Connected"
        case reconnecting = "Reconnecting…"
        case eventsDisabled = "Live events disabled"
        case stopped = "Stopped"
    }

    @Published private(set) var connectionState = ConnectionState.connecting
    @Published private(set) var approvals: [ApprovalEvent] = []
    // Session projections of canonical records. Reconnect reads the host;
    // disappearance from the pending list alone never means approval.
    @Published private(set) var approvalOutcomes: [String: ApprovalResolution] = [:]
    @Published private(set) var unavailableApprovalOutcomes = Set<String>()
    @Published private(set) var agents: [AgentInfo] = []
    @Published private(set) var approvalObservation = ListObservation()
    @Published private(set) var agentObservation = ListObservation()
    @Published private(set) var securityEvents: [SecurityObservation] = []
    @Published private(set) var busyAgentIDs = Set<String>()
    @Published private(set) var pendingTerminalIDs = Set<String>()
    @Published private(set) var instanceID = ""
    @Published private(set) var hostUser: String?
    @Published private(set) var hostExecutable: String?
    @Published private(set) var hostConfigPath: String?
    @Published private(set) var hostRoot: String?
    @Published private(set) var webmitmURL: URL?
    @Published private(set) var webMITMKeyCopied = false
    @Published private(set) var requestErrors: [String: String] = [:]
    @Published private(set) var eventFeedGap: String?
    @Published private(set) var adminConnected = false
    @Published private(set) var supportReceipts: [SupportReceipt] = []
    @Published private(set) var supportReceiptTotal = 0
    @Published private(set) var supportReceiptOmitted = 0
    @Published private(set) var supportReadTimes: [String: Date] = [:]
    @Published private(set) var pendingSignals: [OperatorSignal] = []
    @Published private(set) var pendingSignalTotal = 0
    @Published private(set) var pendingSignalNext: String?
    @Published private(set) var observationDiagnostics: JSONValue?
    @Published private(set) var supportGrants: [JSONValue] = []
    @Published private(set) var operationalEvents: [OperatorEventEnvelope] = []
    @Published private(set) var eventEndpoint: InstanceInfo.EventEndpoint?

    var connectionSummary: String {
        if adminConnected && connectionState == .reconnecting {
            return "Admin API connected; live events unavailable"
        }
        return connectionState.rawValue
    }

    var connectionGuidance: String? {
        guard adminConnected, connectionState != .connected, connectionState != .stopped else { return nil }
        do {
            if eventEndpoint?.enabled == false {
                let configuration = hostConfigPath ?? hostRoot.map { $0 + "/config.toml" }
                guard let configuration else { throw ConnectionError.missingNativeInstallation }
                return """
                Instance \(instanceID): Admin API connected. Live events are disabled.
                On the selected host, set enabled = true in [command_centre] in \(configuration).
                Restart that instance to apply the change:
                \(try recoveryCommand("stop"))
                \(try recoveryCommand("start"))

                Restarting briefly interrupts agent networking and Coord. Agents stay running.
                """
            }
            if requestErrors["Live events"] != nil {
                return """
                Instance \(instanceID): Admin API connected, but the live-event connection failed.
                \(try recoveryCommand("doctor"))
                Doctor probes this instance's configuration, listeners and host prerequisites; it does not prove agent readiness.
                Check [command_centre], the event port, and the selected SSH tunnel or Tailnet forwarding.
                Copy Diagnostics includes the connection failure and retry history.
                """
            }
        } catch {
            return "Instance \(instanceID): recovery command unavailable. \(error.localizedDescription) Open Connection Settings to supply the missing remote context, or inspect the selected host's installation."
        }
        return nil
    }

    // Callers construct command words and shell quote any target values.
    func recoveryCommand(_ arguments: String) throws -> String {
        try installedHostCommand(arguments: arguments, remote: usesRemoteTerminal,
            terminalTarget: terminalTarget, adminURL: adminURL.absoluteString, hostUser: hostUser,
            hostExecutable: hostExecutable, hostRoot: hostRoot, hostConfigPath: hostConfigPath,
            transport: transport)
    }

    var diagnosticReport: String {
        let endpointState = eventEndpoint.map { "enabled=\($0.enabled), port=\($0.port.map(String.init) ?? "none")" }
            ?? "Not reported by this host (older backend)"
        let report = """
        \(diagnostics.report())
        Admin endpoint origin: \(ConnectionDiagnostics.endpoint(adminURL))
        Event endpoint origin: \(ConnectionDiagnostics.endpoint(eventsURL))
        Mode: \(isLocalConnection ? "local" : "remote or explicit endpoint")
        State: \(connectionSummary)
        Admin API authenticated: \(adminConnected)
        Host event listener: \(endpointState)
        \(agentObservation.summary("Configured agents", count: agents.count))
        \(approvalObservation.summary("Pending approvals", count: approvals.count))
        Current failed operations: \(requestErrors.keys.sorted().joined(separator: ", "))
        Feed gap: \(eventFeedGap ?? "None")
        Guidance: \(connectionGuidance ?? "None")
        Headers, credentials, URL paths/query/userinfo, and response bodies are excluded.
        """
        return token.isEmpty ? report : report.replacingOccurrences(of: token, with: "[redacted]")
    }

    var errorDetails: String? {
        guard !requestErrors.isEmpty else { return nil }
        return requestErrors.keys.sorted().map { "\($0):\n\(requestErrors[$0]!)" }.joined(separator: "\n\n")
    }

    var onNewApproval: ((ApprovalEvent) -> Void)?
    var onNewSecurityEvent: ((SecurityObservation) -> Void)?

    private let adminURL: URL
    private let eventsURL: URL
    private let token: String
    let expectedInstanceID: String
    private let session: URLSession
    private let isLocalConnection: Bool
    private let terminalTarget: String?
    private let transport: RemoteTransport
    private let usesRemoteTerminal: Bool
    private let makeEventSocket: (URLRequest) -> any EventSocket
    private let retryPause: (@MainActor () async throws -> Void)?
    private var diagnostics = ConnectionDiagnostics()
    private var webSocket: (any EventSocket)?
    private var connectionTask: Task<Void, Never>?
    private var knownApprovalIDs = Set<String>()
    private var knownSecurityEventIDs = Set<String>()
    private var stopping = false
    private var retrySeconds = 1
    private var supportObservers = 0
    private var supportRefreshTask: Task<Void, Never>?
    private var supportRefreshRequested = false
    private var pendingTerminals: [String: (Result<AgentInfo, Error>) -> Void] = [:]

    init(
        adminURL: String,
        eventsURL: String,
        token: String,
        expectedInstanceID: String,
        session: URLSession = .shared,
        isLocalConnection: Bool = false,
        terminalTarget: String? = nil,
        transport: RemoteTransport = .tailnet,
        usesRemoteTerminal: Bool? = nil,
        makeEventSocket: ((URLRequest) -> any EventSocket)? = nil,
        retryPause: (@MainActor () async throws -> Void)? = nil
    ) throws {
        guard let parsedAdminURL = URL(string: adminURL) else {
            throw ClientError.invalidURL(adminURL)
        }
        guard let parsedEventsURL = URL(string: eventsURL) else {
            throw ClientError.invalidURL(eventsURL)
        }
        self.adminURL = parsedAdminURL
        self.eventsURL = parsedEventsURL
        self.token = token
        self.expectedInstanceID = expectedInstanceID
        self.session = session
        self.isLocalConnection = isLocalConnection
        self.terminalTarget = terminalTarget
        self.transport = transport
        self.usesRemoteTerminal = usesRemoteTerminal ?? !["127.0.0.1", "localhost", "::1", "[::1]"].contains(parsedAdminURL.host ?? "")
        self.makeEventSocket = makeEventSocket ?? { session.webSocketTask(with: $0) }
        self.retryPause = retryPause
    }

    func start() {
        stopping = false
        retrySeconds = 1
        setConnectionState(.connecting)
        reconnectUntilAvailable()
    }

    func stop() {
        stopping = true
        adminConnected = false
        supportRefreshTask?.cancel()
        let cancelled = pendingTerminals.values
        pendingTerminals.removeAll()
        pendingTerminalIDs.removeAll()
        for completion in cancelled { completion(.failure(CancellationError())) }
        setConnectionState(.stopped)
        connectionTask?.cancel()
        connectionTask = nil
        webSocket?.cancel(with: .goingAway, reason: nil)
        webSocket = nil
    }

    private func reconnectUntilAvailable() {
        connectionTask?.cancel()
        webSocket?.cancel(with: .goingAway, reason: nil)
        webSocket = nil
        connectionTask = Task { [weak self] in
            guard let self else { return }
            while !Task.isCancelled, !stopping {
                diagnostics.attempts += 1
                let reconcileSupport = !adminConnected
                if await refreshInstance() {
                    if reconcileSupport { scheduleSupportRefresh() }
                    let approvalsReady = await refreshApprovals()
                    _ = await refreshAgents()
                    guard !Task.isCancelled, !stopping else { return }
                    if eventEndpoint?.enabled == false {
                        setRequestError("Live events", nil)
                        setConnectionState(.eventsDisabled)
                    } else if approvalsReady {
                        await connectEvents()
                    } else {
                        setConnectionState(.reconnecting)
                    }
                } else {
                    guard !Task.isCancelled, !stopping else { return }
                    setConnectionState(.reconnecting)
                }
                guard !Task.isCancelled, !stopping else { return }
                diagnostics.retries += 1
                // Every retry, including a successful HTTP snapshot followed by
                // a failed WebSocket, passes through this cancellable delay.
                do {
                    if let retryPause { try await retryPause() }
                    else { try await Task.sleep(for: .seconds(retrySeconds)) }
                    retrySeconds = min(retrySeconds * 2, 30)
                } catch { return }
            }
        }
    }

    private func setConnectionState(_ state: ConnectionState) {
        guard connectionState != state else { return }
        diagnostics.record("State: \(state.rawValue)")
        connectionState = state
        if state == .reconnecting || state == .stopped {
            approvalObservation.interrupted()
            agentObservation.interrupted()
        }
    }

    private func setRequestError(_ operation: String, _ error: Error?) {
        if let error { diagnostics.failure(operation, error: error) }
        let description = error?.localizedDescription
        guard requestErrors[operation] != description else { return }
        requestErrors[operation] = description
    }

    func resolve(
        _ event: ApprovalEvent,
        allow: Bool,
        option: String? = nil,
        completion: @escaping (Result<ResolutionResult, Error>) -> Void
    ) {
        Task {
            var approvalPath: String?
            do {
                let plan = try MutationPlan.forApproval(event, allow: allow, option: option)
                if plan.path.hasPrefix("/admin/approvals/") { approvalPath = plan.path }
                let data = try await request(path: plan.path, method: "POST", json: plan.payload,
                    timeout: event.approvalID != nil && event.approval.approvalType == "desktop_present" ? 150 : nil)
                let result: ResolutionResult
                if plan.path.hasPrefix("/admin/approvals/") {
                    let resolution = try JSONDecoder().decode(ApprovalResolution.self, from: data)
                    guard resolution.id == event.outcomeID, resolution.requestID == event.requestID, resolution.terminal else { throw ClientError.invalidResponse }
                    approvalOutcomes[resolution.id] = resolution
                    unavailableApprovalOutcomes.remove(resolution.id)
                    if let preview = resolution.operatorPreview, resolution.status == "approved", resolution.result?.status == "started" {
                        result = .desktop(preview)
                    } else {
                        result = .decided(resolution.display)
                    }
                } else {
                    result = .decided(allow ? "Allowed" : "Denied")
                }
                await refreshApprovals()
                setRequestError("Approval decision", nil)
                completion(.success(result))
            } catch {
                // The host may have committed before the connection failed.
                // Read once, and report its actual decision without replay.
                if adminConnected, !stopping, let path = approvalPath,
                   let outcome = try? await readApprovalOutcome(path),
                   outcome.id == event.outcomeID, outcome.requestID == event.requestID, outcome.terminal {
                    approvalOutcomes[outcome.id] = outcome
                    unavailableApprovalOutcomes.remove(outcome.id)
                    _ = await refreshApprovals()
                    setRequestError("Approval decision", nil)
                    completion(.success(.decided(outcome.display)))
                    return
                }
                setRequestError("Approval decision", error)
                completion(.failure(error))
            }
        }
    }

    func setRunning(
        _ agent: AgentInfo,
        running: Bool,
        interactive: Bool = false,
        completion: @escaping (Result<AgentInfo, Error>) -> Void
    ) {
        guard !busyAgentIDs.contains(agent.agentID) else { return }
        if !running {
            let cancelled = pendingTerminals.removeValue(forKey: agent.agentID)
            pendingTerminalIDs.remove(agent.agentID)
            cancelled?(.failure(CancellationError()))
        }
        busyAgentIDs.insert(agent.agentID)
        Task {
            defer { busyAgentIDs.remove(agent.agentID) }
            do {
                guard let encodedID = encodePathComponent(agent.agentID) else {
                    throw ClientError.invalidURL(agent.agentID)
                }
                let action = running ? (interactive ? "start-interactive" : "start") : "stop"
                let data = try await request(
                    path: "/admin/agents/\(encodedID)/\(action)",
                    method: "POST"
                )
                let updated = try JSONDecoder().decode(AgentInfo.self, from: data)
                let refreshed = await refreshAgents()
                setRequestError("Run or stop agent", nil)
                completion(.success(refreshed ? agents.first(where: { $0.agentID == updated.agentID }) ?? updated : updated))
            } catch {
                setRequestError("Run or stop agent", error)
                completion(.failure(error))
            }
        }
    }

    func runAndWaitForTerminal(
        _ agent: AgentInfo,
        completion: @escaping (Result<AgentInfo, Error>) -> Void
    ) {
        guard !pendingTerminalIDs.contains(agent.agentID) else { return }
        setRunning(agent, running: true) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error): completion(.failure(error))
            case .success(let updated):
                guard !self.stopping else { completion(.failure(CancellationError())); return }
                self.pendingTerminals[agent.agentID] = completion
                self.pendingTerminalIDs.insert(agent.agentID)
                self.finishPendingTerminals([updated])
            }
        }
    }

    private func finishPendingTerminals(_ inventory: [AgentInfo], completeInventory: Bool = false) {
        for (id, completion) in pendingTerminals {
            let agent = inventory.first { $0.agentID == id }
            if agent == nil && !completeInventory { continue }
            if let agent, !agent.attachable && ["starting", "launching", "restarting"].contains(agent.agentState) { continue }
            pendingTerminals.removeValue(forKey: id)
            pendingTerminalIDs.remove(id)
            if let agent, agent.attachable {
                completion(.success(agent))
            } else {
                let message = agent.map {
                    $0.error.flatMap { $0.isEmpty ? nil : $0 }
                        ?? "Agent \($0.name) is \($0.agentState), without an attachable terminal."
                } ?? "Agent \(id) is no longer listed by this SafeYolo host."
                completion(.failure(NSError(domain: "SafeYolo.Terminal", code: 1,
                    userInfo: [NSLocalizedDescriptionKey: message])))
            }
        }
    }

    func presentDesktop(
        for agent: AgentInfo,
        completion: @escaping (Result<DesktopPresentation, Error>) -> Void
    ) {
        guard !busyAgentIDs.contains(agent.agentID) else { return }
        busyAgentIDs.insert(agent.agentID)
        Task {
            defer { busyAgentIDs.remove(agent.agentID) }
            do {
                guard let encodedID = encodePathComponent(agent.agentID) else {
                    throw ClientError.invalidURL(agent.agentID)
                }
                let data = try await request(
                    path: "/admin/agents/\(encodedID)/desktop/present",
                    method: "POST"
                )
                let presentation = try JSONDecoder().decode(DesktopPresentation.self, from: data)
                setRequestError("Present desktop", nil)
                completion(.success(presentation))
            } catch {
                setRequestError("Present desktop", error)
                completion(.failure(error))
            }
        }
    }

    func clearSecurityEvents() {
        securityEvents = []
        knownSecurityEventIDs = []
    }

    func openWebMITM(copyKey: (String) -> Bool, openBrowser: (URL) -> Bool) throws {
        webMITMKeyCopied = false
        guard let url = webmitmURL else { throw WebMITMOpenError.unavailable }
        guard copyKey(token) else { throw WebMITMOpenError.clipboard }
        webMITMKeyCopied = true
        guard openBrowser(url) else { throw WebMITMOpenError.browser }
    }

    func clearEventFeedGap() {
        eventFeedGap = nil
    }

    @discardableResult
    func refreshInstance() async -> Bool {
        do {
            let data = try await request(path: "/admin/instance")
            let instance = try JSONDecoder().decode(
                InstanceInfo.self,
                from: data
            )
            let validatedID = try validatePinnedInstanceID(
                actual: instance.safeyoloInstanceID,
                expected: expectedInstanceID
            )
            if instanceID != validatedID { instanceID = validatedID }
            if hostUser != instance.hostUser { hostUser = instance.hostUser }
            if hostExecutable != instance.hostExecutable { hostExecutable = instance.hostExecutable }
            if hostRoot != instance.hostRoot { hostRoot = instance.hostRoot }
            if hostConfigPath != instance.hostConfigPath { hostConfigPath = instance.hostConfigPath }
            let freshWebURL = instance.webmitmURL.flatMap { URL(string: $0) }
            if webmitmURL != freshWebURL { webmitmURL = freshWebURL }
            if eventEndpoint != instance.commandCentreEvents { eventEndpoint = instance.commandCentreEvents }
            if !adminConnected { adminConnected = true }
            diagnostics.lastAdminSuccess = Date()
            setRequestError("Instance identity", nil)
            return true
        } catch {
            guard !Task.isCancelled else { return false }
            if adminConnected { adminConnected = false }
            setRequestError("Instance identity", error)
            return false
        }
    }

    @discardableResult
    func refreshApprovals(verifyInstance: Bool = false) async -> Bool {
        if verifyInstance, !(await refreshInstance()) {
            approvalObservation.failed("Selected instance could not be verified; this list was not refreshed.")
            return false
        }
        do {
            let data = try await request(path: "/admin/approvals")
            let fresh = try JSONDecoder().decode(PendingApprovals.self, from: data).approvals
            var ids = Set(approvalOutcomes.keys).union(unavailableApprovalOutcomes)
            for item in fresh {
                if let id = item.outcomeID { ids.insert(id) }
            }
            await refreshTrackedOutcomes(ids)
            if approvals != fresh { approvals = fresh }
            approvalObservation.succeeded()
            let newApprovals = fresh.filter { !knownApprovalIDs.contains($0.id) }
            knownApprovalIDs = Set(fresh.map(\.id))
            for approval in newApprovals {
                guard let id = approval.approvalID ?? approval.requestID, let encoded = encodePathComponent(id) else { continue }
                do {
                    let data = try await request(path: "/admin/approvals/\(encoded)/attention", method: "POST", json: [:])
                    let claim = try JSONDecoder().decode(ApprovalAttentionClaim.self, from: data)
                    if claim.notify { onNewApproval?(approval) }
                } catch {
                    // A lost claim reply must not repeat the interruption.
                    // The pending menu and explicit decisions remain available.
                    setRequestError("Approval attention", error)
                }
            }
            setRequestError("Pending approvals", nil)
            return true
        } catch {
            guard !Task.isCancelled else { return false }
            unavailableApprovalOutcomes.formUnion(approvalOutcomes.keys)
            approvalObservation.failed(error.localizedDescription)
            setRequestError("Pending approvals", error)
            return false
        }
    }

    func readExpiringAccess() async throws -> [ExpiringAccess] {
        guard await refreshInstance() else { throw ClientError.connectionUnavailable }
        let data = try await request(path: "/admin/expiring-access")
        return try JSONDecoder().decode(ExpiringAccess.Snapshot.self, from: data).items
    }

    func extendAccess(_ item: ExpiringAccess, seconds: Int) async throws -> ExpiringAccess.ExtensionResult {
        let data = try await request(path: "/admin/expiring-access", method: "POST",
                                     json: ["id": item.id, "revision": item.revision, "add_seconds": seconds])
        return try JSONDecoder().decode(ExpiringAccess.ExtensionResult.self, from: data)
    }

    private func refreshTrackedOutcomes(_ ids: Set<String>) async {
        let requests = ids.sorted().compactMap { id in
            encodePathComponent(id).map { (id, "/admin/approvals/\($0)") }
        }
        await withTaskGroup(of: (String, ApprovalResolution?).self) { group in
            var remaining = requests.makeIterator()
            func scheduleNext() {
                guard let (id, path) = remaining.next() else { return }
                group.addTask { [self] in (id, try? await readApprovalOutcome(path)) }
            }
            // Limit foreground reads on the selected instance, including remote links.
            for _ in 0..<4 { scheduleNext() }
            while let (id, outcome) = await group.next() {
                if let outcome, outcome.id == id {
                    approvalOutcomes[id] = outcome
                    unavailableApprovalOutcomes.remove(id)
                } else {
                    unavailableApprovalOutcomes.insert(id)
                }
                scheduleNext()
            }
        }
    }

    private func readApprovalOutcome(_ path: String) async throws -> ApprovalResolution {
        let data = try await request(path: path)
        return try JSONDecoder().decode(ApprovalResolution.self, from: data)
    }

    @discardableResult
    func refreshAgents(verifyInstance: Bool = false) async -> Bool {
        if verifyInstance, !(await refreshInstance()) {
            agentObservation.failed("Selected instance could not be verified; this list was not refreshed.")
            return false
        }
        do {
            let data = try await request(path: "/admin/agents")
            let fresh = try JSONDecoder().decode(AgentInventory.self, from: data).agents
            if agents != fresh { agents = fresh }
            agentObservation.succeeded()
            finishPendingTerminals(agents, completeInventory: true)
            setRequestError("Agent status", nil)
            return true
        } catch {
            guard !Task.isCancelled else { return false }
            agentObservation.failed(error.localizedDescription)
            setRequestError("Agent status", error)
            return false
        }
    }

    private func connectEvents() async {
        guard !stopping, !Task.isCancelled else {
            return
        }
        var request = URLRequest(url: eventsURL)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let socket = makeEventSocket(request)
        diagnostics.socketAttempts += 1
        webSocket = socket
        defer {
            socket.cancel(with: .goingAway, reason: nil)
            if webSocket === socket { webSocket = nil }
        }
        do {
            // didOpen confirms the authenticated HTTP upgrade. Waiting for a
            // pong before receiving can stall Foundation's WebSocket task.
            try await socket.open()
            guard !stopping, !Task.isCancelled, webSocket === socket else { return }
            diagnostics.lastEventSuccess = Date()
            // The listener registers before the handshake completes. Re-read the
            // pending list so an approval created after the earlier snapshot
            // but before this handshake cannot fall between both channels.
            guard await refreshApprovals() else { throw ClientError.invalidResponse }
            guard !stopping, !Task.isCancelled, webSocket === socket else { return }
            retrySeconds = 1
            setConnectionState(.connected)
            scheduleSupportRefresh()
            if eventFeedGap != nil {
                eventFeedGap = "Live event feed reconnected after a gap; events during the gap may be missing."
            }
            setRequestError("Live events", nil)
            try await receiveEvents(from: socket)
        } catch {
            guard !stopping, !Task.isCancelled, webSocket === socket else { return }
            if let response = socket.response as? HTTPURLResponse {
                diagnostics.record("WebSocket HTTP status: \(response.statusCode)")
            }
            if socket.closeCode != .invalid {
                diagnostics.record("WebSocket close code: \(socket.closeCode.rawValue)")
            }
            setConnectionState(.reconnecting)
            if diagnostics.lastEventSuccess != nil {
                let gap = "Live event feed interrupted; events during this gap may be missing."
                if eventFeedGap != gap { eventFeedGap = gap }
            }
            setRequestError("Live events", error)
        }
    }

    private func receiveEvents(from socket: any EventSocket) async throws {
        while !stopping, !Task.isCancelled, webSocket === socket {
            let message = try await socket.receive()
            try Task.checkCancellation()
            let data: Data
            switch message {
            case .data(let value): data = value
            case .string(let value): data = Data(value.utf8)
            @unknown default: continue
            }
            try await ingestOperatorEventData(data)
            diagnostics.lastEventReceived = Date()
        }
    }

    func ingestOperatorEventData(_ data: Data) async throws {
        if let control = try JSONSerialization.jsonObject(with: data) as? [String: Any],
           control["type"] as? String == "operator_state" {
            if control["log"] as? String == "unavailable" {
                eventFeedGap = "Recorded event feed unavailable. Pending state does not prove JSONL delivery."
            } else if let gap = control["history_gap"] as? String {
                eventFeedGap = "Recorded event history gap: \(gap). Current-state refresh does not replay history."
            } else if eventFeedGap?.hasPrefix("Recorded event feed unavailable.") == true {
                eventFeedGap = "Recorded event feed recovered. History during the interruption may be missing."
            }
            scheduleSupportRefresh()
            // The canonical list retains attention claims and suppression.
            // Recovery only reads existing requests; it never resubmits them.
            guard await refreshApprovals() else { throw ClientError.invalidResponse }
            return
        }
        let event = try JSONDecoder().decode(OperatorEventEnvelope.self, from: data)
        if event.event == "agent.operational" || event.event.hasPrefix("agent.support_operation_") {
            let owner = event.details?["reference"]?.fields?["instance_id"]?.text ?? event.details?["instance_id"]?.text
            guard owner == expectedInstanceID else { throw ClientError.invalidResponse }
        }
        if event.needsApproval || event.event.hasPrefix("admin.") || event.event == "agent.network_action_prepared" {
            guard await refreshApprovals() else {
                throw ClientError.invalidResponse
            }
        }
        if event.event.hasPrefix("agent.") && event.event != "agent.operational"
            && !event.event.hasPrefix("agent.support_operation_") {
            _ = await refreshAgents()
        }
        if event.event == "agent.operational" || event.event.hasPrefix("agent.support_operation_") {
            if !operationalEvents.contains(where: { $0.eventID != nil && $0.eventID == event.eventID }) {
                operationalEvents.insert(event, at: 0)
                operationalEvents = Array(operationalEvents.prefix(100))
            }
        }
        if event.event == "agent.operational" || event.event.hasPrefix("agent.support_operation_")
            || event.event.hasPrefix("admin.") || event.event.hasPrefix("coord.signal") {
            scheduleSupportRefresh()
        }
        if event.isSecurityObservation {
            recordSecurityEvent(event)
        }
    }

    func beginSupportObservation() {
        supportObservers += 1
        scheduleSupportRefresh()
    }

    func endSupportObservation() {
        supportObservers = max(0, supportObservers - 1)
        if supportObservers == 0 {
            supportRefreshTask?.cancel()
        }
    }

    private func scheduleSupportRefresh() {
        guard supportObservers > 0, !stopping else { return }
        supportRefreshRequested = true
        guard supportRefreshTask == nil else { return }
        supportRefreshTask = Task { [weak self] in
            guard let self else { return }
            defer {
                supportRefreshTask = nil
                if supportRefreshRequested, supportObservers > 0, !stopping { scheduleSupportRefresh() }
            }
            while supportRefreshRequested, !Task.isCancelled, !stopping {
                supportRefreshRequested = false
                do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
                await refreshSupport()
            }
        }
    }

    func refreshSupport() async {
        guard !stopping, await refreshInstance() else { return }
        _ = await refreshAgents()
        await refreshSupportReceipts()
        await refreshSupportGrants()
        await refreshPendingSignals()
        await refreshObservationDiagnostics()
    }

    func refreshSupportReceipts() async {
        do {
            let data = try await request(path: "/admin/support-operations/list", method: "POST", json: ["limit": 100])
            let page = try JSONDecoder().decode(SupportReceiptPage.self, from: data)
            _ = try validatePinnedInstanceID(actual: page.instanceID, expected: expectedInstanceID)
            guard page.receipts.allSatisfy({ $0.instanceID == expectedInstanceID }) else { throw ClientError.invalidResponse }
            supportReceipts = page.receipts
            supportReceiptTotal = page.total
            supportReceiptOmitted = page.omitted
            supportReadTimes["Support receipts"] = Date()
            setRequestError("Support receipts", nil)
        } catch {
            guard !Task.isCancelled else { return }
            setRequestError("Support receipts", error)
        }
    }

    func refreshSupportGrants() async {
        do {
            guard await refreshInstance() else { throw ClientError.connectionUnavailable }
            let data = try await request(path: "/admin/support-grants")
            let value = try JSONDecoder().decode(JSONValue.self, from: data)
            _ = try validatePinnedInstanceID(actual: value.fields?["instance_id"]?.text ?? "", expected: expectedInstanceID)
            guard let grants = value.fields?["grants"]?.values else { throw ClientError.invalidResponse }
            supportGrants = grants
            supportReadTimes["Support grants"] = Date()
            setRequestError("Support grants", nil)
        } catch {
            guard !Task.isCancelled else { return }
            setRequestError("Support grants", error)
        }
    }

    func refreshPendingSignals(after: String? = nil) async {
        do {
            guard await refreshInstance() else { throw ClientError.connectionUnavailable }
            let query = after.flatMap(encodePathComponent).map { "?after=\($0)" } ?? ""
            let data = try await request(path: "/admin/coord/signals" + query)
            let page = try JSONDecoder().decode(OperatorSignalPage.self, from: data)
            if after == nil { pendingSignals = page.items }
            else {
                for signal in page.items {
                    pendingSignals.removeAll { $0.signalID == signal.signalID }
                    pendingSignals.append(signal)
                }
            }
            pendingSignalTotal = page.total
            pendingSignalNext = page.nextAfter
            supportReadTimes["Pending human signals"] = Date()
            setRequestError("Pending human signals", nil)
        } catch {
            guard !Task.isCancelled else { return }
            setRequestError("Pending human signals", error)
        }
    }

    func refreshObservationDiagnostics() async {
        do {
            guard await refreshInstance() else { throw ClientError.connectionUnavailable }
            let data = try await request(path: "/admin/coord/diagnostics")
            let value = try JSONDecoder().decode(JSONValue.self, from: data)
            guard value.fields?["observations"]?.values != nil else { throw ClientError.invalidResponse }
            observationDiagnostics = value
            supportReadTimes["Observation sources"] = Date()
            setRequestError("Observation sources", nil)
        } catch {
            guard !Task.isCancelled else { return }
            setRequestError("Observation sources", error)
        }
    }

    func readSupportReceipt(_ receipt: SupportReceipt, includeOutput: Bool = false) async throws -> SupportReceiptDetail {
        guard receipt.instanceID == expectedInstanceID else { throw ClientError.connectionUnavailable }
        let data = try await request(path: "/admin/support-operations/read", method: "POST", json: [
            "operation_id": receipt.operationID, "initiator": receipt.initiator,
            "include_output": includeOutput, "current": true
        ])
        let detail = try JSONDecoder().decode(SupportReceiptDetail.self, from: data)
        guard detail.receipt.id == receipt.id, detail.receipt.targetID == receipt.targetID,
              detail.outputIncluded == includeOutput else { throw ClientError.invalidResponse }
        return detail
    }

    func readOperatorSignal(_ signal: OperatorSignal) async throws -> JSONValue {
        guard let id = encodePathComponent(signal.signalID), await refreshInstance() else { throw ClientError.connectionUnavailable }
        let data = try await request(path: "/admin/coord/signals/\(id)?revision=\(signal.revision)")
        let value = try JSONDecoder().decode(JSONValue.self, from: data)
        guard let observed = value.fields?["signal"]?.fields,
              observed["signal_id"]?.text == signal.signalID,
              observed["room_id"]?.text == signal.roomID,
              observed["revision"] == .number(Double(signal.revision)) else { throw ClientError.invalidResponse }
        return value
    }

    func readSupportAuthority(grant: String) async throws -> JSONValue {
        guard let name = encodePathComponent(grant) else { throw ClientError.invalidResponse }
        let data = try await request(path: "/admin/support-grants/\(name)/report", method: "POST", json: [:])
        return try JSONDecoder().decode(JSONValue.self, from: data)
    }

    private func recordSecurityEvent(_ event: OperatorEventEnvelope) {
        if let eventID = event.eventID {
            guard !knownSecurityEventIDs.contains(eventID) else { return }
            knownSecurityEventIDs.insert(eventID)
        }
        if let index = securityEvents.firstIndex(where: { $0.id == event.coalescingKey }) {
            securityEvents[index].observe(event)
            return
        }
        let observation = SecurityObservation(event)
        securityEvents.insert(observation, at: 0)
        onNewSecurityEvent?(observation)
    }

    private func request(
        path: String,
        method: String = "GET",
        json: [String: Any]? = nil,
        timeout: TimeInterval? = nil
    ) async throws -> Data {
        try Task.checkCancellation()
        if method == "POST" {
            guard !stopping, await refreshInstance(), !stopping else { throw ClientError.connectionUnavailable }
        }
        guard let url = URL(string: path, relativeTo: adminURL)?.absoluteURL else {
            throw ClientError.invalidURL(path)
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        if method == "POST" && path.hasPrefix("/admin/agents/") {
            request.timeoutInterval = 130
        }
        if let timeout { request.timeoutInterval = timeout }
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let json {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: json)
        }
        let (data, response) = try await session.data(for: request)
        try Task.checkCancellation()
        guard let httpResponse = response as? HTTPURLResponse else {
            throw ClientError.invalidResponse
        }
        guard (200..<300).contains(httpResponse.statusCode) else {
            let message = (try? JSONSerialization.jsonObject(with: data) as? [String: String])?["error"]
                ?? String(data: data, encoding: .utf8)
                ?? "request failed"
            throw ClientError.requestFailed(httpResponse.statusCode, message)
        }
        return data
    }
}
