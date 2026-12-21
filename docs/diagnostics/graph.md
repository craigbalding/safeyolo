# Doctor decisions and request evidence

<!-- Generated with python3 docs/diagnostics/generate.py -->

## Service offers

Doctor checks configuration, policy, trust, tokens, audit storage and proxy ownership first.
The [live decision](../../proxy/src/host_doctor/recovery.rs) runs again after approval.
If graceful shutdown times out, Doctor asks separately before a forced restart.
Approval repeats the live checks for the same proxy. NATS and sandboxes stay running.
A listener timeout means every configured socket timed out. An inaccessible socket leaves the result unknown.
For a verified absence the listener check is inapplicable. Any unmatched combination withholds the offer.

```mermaid
flowchart LR
    connection_refused["Admin connection refused"] -->|Proxy absent| start["Review start"]
    missing_readiness["Admin missing readiness"] -->|Proxy absent| start["Review start"]
    connection_refused["Admin connection refused"] -->|Owned proxy and all listeners timed out| restart["Review restart"]
    missing_readiness["Admin missing readiness"] -->|Owned proxy and all listeners timed out| restart["Review restart"]
    timeout["Admin timeout"] -->|Owned proxy and all listeners timed out| restart["Review restart"]
```

## Request observations

Each [observation](../../proxy/src/audit/diagnostic.rs) describes one recorded event. Match instance, runtime,
request and any agent and sandbox identifiers. Check the timestamp and collection gaps.
A missing record leaves the cause unknown. Historical records never authorize a service action.

| Finding | Next check |
|---|---|
| `missing_context` | Check the required test context. |
| `malformed_context` | Correct the test context format. |
| `auth_missing` | Check that the client sends Bearer authorization to the Agent API. |
| `auth_rejected` | Check the Agent API authorization for this instance. |
| `admin_denied` | Check the destination and port. |
| `gateway_denied` | Inspect the local service gateway decision. |
| `circuit_blocked` | Check the current circuit state and the preceding failures for this destination. |
| `gateway_unavailable` | Inspect the local gateway condition before considering another attempt. |
| `coord_send_received` | The authenticated request reached the local handler. Check publication progress for this request before drawing conclusions about delivery. |
| `coord_publication` | Compare the message ID and sequence with retained room history. An acknowledgement cannot confirm peer visibility. |
| `agent_unavailable` | Check the local Agent API operation and its dependencies. |
| `proxy_error` | Check the first failure and whether the proxy received upstream headers. |
| `policy_unresolved` | Check which named policy check could not complete. |
| `denied` | Inspect the named local control and its decision. |
| `approval` | Check current approval state before retrying. |
| `budget` | Check the named control's budget and retry delay. |
| `failure` | Inspect the first recorded failure stage and category. |
| `upstream` | Compare upstream and prepared status for this attempt. |
| `prepared` | Find the scoped decision. Prepared status alone cannot identify the cause. |
| `progress` | Compare body and protocol state with client completion evidence. |
| `unknown` | Check pending traffic and available client evidence. |

## Access decisions

Doctor, logs request and agent explain share these [rules](../../proxy/src/audit/diagnostic/access.json).
Use the diagnosis for the exact request. An approval requirement alone cannot establish
whether the request is still pending. A parent CONNECT refusal can precede a client 502.

| Result | Meaning | Next check |
|---|---|---|
| `context.missing` | SafeYOLO required test context for this request and found none. | Supply X-SafeYolo-Test-Context with the run and agent identifiers. The test identifier is optional. |
| `context.malformed` | SafeYOLO rejected malformed test context. | Use the format run=R1;agent=A1 for X-SafeYolo-Test-Context, substituting the actual identifiers. The test field is optional. |
| `network.approval` | SafeYOLO's network guard required approval for this destination. | Check current approvals for this agent, destination and port. |
| `credential.approval` | SafeYOLO's credential guard required approval for this request. | Check current approvals for this agent, credential type and destination. |
| `gateway.approval` | SafeYOLO's service gateway required approval for a risky route. | Check current approvals for this agent, service, method and path. |
| `admin.denied` | SafeYOLO refused access to a protected local port. | Check the destination, port and configured parent proxy route. |
| `network.denied` | SafeYOLO's network guard denied this request. | Verify the destination spelling and port against the agent's network policy. |
| `credential.denied` | SafeYOLO's credential guard denied this request. | Check the guard's decision and the credential policy for this destination. |
| `scanner.request` | SafeYOLO's pattern scanner blocked a match in the request. | Check the matching request rule and the location it flagged. |
| `scanner.request_error` | SafeYOLO blocked the request because the pattern scanner could not inspect it. | Check the scanner failure and the request encoding. |
| `scanner.response` | SafeYOLO's pattern scanner blocked a match in the upstream response. | Check the matching response rule. Verify the operation's outcome before repeating a write. |
| `scanner.response_error` | SafeYOLO blocked the upstream response because the pattern scanner could not inspect it. | Check the response encoding. Verify the operation's outcome before repeating a write. |
| `gateway.denied` | SafeYOLO's service gateway denied this request. | Compare the requested service, method and path with the agent's capability and contract. |
| `gateway.challenge` | SafeYOLO's service gateway challenged a route that lacked permission. | Review the route challenge and its current status before requesting an exception. |
| `gateway.auth_required` | SafeYOLO's service gateway required gateway authentication. | Check the service endpoint and this agent's gateway authorization. |
| `gateway.invalid_token` | SafeYOLO's service gateway rejected the gateway token selection. | Check that the client selects one scoped gateway token for this service. |
| `gateway.credential_missing` | SafeYOLO's service gateway could not find the selected credential in the vault. | Check the service's credential reference against the host instance's vault entries. |
| `gateway.injection_failed` | SafeYOLO's service gateway could not inject the service credential. | Check the service authentication settings and the selected credential on the host. |
| `gateway.vault_locked` | The host credential vault was locked when SafeYOLO tried to access it. | Check the selected instance's vault on the host. If still locked, use safeyolo credentials unlock. |
| `gateway.vault_absent` | SafeYOLO's service gateway found no credential vault for this instance. | Check the host instance and its credential storage configuration. |
| `gateway.vault_unavailable` | SafeYOLO's service gateway could not load the vault. Its lock state is unknown. | Check the selected instance's credential storage and host diagnostics. |
| `gateway.provider_failed` | SafeYOLO's service gateway could not resolve the external credential. | Check the credential reference and the provider's availability on the host. |
| `gateway.refresh_failed` | SafeYOLO's service gateway could not complete credential refresh. | Check the service account's authorization and refresh configuration on the host. |
| `agent_api.missing` | SafeYOLO's local Agent API did not receive the required Bearer authentication. | Check that the client uses the Agent API token for this instance. |
| `agent_api.rejected` | SafeYOLO's local Agent API rejected the supplied token. | Check that the client uses the current Agent API token for this instance. |
| `agent_api.denied` | SafeYOLO's local Agent API returned HTTP 403. | Check the caller's identity and permissions for this Agent API operation. |
| `parent.407` | The parent proxy returned HTTP 407 during CONNECT. | Check the parent proxy's authentication requirements and the configured proxy route. |
| `upstream.401` | SafeYOLO received HTTP 401 upstream. An intermediary may have sent it. | Check which upstream hop requested authentication and which account the request used. |
| `upstream.403` | SafeYOLO received HTTP 403 upstream. An intermediary may have sent it. | Check the upstream access policy for this account and operation. |
| `upstream.407` | SafeYOLO received HTTP 407 upstream. The record does not identify which proxy requested authentication. | Check the upstream proxy route and its authentication requirements. |
| `upstream.428` | SafeYOLO received HTTP 428 upstream. An intermediary may have sent it. | Check the upstream precondition for this operation. Verify the outcome before repeating a write. |
| `unresolved.access` | The recorded evidence is insufficient to identify the cause. | Check the upstream status, first failure and local decisions for this request. |
| `conflict.access` | The request records conflict. The cause is uncertain. | Compare the flow, decisions and first failure for this request before retrying. |

## Server and transport failures

The [server rules](../../proxy/src/audit/diagnostic/server.json) use recorded decisions and the first failure stage.
The access rules above handle credential injection, response scanning and parent authentication.
A recorded circuit state can change. Check the current state before acting.

| Result | Meaning | Next check |
|---|---|---|
| `upstream.502` | SafeYOLO received HTTP 502 upstream. An intermediary may have sent it. | Check the upstream gateway's connection to its next hop. Verify the operation's outcome before repeating a write. |
| `upstream.503` | SafeYOLO received HTTP 503 upstream. An intermediary may have sent it. | Check upstream availability and any Retry-After header. Verify the operation's outcome before repeating a write. |
| `upstream.504` | SafeYOLO received HTTP 504 upstream. An intermediary may have sent it. | Compare the upstream gateway's timeout with the operation's duration. Verify the outcome before repeating a write. |
| `circuit.open` | SafeYOLO's circuit breaker blocked this request while the circuit was open. | Check the destination's current circuit state and the failures that preceded this request. |
| `circuit.half_open` | SafeYOLO's circuit breaker blocked this request while the circuit was half-open. | Check the destination's current circuit state and its limit on half-open requests. |
| `agent_api.unavailable` | SafeYOLO's local Agent API returned an error for this operation. | Check the Agent API configuration and the proxy diagnostics for this instance. |
| `coord.unavailable` | The local Agent API reported that Coord was unavailable for this request. | Check the selected instance with safeyolo coord status and safeyolo doctor. |
| `coord.publish_conflict` | The recorded send and request evidence disagree. A final HTTP error cannot rule out an earlier publication. | Compare the scoped publication records with retained room history. Do not resend automatically. |
| `coord.publish_interrupted` | The local send was interrupted before the proxy started publishing. | Check the sender for separate attempts before deciding whether to send again. |
| `coord.acknowledged` | JetStream acknowledged the message before processing was interrupted. | Check retained room history by sequence and message ID. Confirm peer visibility separately. Do not resend automatically. |
| `coord.attention_incomplete` | JetStream acknowledged the message but attention processing was incomplete. | Check the retained message and attention state separately. Do not resend the message to repair attention. |
| `coord.publish_unknown` | The local Agent API could not confirm whether Coord accepted the message. | Check the room's retained history for the message and its sender. Do not resend automatically. |
| `proxy.response_failed` | SafeYOLO received upstream response headers, then prepared a local HTTP 502 error. | Check response progress and verify the operation's outcome before repeating a write. |
| `gateway.configuration` | SafeYOLO's service gateway reported a configuration error. | Check the service definition and the catalog loaded by this proxy. |
| `gateway.compatibility` | SafeYOLO's service gateway reported a compatibility error. | Compare the request's method and path with the active service contract. |
| `gateway.identity_unavailable` | SafeYOLO's service gateway could not establish the caller's identity. | Check the caller's agent identity in the active service configuration. |
| `gateway.approval_identity` | SafeYOLO could not establish the identity needed for gateway approval. | Check this agent's identity and the approval records for this request. |
| `gateway.body_unavailable` | SafeYOLO's service gateway lacked the complete body required by the service contract. | Check how the client sends the request body and which body fields the contract requires. |
| `gateway.docker_reconciliation` | SafeYOLO's service gateway found a pending Docker project operation. | Compare the pending operation with the project's Docker resources before making another change. |
| `gateway.docker_outcome_unknown` | SafeYOLO's service gateway could not confirm the Docker operation's outcome. | Inspect the affected Docker resources and reconcile the original operation before repeating it. |
| `policy.unresolved` | SafeYOLO could not resolve a named policy check. | Compare the named check's evidence with the active policy and this agent's current authorization. |
| `parent.http_refusal` | The parent proxy refused the CONNECT request. | Check the parent's recorded HTTP status and its CONNECT policy for this destination and port. |
| `transport.timeout` | SafeYOLO recorded a transport timeout. | Check reachability and elapsed time at the recorded failure stage. Verify the outcome before repeating a write. |
| `transport.refused` | SafeYOLO recorded a refused connection. | Check the address, port and listening service at the recorded hop. |
| `transport.unreachable` | The proxy host reported an unreachable host or network during TCP connection setup. | Check the route from the proxy host to the recorded hop. For a parent connection, check the parent proxy address. |
| `transport.reset` | SafeYOLO recorded a connection reset. | Check the peer's connection records at the failure stage. Verify the outcome before repeating a write. |
| `transport.dns` | SafeYOLO recorded a failure during name resolution. | Check the configured route and whether the proxy host can resolve the next hop's name. |
| `transport.parent` | SafeYOLO recorded a failure connecting to the parent proxy. | Check the configured parent proxy address and port from the proxy host. |
| `transport.connect` | SafeYOLO recorded a failure opening a direct connection. | Check the destination address and port from the proxy host. |
| `transport.certificate` | SafeYOLO could not validate the upstream TLS certificate. | Compare the certificate name and chain at the recorded hop with the name and trusted issuers used by the proxy. |
| `transport.client_trust` | The client sent an unknown certificate authority alert during TLS negotiation with SafeYOLO. | Compare the trust store used by this client with the public CA certificate for this SafeYOLO instance. |
| `transport.proxy_ca` | SafeYOLO could not use its certificate authority (CA) to prepare the client connection. | Check this instance's configured CA and compare its validity dates with the proxy host clock. |
| `transport.certificate_setup` | SafeYOLO could not prepare the TLS certificate or server settings for the client. | Check the requested hostname and the proxy's certificate issuance errors for this CONNECT request. |
| `transport.client_tls` | TLS negotiation between the client and SafeYOLO failed. The cause is uncertain. | Compare the client's TLS error and requested hostname with the proxy records for this CONNECT request. |
| `transport.tls` | SafeYOLO recorded a failure during TLS negotiation. | Check the TLS settings and handshake records for the affected hop. |
| `transport.http` | SafeYOLO recorded an HTTP transport error. | Compare the protocol and connection records at the failure stage. Verify the operation's outcome before repeating a write. |
| `transport.provider` | SafeYOLO recorded a failure connecting to the service provider. | Check the configured provider endpoint and the provider's availability. |
| `unresolved.server` | The recorded evidence is insufficient to identify the cause. | Check the upstream status, first failure and local decisions for this request. Verify the outcome before repeating a write. |
| `conflict.server` | The request records conflict. The cause is uncertain. | Compare the flow, decisions and first failure for this request. Verify the outcome before repeating a write. |

## Request and response progress

Use [recorded progress](../../proxy/src/audit/diagnostic/progress.json) with the client’s completion signal.
A previous observation cannot establish that the request is still waiting.

| Result | Meaning | Next check |
|---|---|---|
| `pending.request` | The request was pending. Its upstream stage was unknown. | Check the client's upload and the current approvals for this agent. |
| `pending.connection` | Connection setup was observed. HTTP sending had yet to start. | Check the route and connection timing for this request. A connection attempt cannot confirm origin receipt. |
| `pending.headers` | HTTP sending began. No response headers had been observed. | Check whether the upload finished and compare the upstream log with the client deadline. |
| `pending.body` | Response headers arrived. The response body was still pending. | Compare the recorded body progress with the client's last received event. |
| `waiting.body` | The proxy was waiting for the first upstream body bytes at the recorded time. | Check the latest traffic for this request and the upstream time to first data. |
| `waiting.stream` | Upstream data arrived, then the proxy waited for more at the recorded time. | Check for later progress and compare the stream's expected pauses with the client timeout. |
| `response.empty` | HTTP 200 completed with zero observed body bytes. Application completion is unknown. | Check whether the request expected a body and whether the client recorded a completion event. |
| `response.aborted` | The upstream HTTP response ended before protocol completion. | Check the upstream stream ending and the client's last event before repeating the operation. |
| `response.downstream_released` | The downstream body was released before its end. Client receipt is unknown. | Check for a client disconnect, cancellation or deadline and reconcile the operation before retrying. |
| `response.body_error` | The proxy encountered a body error while serving the client. | Compare upstream protocol completion with the last event the client received. |
| `unresolved.progress` | The recorded progress leaves HTTP completion uncertain. | Check the scoped flow and the client's last event before retrying. |
| `conflict.progress` | The recorded progress conflicts with other evidence for this attempt. | Inspect the scoped request, connection identity and response records before drawing conclusions. |

## HTTP 429

Doctor and agent explain use the same [rules](../../proxy/src/audit/diagnostic/http429.json).
Match instance, runtime, request, agent and sandbox run. A guard can enforce several limits.
The table lists recorded decisions. None authorizes a restart.

| Result | Meaning |
|---|---|
| `network.budget` | SafeYOLO's network guard blocked this request. |
| `credential.budget` | SafeYOLO's credential guard blocked this request. |
| `upstream.429` | SafeYOLO received HTTP 429 upstream and prepared HTTP 429. An intermediary may have sent it. |
| `unresolved.429` | SafeYOLO prepared HTTP 429. The available evidence does not identify the cause. |
| `conflict.429` | The records for this HTTP 429 conflict. The cause is uncertain. |

| Budget | Scope | Next check |
|---|---|---|
| `network_request` | `global` | Compare request rates across destinations with the global request budget. |
| `network_request` | `destination` | Check the request budget and recent calls to this destination. |
| `network_request` | `destination_port` | Compare calls to this destination and port with the matching request budget. |
| `network_connect` | `global` | Check for repeated tunnel attempts across destinations. |
| `network_connect` | `destination` | Compare tunnel attempts to this destination with its CONNECT budget. |
| `network_connect` | `destination_port` | Check the CONNECT budget and tunnel attempts for this destination and port. |
| `credential_use` | `destination_credential_type` | Compare recent uses of this credential type at this destination with its budget. |

## Live checks

| Check ID | Operator label |
|---|---|
| `config` | Configuration |
| `policy` | Saved policy |
| `active_policy` | Active policy |
| `certificate` | TLS certificate |
| `trust` | Upstream CA trust |
| `tokens` | Local API tokens |
| `linux` | Linux runtime and namespaces |
| `guest` | Guest inputs |
| `storage` | Local storage |
| `resources` | Host resources |
| `sandbox` | Sandbox connectivity |
| `logs` | Local logs |
| `flows` | Retained flow store |
| `process` | Proxy process |
| `admin` | Admin API and runtime identity |
| `pipeline` | Request pipeline and egress controls |
| `coord` | Coord message plane |
| `credentials` | Credential store |
| `approvals` | Pending approvals |
| `traffic` | Live traffic view |
| `agents` | Agent runtimes |
| `helper` | Virtualization helper |
| `helper_identity` | Virtualization helper identity |
| `terminal` | Interactive terminal |
| `serving` | Proxy availability for running agents |

## Trace classifications

The [trace classifier](../../proxy/src/request_trace/triage.rs) supplies these node IDs to Doctor and the agent skill.

- `cls.credguard_trace_detected`
- `cls.credguard_trace_error`
- `cls.credguard_trace_no_detection`
- `cls.credguard_trace_not_loaded`
- `cls.credguard_trace_policy_disabled`
- `cls.credguard_trace_prior_response`
- `cls.trace_bypassed_control_disabled`
- `cls.trace_bypassed_policy_disabled`
- `cls.trace_bypassed_prior_response`
- `cls.trace_error`
- `cls.trace_evaluated_normal`
- `cls.trace_not_loaded`
- `cls.trace_truncated`
