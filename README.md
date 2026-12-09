# Burp MCP Server

Burp Suite extension that exposes an MCP server, letting LLM-powered tools interact with Burp's proxy, scanner, and intercept features.

## Features

- MCP tools for HTTP requests, proxy history, encoding, scanner, Collaborator, intercept, config, editor, Repeater/Intruder, and optional Rotator domain mappings, AWS gateway creation, inventory, testing and cleanup
- **Agent intercept** — hold Burp Proxy traffic so the MCP client can inspect, modify, forward, or drop requests and responses
- **Streamable HTTP transport** on configurable host:port (default `127.0.0.1:9876`)
- Tool-call approvals are left to your MCP client. [Domain mapping changes](#rotator-domain-mappings), [gateway creation](#gateway-creation) and [gateway cleanup](#aws-gateway-inventory-and-cleanup) apply directly, with no prompt in Burp, once the Rotator's opt-ins are switched on.
- **Auto-restart** — the server restarts automatically when you change the bind host or port

## Requirements

- Burp Suite (Community or Professional)
- Java 21+

## Installation

### Download

Grab the latest JAR from `build/libs/`, or build from source:

```bash
./gradlew shadowJar
```

The output JAR is `build/libs/burp-mcp-server-1.0.0.jar`.

### Load in Burp

1. Open Burp Suite
2. Go to **Extensions → Add**
3. Set Extension type to **Java**
4. Select the JAR file
5. Click **Next** — the MCP tab will appear

## MCP Client Setup

The MCP server listens at `http://<host>:<port>/mcp` (default `http://127.0.0.1:9876/mcp`).

### Claude Code CLI

```bash
claude mcp add --transport http burp http://127.0.0.1:9876/mcp
```

### .mcp.json

Add to your project's `.mcp.json`:

```json
{
  "mcpServers": {
    "burp": {
      "type": "http",
      "url": "http://127.0.0.1:9876/mcp"
    }
  }
}
```

### Claude Desktop

Add to your Claude Desktop config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "burp": {
      "type": "http",
      "url": "http://127.0.0.1:9876/mcp"
    }
  }
}
```

### Generic

Any MCP client that supports HTTP transport can connect to `http://<host>:<port>/mcp`.

## Configuration

All settings are configurable from the **MCP → Server** tab in Burp Suite and persist across sessions. Changing the bind host or port restarts the server automatically.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | Boolean | `true` | Start the MCP server when the extension loads |
| `host` | String | `127.0.0.1` | Bind address for the HTTP server |
| `port` | Int | `9876` | Listen port for the HTTP server |

The server has no authentication: any program that can reach the port can call its tools. Keep the bind host on `127.0.0.1` unless you intend to expose it. The Rotator checks below apply only to its gateway administration interface; they are not access controls for the MCP server.

Requests sent by a web browser (anything carrying an `Origin` header) are refused with `403`, so a web page open in your browser cannot drive Burp — including through DNS rebinding. MCP clients such as Claude Code send no `Origin` header and are unaffected; browser-based MCP clients are not supported.

## Tools

### Rotator domain mappings

Load a compatible AWS IP Rotator in the **same Burp instance** and enable mapping access in its **Domain Mappings** tab. These two tools use the local MBean `burp.rotator:type=GatewayAdministration,version=1`. Mapping access is separate from the AWS Configuration opt-in below. Neither tool contacts AWS or sends target traffic.

| Tool | Required arguments | JMX operation and JSON result |
|------|--------------------|-------------------------------|
| `list_domain_mappings` | None | `mappingStates()` returns `masterEnabled` and a `mappings` array. Each row has `domain`, its configured `enabled` flag, its `effective` flag and integer `gatewayCount`. A mapping can be enabled but not effective when the master switch is off, or when it has no gateways; the rotator then answers requests to an enabled mapping with no gateways with a 502 instead of sending them to the target directly. |
| `set_domain_mapping_state` | `domain` (exact string from the list), `enabled` (JSON `true` or `false`) | `setMappingState(String, boolean)` returns `domain`, the resulting configured `enabled` value, its `effective` value and `status`: `APPLIED` or `UNCHANGED`. |

For example, `{"domain":"example.invalid","enabled":false}` pauses one existing mapping. The change applies immediately, is saved with the Burp project and shows in the Domain Mappings table; other mappings are untouched. `UNCHANGED` means the mapping was already in the requested state. Neither tool can switch on mapping access, set the master switch or change a batch of mappings. Provider refusals, such as an unknown domain, are MCP errors (`isError: true`).

### Gateway testing

`test_aws_gateways` sends one request through each chosen gateway, all at once, so you can see which gateways work, region by region. It does not change routing, and the master switch and mapping state do not apply to it. Each request is sent straight to the gateway URL, and it appears in Burp's Logger.

| Argument | Meaning |
|----------|---------|
| `domain` | Test every gateway of this domain mapping (exact string from `list_domain_mappings`). Needs mapping access in the Domain Mappings tab. |
| `gatewayUrls` | Or test 1–32 gateway URLs of the form `https://<api-id>.execute-api.<region>.amazonaws.com/<stage>/`, such as `proxyUrl` from `list_rotator_gateways` or `create_aws_gateways`. Needs the MCP administration opt-in in AWS Configuration. |
| `path` | Default `/`. Appended to the gateway's stage path, as the Rotator does for real traffic, so the target receives this path. A query string is allowed; spaces and fragments are not. |
| `method` | `GET` (default) or `HEAD`. |
| `headers` | Optional. Up to 20 `"Name: value"` lines, such as `"Cookie: a=b"`, added to every test request. Each name once; values are printable ASCII up to 4096 characters. `Host`, `Connection`, `Content-Length`, `Transfer-Encoding`, `Upgrade`, `TE`, `Trailer`, `Keep-Alive`, `Proxy-Connection` and `Expect` are refused, because the gateway and Burp set them. |
| `timeoutSeconds` | 1–20, default 10. |

Supply `domain` or `gatewayUrls`, not both. `testGateways(String, String[], String, String, String[], int)` returns `method`, `path`, `domain` (domain tests only), `headerNames` (only when headers were sent; header values are never echoed) and a `results` entry per gateway, in order, with `gatewayUrl`, `region`, `apiId`, `status`, `elapsedMs` and:

| `status` | Meaning |
|----------|---------|
| `RESPONDED` | The request went through the gateway and the target answered. `httpStatus` is the target's status, with `contentType`, `bodyLength` and the first 200 characters as `bodyPreview`. When the target is itself served by API Gateway and answered with one of its errors, `targetAwsError` holds that error type; the rotator gateway worked. |
| `AWS_ERROR` | The rotator gateway answered without reaching the target. `awsError` is its `x-amzn-ErrorType`, for example `ForbiddenException` or `MissingAuthenticationTokenException` for a deleted gateway or wrong stage. |
| `NO_RESPONSE` | Nothing came back. `error` is `Timeout`, `NoResponse` or `SendFailed`. |

The two error cases are told apart by API Gateway's `x-amzn-Remapped-*` response headers. API Gateway adds them only to a response it relays from the backend, so an `x-amzn-ErrorType` that arrives with them came from the target, and one without them came from the rotator gateway.

A reply outside this contract is an MCP error that names the part that failed, such as `headerNames` or `results[3].contentType`, and never repeats the reply's content. It usually means the AWS IP Rotator and MCP server builds loaded in Burp do not match: reload both from current builds. The [contract samples](#aws-ip-rotator-contract-samples) check this server against the rotator's own replies.

### Gateway creation

`create_aws_gateways` creates rotator gateways (AWS API Gateway REST APIs) in the AWS account the AWS IP Rotator is connected to, one per region, with no prompt in Burp. It needs **Allow MCP gateway inventory, creation and cleanup** in the Rotator's AWS Configuration tab. Supply one HTTP(S) base `targetUrl` without credentials, query or fragment (its host may contain underscores, such as `https://my_host.example.com`), and a nonempty `regions` array of up to 16 distinct region names from the Rotator UI. Omit `stageName` to use `v1`; an explicit stage must be 1–128 letters, digits, underscores or hyphens. Set `addToDomainMapping` to `true` to add gateways, created or already there, to the target host's domain mapping (see below); that also needs mapping access in the Domain Mappings tab.

A gateway serves a whole host, so a path in `targetUrl` is dropped: `https://example.invalid/base` gets gateways for `https://example.invalid`, which the check, the gateway name and the mapping use too. The result's `targetUrl` stays as sent.

```json
{"targetUrl":"https://example.invalid/base","regions":["us-east-1","eu-west-1"],"addToDomainMapping":true}
```

The adapter calls `createGateways(String, String, String[], boolean)` once on `burp.rotator:type=GatewayAdministration,version=1`. The Rotator first reads the REST inventory of each region, up to 8 regions at a time. It checks by its gateway naming, as `list_rotator_gateways` does with `targetUrl`: only APIs named `aws_ip_rotator_<host with dots as underscores>`, ignoring case, are inspected, and it creates a gateway only where the complete inventory shows none of them with the target's host as its backend. A gateway for the same host that was renamed, or made by another tool under another name, is not detected.

Creating gateways in many regions can take longer than an MCP client waits for one tool call, so the tool returns after at most 25 seconds. The work continues in Burp either way. The result reports the run so far:

- `state`: `RUNNING` or `COMPLETE`
- `completed` and `total`: regions finished out of regions requested
- `elapsedSeconds`: time since the run started
- `results`: one entry per requested region, in request order
- `note`: only when `targetUrl` has a path; it names the path dropped and the target the gateways are for, such as `Dropped the path /base of https://example.invalid: a domain mapping sends every path of its host through each of its gateways, so a gateway serves a whole host. These gateways are for https://example.invalid.`

While `state` is `RUNNING`, call `get_aws_gateway_creation_progress` until it reports `COMPLETE`. Its optional `waitSeconds` (0–25, default 20) is how long it waits for the run to finish before it returns the latest snapshot, in the same shape. It reports the latest run since MCP administration was enabled, and does not contact AWS itself.

| `status` | Meaning |
|---|---|
| `QUEUED`, `CHECKING`, `CREATING` | Still running: waiting for a worker, reading that region's inventory, or creating the gateway. |
| `CREATED` | New gateway; `apiId` and `proxyUrl` are set. |
| `EXISTS` | That region already has a gateway with the Rotator's name for this host (in any case) and this target's host as its backend; `apiIds` lists them. Nothing was created. |
| `UNVERIFIED` | The region's API list or a candidate gateway could not be read, so nothing was created. |
| `FAILED` | AWS refused or the call failed; `error` is the AWS error code. An `apiId` here is an API whose stage did not deploy: delete it with `delete_aws_gateways`. |

With `addToDomainMapping`, once every region has finished, the target host's mapping gets:

- every gateway the run created, except in a region the mapping already holds a gateway from;
- for an `EXISTS` region, its oldest gateway that has a deployed stage (the lowest `apiId` among equally old ones), through that stage's URL. If none of its gateways has a deployed stage, or their stages can't be read, the region adds nothing.

A `FAILED` or `UNVERIFIED` region adds nothing. A region the mapping already holds a gateway from gains nothing, whether the run created a gateway there or found one: the mapping keeps the gateway it has there. The Rotator does not check that a gateway already in the mapping still exists in AWS, so one deleted since still counts for its region. A gateway already in the mapping is not added twice, so running the same call again adds 0.

A `mapping` object then appears in the `COMPLETE` result. It reports the `domain`, how many gateways were `added` (new ones only), the new `gatewayCount` (what the mapping holds), and the mapping's `enabled` and `effective` states. A new mapping starts enabled. The tool never changes the master switch. Only one creation runs at a time; a second call before the first completes returns an MCP error (`isError: true`) that points to the progress tool. A missing opt-in and an incompatible or missing Rotator are MCP errors too.

### AWS gateway inventory and cleanup

Load a compatible AWS IP Rotator extension in the **same Burp instance**, connect it to AWS, then enable the MCP opt-in under **AWS Configuration**. Reconnecting disables the opt-in; enable it again before use. This extension calls the JVM platform MBeanServer at `burp.rotator:type=GatewayAdministration,version=1`. It opens no additional listener, takes no AWS credentials, and uses no remote JMX connection.

| Tool | Arguments | JMX operation and result |
|------|-----------|--------------------------|
| `list_aws_gateway_regions` | None | `regions()` returns `partition` and `regions` with separate `REST` and `V2` region lists. |
| `list_aws_gateways` | `region` (required), `kind` (`REST` by default, `V2` for HTTP/WebSocket), `position` and `targetUrl` (both default to `""`) | `list(region, kind, position, targetUrl)` reads **one page** of general AWS inventory and returns `region`, `kind`, `status`, `items`, `nextPosition` and, when applicable, `error`. Without `targetUrl`, a page holds up to 25 APIs. `targetUrl` (REST only) matches by the Rotator's gateway naming: a page then covers up to 500 APIs and keeps only those named `aws_ip_rotator_<host with dots as underscores>`, ignoring case, whose backend is that URL without its path. A gateway renamed, or made by another tool under another name, is found only without `targetUrl`. |
| `list_rotator_gateways` | `regions` (optional, defaults to the 16 regions of the Create Gateway form), `targetUrl` (optional filter) | `rotatorGateways(regions, targetUrl)` reads **every page** of each region and returns `complete`, one `regions` entry per scanned region, and `gateways`: each rotator gateway's `region`, `apiId`, `name`, `createdDate`, backend `targetUrl` and `proxyUrl`. `targetUrl` matches by the Rotator's gateway naming: it keeps only gateways named `aws_ip_rotator_<host with dots as underscores>`, ignoring case, whose backend is that URL without its path, the same check `create_aws_gateways` makes. A gateway renamed, or made by another tool under another name, is found only without `targetUrl`. |
| `delete_aws_gateways` | `gateways` (required): 1 to 500 distinct `{region, apiId}` pairs | `deleteGateways(regions, apiIds)` starts one deletion run and returns its progress within 25 seconds. |
| `get_aws_gateway_deletion_progress` | `waitSeconds` (optional, 0–25, default 20) | `deletionProgress(waitSeconds)` returns the latest deletion run in the same shape. It does not contact AWS. |

`list_aws_gateways`, `list_rotator_gateways` and `create_aws_gateways` accept the same `targetUrl` values as the Rotator: printable ASCII only and at most 2048 characters, http or https, a host (underscores allowed), an optional port from 1 to 65535 and path, and no credentials, query or fragment. Any other value is refused before the Rotator is called. In a target URL, write a host in another script in its `xn--` form, such as `https://xn--bcher-kva.example` for `bücher.example`, and a path in another script percent-encoded, such as `/%C3%BC`; a host percent-encoded or in its own script is refused.

A **rotator gateway** is a REST API with the shape the Rotator creates and its AWS Gateways table lists: a `/{proxy+}` resource whose `ANY` method is an `HTTP_PROXY` integration to `<backend>/{proxy}`. Who created it, and from which Burp project, does not matter. `list_rotator_gateways` is the way to find all of them: a region's `status` is `COMPLETE`, `PARTIAL` (`uninspected` APIs could not be checked), `ERROR` (with a code such as `ACCESS_DENIED`) or `TIMEOUT` (the scan stops after 25 seconds), and `complete` is true only when every region is `COMPLETE`. The backend URL is read from the integration; nothing is sent to it.

For general inventory with `list_aws_gateways`, start with `list_aws_gateway_regions`. For each kind, visit every region in **that kind's** list. Start each traversal with an empty `position`, then pass each nonempty `nextPosition` unchanged into the next call with the same region, kind and filter. An empty `items` array on a filtered page is not the end if a cursor remains. `COMPLETE` describes only the current page. On `PARTIAL`, filtered rows with `targetMatch: "UNKNOWN"` could not be checked; do not count them as matches or nonmatches. `ERROR` means unreadable, not empty.

To delete all rotator gateways, pass every `{region, apiId}` that `list_rotator_gateways` returned to `delete_aws_gateways`; to delete some, pass those. There is no wildcard. Each gateway is checked again before deletion, and the whole REST API, including all stages, is deleted. There is no prompt in Burp. Deletion results come back in request order, with these statuses:

| `status` | Meaning |
|---|---|
| `QUEUED`, `CHECKING`, `DELETING` | Still running. |
| `DELETED` | AWS deleted the REST API. |
| `NOT_FOUND` | The API was already gone. Its AWS Gateways row and mapping entries are cleared. |
| `REFUSED` | Nothing was deleted. `error` is `NotARotatorGateway` (another kind of API) or `MappingAccessDisabled` (a domain mapping uses it; enable mapping access in Domain Mappings). |
| `FAILED` | `error` is the AWS error code, `SessionChanged` (the opt-in was cleared or AWS reconnected) or `InternalError`. |

A deleted gateway is removed from every domain mapping that used it, reported in a `mappings` array; `mappingError: "MappingUpdateFailed"` means AWS deleted it but a mapping could not be updated. AWS throttles REST API deletion per account and region to about one every 30 seconds, so a large batch takes minutes: regions run in parallel, and gateways within a region run in order. While `state` is `RUNNING`, call `get_aws_gateway_deletion_progress` until it reports `COMPLETE`. Only one deletion run at a time; a second call before the first completes returns an MCP error that points to the progress tool. V2 APIs are inventory-only. Invocation failures (for example, Rotator unloaded or the opt-in missing) are MCP errors (`isError: true`). These tools cannot change rotation or routing, or send traffic to the target; [`test_aws_gateways`](#gateway-testing) is the one gateway tool that does.

### AWS IP Rotator contract samples

The samples in `src/test/resources/contract/` are replies that the rotator's `GatewayContractTest` produces, one folder for each rotator operation, and this server's tests check that it returns each of them unchanged:

- `testGateways/`: `test_aws_gateways` replies for chosen gateway URLs and for a domain, both with headers.
- `createGateways/`: `create_aws_gateways` replies for a `targetUrl` without a path (each final status at least once, `FAILED` both with an `apiId` and without, and a `mapping`) and for one with a path (a `note`, and no `mapping`). `get_aws_gateway_creation_progress` must return the same replies.
- `creationProgress/`: a `get_aws_gateway_creation_progress` reply for a creation still `RUNNING` (one region `CREATED`, one `EXISTS`, one `CHECKING` and one `CREATING`, so `completed` is less than `total`), asked for with a `waitSeconds` other than the default, which the tool must pass on to the rotator.

The rotator keeps the originals at the same paths in its own repo. After a deliberate change to a reply, its test rewrites them there when run with `-DupdateContract=true`; copy them here, and delete any sample the rotator no longer has. A folder for an operation that no test here checks fails the tests until one does.

`./gradlew test` checks that the two sets are still in step. `RotatorContractSamplesTest` compares this repo's samples with those in an AWS IP Rotator clone, ignoring line endings, and fails, naming each sample that differs or that only one side has by its folder and file, such as `createGateways/targetUrl-with-path.json`. It looks for the clone beside this one, at `../aws-ip-rotator`, and then, when this one is a git worktree, beside its main clone; pass `-ProtatorClone=<path>` (or set `ORG_GRADLE_PROJECT_rotatorClone`) to use another. The check compares against whatever branch that rotator clone has checked out. With no clone in those places, the check is skipped: Gradle lists it as `SKIPPED`, and the test report says where it looked. A clone named with `-ProtatorClone` that is not there fails the check. A change to the rotator's samples alone is enough to make Gradle run the tests again.

### HTTP Requests

| Tool | Description |
|------|-------------|
| `send_http1_request` | Send an HTTP/1.1 request and return the response. Its request line and headers are normalised as for `create_repeater_tab`; the body is passed through unchanged |
| `send_http2_request` | Send an HTTP/2 request and return the response |

### Burp UI Integration

| Tool | Description |
|------|-------------|
| `create_repeater_tab` | Create a new Repeater tab with a request. Its request line and headers get CRLF line endings and a closing blank line, so LF-only content works on HTTP/1.1 and HTTP/2; the body is passed through unchanged |
| `send_to_intruder` | Send a request to Intruder, with its request line and headers normalised as for `create_repeater_tab` |
| `set_task_execution_engine_state` | Pause or resume Burp's task execution engine |
| `set_proxy_intercept_state` | Enable or disable Burp's own Proxy → Intercept (not visible to MCP tools — see [Agent Intercept](#agent-intercept)) |
| `get_active_editor_contents` | Get contents of the active message editor |
| `set_active_editor_contents` | Set contents of the active message editor |

### Encoding / Utilities

| Tool | Description |
|------|-------------|
| `url_encode` | URL-encode a string |
| `url_decode` | URL-decode a string |
| `base64_encode` | Base64-encode a string |
| `base64_decode` | Base64-decode a string |
| `generate_random_string` | Generate a random string with specified length and character set |

### Configuration

| Tool | Description |
|------|-------------|
| `output_project_options` | Export current project-level config as JSON |
| `output_user_options` | Export current user-level config as JSON |
| `set_project_options` | Import project-level config from JSON |
| `set_user_options` | Import user-level config from JSON |

### Proxy History

| Tool | Description |
|------|-------------|
| `get_proxy_http_history` | List proxy HTTP history (paginated) |
| `get_proxy_http_history_regex` | Search proxy HTTP history by regex (paginated) |
| `get_proxy_http_history_item` | Get a single history item by ID (full headers/body + modified versions) |
| `get_proxy_http_history_item_raw` | Get the FULL raw bytes of a history item (incl. request start-line), untruncated |
| `get_proxy_websocket_history` | List proxy WebSocket history (paginated) |
| `get_proxy_websocket_history_regex` | Search proxy WebSocket history by regex (paginated) |

### Capture → Mutate → Replay

Take a real browser request captured in proxy history, mutate one field, and resend it byte-faithfully
(header order, casing, cookies preserved) so the request stays browser-faithful — the analog of manual
Repeater/Intruder, driven programmatically.

| Tool | Description |
|------|-------------|
| `replay_proxy_history_item` | Replay a captured request with surgical mutations (`replacements` / `setHeaders` / `updateParams` / `setBody` / `setPath` / `setMethod` / retarget host:port:tls) and transport control (`httpMode` AUTO\|HTTP_1\|HTTP_2\|HTTP_2_IGNORE_ALPN, `sni`, `redirectionMode`, `responseTimeoutMs`). Returns the exact request sent + the response. |
| `intruder_batch` | Programmatic Intruder: substitute a `marker` in a base request (`baseId` from history, or `baseContent` + target) with each `payload`, send (optional `throttleMs`), return per-payload status/length/timing. Unlike `send_to_intruder` (UI only), this executes and returns results. A `baseContent` has its request line and headers normalised as for `create_repeater_tab`; its body is passed through unchanged apart from the marker substitution. |
| `get_site_map` | List endpoints Burp discovered in the site map (populated by browsing), optionally filtered by url `prefix` (paginated). |

> Fingerprint note: these tools send via Burp's HTTP stack, so the TLS/JA3 the target sees is Burp's
> unless Burp egresses through a browser-JA3 upstream (e.g. an impersonating MITM proxy). The captured
> request supplies faithful HTTP-layer bytes; the upstream supplies the TLS fingerprint.

### Scanner & Collaborator *(Professional Edition only)*

| Tool | Description |
|------|-------------|
| `get_scanner_issues` | List issues identified by the scanner (paginated) |
| `generate_collaborator_payload` | Generate a Burp Collaborator payload URL for OOB testing |
| `get_collaborator_interactions` | Poll for Collaborator interactions (DNS, HTTP, SMTP) |

### Agent Intercept

| Tool | Description |
|------|-------------|
| `set_mcp_intercept_enabled` | Turn the agent intercept on or off |
| `get_intercepted_requests` | List pending intercepted HTTP requests |
| `get_intercepted_responses` | List pending intercepted HTTP responses |
| `get_intercepted_message_detail` | Get full raw content of an intercepted message |
| `forward_intercepted_message` | Forward a message, optionally with modifications (`modifiedRaw` or `replacements`). A modified message's start line and headers get CRLF line endings and a closing blank line; the body is passed through unchanged |
| `drop_intercepted_message` | Drop a message, preventing delivery |

## Agent Intercept

The agent intercept holds HTTP traffic passing through **Burp Proxy** (e.g. from a browser using Burp as its proxy) so the MCP client can decide what happens to each message. It is:

- **not** Burp's own **Proxy → Intercept** — that queue is driven from Burp's UI and the Montoya API cannot read it, which is why this extension keeps a queue of its own;
- **not** an intercept of the MCP connection — traffic between your agent and Burp is never held.

Turn it on with `set_mcp_intercept_enabled`, or with **Hold proxy traffic for the agent** under **MCP → Server**. Held messages appear in the **MCP → Agent Intercept** tab, where you can also forward, edit, or drop them by hand.

### Workflow

1. **Enable** — call `set_mcp_intercept_enabled` with `enabled: true`; Burp begins holding proxied traffic
2. **Inspect** — call `get_intercepted_requests` / `get_intercepted_responses` to list held messages
3. **Read** — call `get_intercepted_message_detail` with a message ID to view the full raw HTTP content
4. **Act** — either:
   - `forward_intercepted_message` to send it on (optionally supply `modifiedRaw` or `replacements` to alter the content)
   - `drop_intercepted_message` to silently discard it
5. **Disable** — call `set_mcp_intercept_enabled` with `enabled: false` to auto-forward all remaining messages and stop intercepting

### Limits

- **Timeout**: 10 minutes — unhandled messages are auto-forwarded after this period
- **Max pending**: 50 messages — when the queue is full, new messages pass through without being held

## License

[MIT](LICENSE)
