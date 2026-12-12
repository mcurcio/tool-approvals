# The Check API

The gate's public, versioned contract: one method, "may this call run now?". A gateway with no first-party
adapter calls it from its own hook or plugin, before it forwards a `tools/call`. The Check API is itself one of the
gate's adapters: it and the agentgateway and Envoy adapters ([agentgateway](agentgateway.md), [Envoy](envoy.md))
each build the same gateway context (principal, server, deadline, whether the gateway can replace params) for one gateway-neutral core,
and differ only in their gateways' encodings. Each is optional; a gate serves the ones its configuration names.

The schema is [`proto/tool_approvals/contract/check/v1/check.proto`](../../proto/tool_approvals/contract/check/v1/check.proto),
with the shared `Refused` and `Rejected` messages in
[`calls/v1/calls.proto`](../../proto/tool_approvals/contract/calls/v1/calls.proto). `buf breaking` runs against the
last release in CI, so v1 changes by adding; while the project is on 0.x a release may also remove a field,
reserving its number and name, and is marked breaking.

## Transport and authentication

| Binding | Where | Configured by |
|---|---|---|
| gRPC | `/tool_approvals.contract.check.v1.CheckService/Check` | `gate.check_api.grpc` |
| JSON | `POST /v1/check`, the same messages as [proto3 JSON](https://protobuf.dev/programming-guides/json/) | `gate.check_api.json` |

Both need TLS and a registry credential granted `check` ([configuration](configuration.md#registry-who-may-call-whom)):
`Authorization: Bearer <bearer>` (gRPC metadata `authorization`), or a client certificate a registry entry names,
on a listener with `tls.client_ca`. A missing or unknown credential, or a bearer sent with a certificate naming
another entry, is `UNAUTHENTICATED` (HTTP 401); a caller without the grant is `PERMISSION_DENIED` (HTTP 403). A JSON body that is not a `CheckRequest`
(not JSON, or an unknown field) is HTTP 400. Every verdict, refusals included, is a successful reply (gRPC OK,
HTTP 200).

## The request

```proto
message CheckRequest {
  reserved 4;                    // gateway_attributes, removed in 0.x
  reserved "gateway_attributes";
  string principal = 1;          // the gateway's authentication of the agent, never the call body
  string server = 2;             // the gateway's route, never the call body
  bytes params = 3;              // the exact JSON-RPC params bytes of the call
  bool replaces_params = 5;      // the caller can forward params other than these (pass_with_params)
}
```

- **`principal`** and **`server`** must come from what the gateway itself attested (its authentication of the
  agent, its route), never from the call. Empty values are refused.
- **`params`** must be the exact bytes of the JSON-RPC `params` the gateway received, not a re-encoding. The
  gateway forwards them unchanged, except on `pass_with_params`, and nothing after the gate may change them: the
  approval covers these bytes. In proto3 JSON, `bytes` are base64.
- **`replaces_params`** says the caller can forward params other than the ones it sent. Set it only if, on
  `pass_with_params`, the caller forwards `forward_params` **in place of** the `params` span of the JSON-RPC body:
  forwarding the original body instead would hand the server the client capabilities the gate cut out, failing
  open. Left false (the default), a `tools/call` whose client capabilities need a cut (the Tasks extension, or a
  capability the protocol does not define) is `rejected` (`REASON_TASK_REQUESTED`), so a client that declares Tasks
  on every call reaches only the wait tool ([the Tasks rule](wait.md#mcp-tasks)).
- **Which messages to ask about:** a `tools/call` only, with or without an `id`. Forward every other well-formed
  JSON-RPC message unasked (any other method, `tasks/*` included, notifications, and the client's responses to the
  server; on the wait route, with the principal header set: [the wait](#the-wait-through-your-gateway)), and refuse a body that is not one JSON-RPC request or response (a batch, duplicate keys, trailing data)
  or a `notifications/*` method carrying an `id`. Method names are exact: only `tools/call` itself is asked about,
  and a method that merely resembles it (`TOOLS/CALL`, `tools / call`) is another method, forwarded unasked. This
  is the rule the gate's own adapters apply
  ([Envoy](envoy.md#which-requests-pass), [agentgateway](agentgateway.md)), so it holds behind every gateway.
- **Field 4** (`gateway_attributes`) is removed and reserved: policy targets tools, never agents, and reads only
  the server, the tool and the arguments. A JSON body that still sends `gatewayAttributes` is HTTP 400 (an unknown
  field).
- **The deadline:** over gRPC, the call's own deadline bounds the check: it finishes 250 ms before it (or within
  `gate.check_budget`, if that is sooner), and a deadline with less than 250 ms left answers `unavailable` at
  once. The JSON binding reads no deadline header; a JSON check runs within `gate.check_budget`.

```json
{"principal": "agent-7", "server": "files", "params": "eyJuYW1lIjoiZGVsZXRlX2ZpbGUiLCJhcmd1bWVudHMiOnsicGF0aCI6Ii90bXAvcmVwb3J0LnR4dCJ9fQ=="}
```

(`params` here is `{"name":"delete_file","arguments":{"path":"/tmp/report.txt"}}`.)

## The verdict

```proto
message CheckResponse {
  oneof verdict {
    Pass pass = 1;
    Pending pending = 2;
    tool_approvals.contract.calls.v1.Refused refused = 3;
    tool_approvals.contract.calls.v1.Rejected rejected = 4;
    Unavailable unavailable = 5;
    QueueFull queue_full = 6;
    // 8 is the executor's verdict (the gated call returned as a Task), unused until then.
    PassWithParams pass_with_params = 9;
  }
  // What the agent is told; empty for pass and pass_with_params.
  string agent_text = 7;
}

// Forward the call with forward_params replacing the params span; only when the request set replaces_params.
message PassWithParams {
  bytes forward_params = 1;
}
```

| Verdict | Meaning | The gateway |
|---|---|---|
| `pass` | No approval needed, or this exact call's yes was just spent, or the call is on the wait route (`server` is `wait_route.server`) | Forwards the call unchanged |
| `pass_with_params` | As `pass`, for a call whose client capabilities needed a cut: `forward_params` are its params with the client capabilities rebuilt. Sent only to a request that set `replaces_params` | Forwards the call with `forward_params` in place of the params span |
| `pending` | Approval requested; `ticket` names it | Refuses the call with `agent_text` |
| `refused` | A person said no, with an optional `comment`; the no stands until the answer deadline | Refuses with `agent_text` |
| `rejected` | The gate will not consider the call (`REASON_MALFORMED`, `REASON_TASK_REQUESTED`, `REASON_TOO_LARGE`) | Refuses with `agent_text` |
| `queue_full` | The principal already has `approvals.caps.waiting_per_principal` Approvals waiting | Refuses with `agent_text` |
| `unavailable` | Policy or Approvals failed, or `gate.check_budget` passed | Refuses with `agent_text`: **fail closed** |

**The v1 rule:** a caller must treat a verdict it does not know, or an unset `verdict`, as a refusal. New verdict
kinds are added that way, without a breaking change.

`agent_text` is the one wording of what the agent is told: show it to the agent as the refusal's message. Words a
person wrote (a comment) appear in it only as a quoted JSON string. Replies, as the JSON binding writes them:

```json
{"pass": {}}
{"passWithParams": {"forwardParams": "eyJuYW1lIjoiZGVwbG95IiwiX21ldGEiOnsiaW8ubW9kZWxjb250ZXh0cHJvdG9jb2wvY2xpZW50Q2FwYWJpbGl0aWVzIjp7ImV4dGVuc2lvbnMiOnt9fX19"}}
{"pending": {"ticket": "q9Xz3vT2kLmN8pR4sW6yA1bC"}, "agentText": "This call needs a person's approval before it can run. Call the tool \"approvals-wait_approval_wait\" with the ticket \"q9Xz3vT2kLmN8pR4sW6yA1bC\" to wait for their answer; once it reports the call approved, make this exact call again, with the same arguments."}
{"refused": {"comment": "Not on a Friday."}, "agentText": "A person refused this call. Their comment: \"Not on a Friday.\". Calling again with the same arguments is refused while their answer stands."}
{"rejected": {"reason": "REASON_TOO_LARGE"}, "agentText": "The gate will not consider this call: its parameters are over 16384 bytes. Calling again unchanged is refused the same way."}
{"unavailable": {}, "agentText": "The gate cannot decide on this call right now, so it is refused. Calling again later may succeed."}
```

## What one approval covers

An approval covers the **principal, the server, the tool name and the exact bytes of `arguments`**. `_meta` is not
part of it (clients put a fresh progress token there on every call). The agent repeats the call after a yes; the
gate spends the yes (`pass`) and the call runs once. A call that differs by one argument byte needs its own
approval. While an Approval for a call is waiting, asking again returns the same ticket; after a no, asking again
is refused until the answer deadline; after the Approval expires or its yes is spent, asking again opens a new one.

**Known limit: what the approval does not cover.** `_meta` and the HTTP request's headers are not part of what a
person approves, and the approved call runs with whatever `_meta` and headers the repeat carries. A tool server
that changes what it does on `_meta` content or on a header (beyond the gateway's own authentication) acts on
something nobody approved; keep such inputs out of tools behind a requirement, or have your gateway fix them.

The gate rejects, before any Approval exists:

| Reason | When |
|---|---|
| `REASON_TOO_LARGE` | `params` over 16384 bytes |
| `REASON_TASK_REQUESTED` | A `task` member: a task's follow-up requests would escape the approved call ([MCP Tasks](wait.md#mcp-tasks)). Or, when the request did not set `replaces_params`, client capabilities that need a cut: `_meta["io.modelcontextprotocol/clientCapabilities"]` an object holding a member other than exactly `elicitation`, `experimental`, `extensions`, `roots` and `sampling` (the 2025-11-25 `tasks` capability, `Extensions`, any unknown name), or its `extensions` naming `io.modelcontextprotocol/tasks` exactly. With it set, those members and ids are cut out instead (`pass_with_params`) |
| `REASON_MALFORMED` | Not UTF-8 JSON; not an object; a top-level key other than `name`, `arguments`, `_meta`; a duplicate key at any depth; no `name` or an empty one; `arguments` not an object; `_meta` not an object; a NUL or a lone surrogate anywhere in `_meta`, in a key or a string at any depth (a server that ends a string at a NUL would read `io.modelcontextprotocol/tasks\u0000` as the id); nesting deeper than 32; a number too large for a float; a NUL or lone surrogate in a name, key or string; an empty principal or server; a principal that cannot be an HTTP header value (a control character, or a leading or trailing space) |

Keys are compared exactly, after JSON unescaping, and never folded: `Extensions` or `io.modelcontextprotocol/Tasks`
is another key or id, cut or passed by the rules above, never refused for resembling the real one.

## The wait, through your gateway

A `pending` refusal tells the agent to call the wait tool, which your gateway must route to the wait server like
any MCP server ([the wait tool](wait.md)). The gate has one rule for the wait route, the same through every
adapter: a call whose `server` is `wait_route.server` is `pass` (with an empty `agent_text`), without parsing its
params and without asking policy or Approvals; the wait server reads its own calls. A non-empty `principal` is
still required, and one that cannot be an HTTP header value as it stands (a control character, CR, LF, NUL and
tab included, or a leading or trailing space) counts as none, on every route, so no gateway is ever asked to write
it in a header. So a gateway using the Check API may ask about the wait route's calls like any other, and gets
`pass`, or skip asking.

What the first-party agentgateway and Envoy wiring does, a gateway using the Check API does itself: on the route
named `wait_route.server`, set the header `wait_route.principal_header` to the principal it attested on **every**
message it forwards there, the `tools/call` and every message it forwards unasked (`tasks/get`, `initialize`,
notifications) alike, replacing any copy the client sent, and authenticate to the wait server with a registry
credential granted `wait.call` (a bearer, or a client certificate on a listener with `tls.client_ca`). On every
other route, remove that header, on every message. The Check API's `pass` carries no header to set: the principal
is the one the caller sent, and the messages it forwards unasked never reach the gate at all.

The wait server binds every wait to the principal that opened it: it reads a Wait Task only for the principal in
that header, answers another principal's task exactly as an unknown one, and refuses a `tasks/get` that carries no
principal. A gateway that writes the header on `tools/call` alone leaves its agents unable to read their own
tasks; one that forwards a client's copy would let an agent read as another.
