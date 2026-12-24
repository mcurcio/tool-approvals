# Configuration reference

One YAML file configures every command. Each command reads only the sections it needs and resolves only its
own secrets, so one file can serve the gate, the wait server and Approvals, or each can get its own copy.

The reference file is [`examples/config.yaml`](../../examples/config.yaml). It holds every section, the test suite
uses it as its valid baseline, and every YAML block on this page is copied from it unchanged.

```bash
tool-approvals --config examples/config.yaml config check     # prints "configuration ok", exit 0
```

`--config` defaults to `$TOOL_APPROVALS_CONFIG`. `config check` reads the file, checks every value and every rule
between sections, and lists every problem it finds (exit 2). It resolves no secret and opens no file the
configuration names, so it runs without any command's credentials. A serving command checks the same things,
then resolves its own secrets and refuses to start (exit 2, every problem listed) if one is unreadable, empty, or
(for the desk keys) too short.

## Grammar

| Value | Written as |
|---|---|
| Duration | A positive whole number and one unit: `90s`, `10m`, `1h`, `90d` |
| Secret | `{file: PATH}` (the file's contents, one trailing newline dropped) or `{env: NAME}`; never inline |
| Listener | `{host, port, tls?: {cert, key, client_ca?}}`; with `client_ca`, clients must present a certificate it signed |
| Pattern | A case-sensitive shell-style pattern (`*`, `?`, `[...]`), matched against the whole value |

Every section refuses keys it does not know, and the YAML loader refuses a key written twice. `version: 1` is the
only version.

**Which sections each command needs:**

| Command | Sections |
|---|---|
| `gate` | `gate`, `wait_route`, `registry`, `requirements` |
| `wait` | `wait`, `wait_route`, `registry` |
| `approvals serve` | `approvals`, `assurance`, `floor`, `requirements`, `surfaces`, `registry`, and `channels` when it sends events |
| `approvals migrate` | `approvals` (it reads only `approvals.database`) |

## `registry`: who may call whom

```yaml
# Every service that calls another, by name: the SHA-256 of its bearer (from `tool-approvals credentials issue`)
# and the methods it may call. No two entries share a bearer.
registry:
  - name: gateway-hook # the gateway's guardrail call into the gate
    kind: caller
    credential: { bearer_sha256: 1f0b6c6e2a2d4b5f8e9a0c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f7 }
    grants: [check]
  - name: gate # the gate asking Approvals
    kind: caller
    credential: { bearer_sha256: 2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819 }
    grants: [requests.request, requests.claim]
  - name: wait-server # the wait server asking Approvals
    kind: caller
    credential: { bearer_sha256: 3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b }
    grants: [requests.open_wait, requests.await_outcome]
  - name: gateway-wait-route # the gateway calling the wait tool for an agent
    kind: caller
    credential: { bearer_sha256: 4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c }
    grants: [wait.call]
  - name: ticketing # an integrated answer surface: named as its `surfaces` entry, answering through the Answers API
    kind: surface
    credential: { bearer_sha256: 6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e }
    grants: [answers.review, answers.answer]
  - name: auditor # an operator reading the audit report
    kind: operator
    credential: { bearer_sha256: 708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f }
    grants: [admin.audit]
```

| Kind | Who | May be granted |
|---|---|---|
| `caller` | The agents' side (a gateway's hook, the gate, the wait server, a gateway's wait route) | `check`, `requests.*`, `wait.call` |
| `surface` | An integrated answer surface; its `name` is the name of its `surfaces` entry (`kind: integrated`) | `answers.review`, `answers.answer` |
| `operator` | A person or system reading the audit report | `admin.audit` |

A credential is exactly one of:

| Credential | Value | Use |
|---|---|---|
| `{ bearer_sha256: HEX }` | The SHA-256 of a bearer, 64 hex digits | Any grant |
| `{ client_cert_sha256: HEX }` | The SHA-256 of the caller's DER leaf certificate, 64 hex digits | `check` and `wait.call` only: the calls a gateway makes |

A client-certificate entry, in place of a gateway's bearer:

```yaml
  - name: gateway-hook
    kind: caller
    credential: { client_cert_sha256: 5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d }
    grants: [check]
```

The fingerprint of a PEM certificate: `openssl x509 -in client.pem -outform DER | sha256sum` (upper or lower case).
A listener that serves the entry's grants must set `tls.client_ca` to the CA that signed the certificate
(`check`: `gate.check_api.grpc`, `gate.check_api.json`, `gate.ext_mcp.listener`, `gate.ext_authz.listener`;
`wait.call`: `wait.listeners.mcp`). A listener with `client_ca` asks every caller for a certificate it signed,
bearer callers included. Without an `Authorization` header the certificate's entry is the caller; with one, the
bearer's entry is, and a certificate naming a different entry refuses the call.

A bearer caller sends `Authorization: Bearer <bearer>` on every call. The callee hashes the bearer and compares it
with every entry; it never holds a bearer in plain text. `tool-approvals credentials issue` prints a new bearer
and, on the next line, `sha256:<hex>`: the hex goes in `bearer_sha256`, the bearer goes to the caller only.

| Grant | Allows |
|---|---|
| `check` | The gate's Check API (gRPC and JSON) and its `ext_mcp` and `ext_authz` hooks |
| `requests.request`, `requests.claim` | The gate asking Approvals for a ticket, and spending a yes |
| `requests.open_wait`, `requests.await_outcome` | The wait server opening and following a wait |
| `wait.call` | A `tools/call` or `tasks/get` to the wait server (discovery needs no grant) |
| `answers.review`, `answers.answer` | An integrated surface reading an Approval and answering it ([the Answers API](answers-api.md)) |
| `admin.audit` | Reading the audit report ([the audit report](audit.md)) |

A hook credential is trusted for every principal and server it names, so give
each gateway its own entry. Refused at load: one bearer hash, or one client certificate, on two entries; a grant
that is not in the table, or one its entry's kind may not hold (no `caller` is ever granted an answers or admin
method); a `surface` entry that names no integrated surface, or an integrated surface with no `surface` entry; a
hash that is not 64 hex digits; a credential naming both kinds or neither; a
client-certificate entry granted anything but `check` and `wait.call`, or one that no listener serving its grants
asks for (`tls.client_ca`); any listener that accepts registry bearers without `tls`.

## `assurance`, `floor`, `requirements`, `surfaces`: what an answer must meet

```yaml
# Assurance levels, weakest first, each with the IdP `acr` values that vouch it.
assurance:
  - name: password
    acr: ["1"]
  - name: passkey
    acr: ["2", "urn:example:acr:passkey"]
    # Optional: where the ID token says when this level was proved, if that can be earlier than auth_time.
    # proved_at: { claim: level_times, keys: ["2"] }

# The deployment's minimum: no requirement may ask for less.
floor:
  min_assurance: passkey
  max_sign_in_age: 5m

# What an answer must meet, by name. The gate's policy names one per call.
requirements:
  reviewed:
    approver_groups: [{ claim: groups, value: approvers }] # any one qualifies
    allowed_surfaces: [desk, ticketing]
    min_assurance: passkey
    max_sign_in_age: 3m # the approver signed in at most this long before answering
    answer_deadline: 2h # from the request to the latest answer
    use_window: 15m # from the yes to the latest claim

# Where people answer, and the highest level each may vouch. A native surface (the desk) always binds the digest of
# what the approver was shown; an integrated surface answers through the Answers API as its registry entry.
surfaces:
  - name: desk
    kind: native
    cap: passkey
    binds_digest: true
  - name: ticketing
    kind: integrated
    cap: passkey # the highest level it may vouch; a vouched level above it is refused
    binds_digest: true # default; false lets it answer without the digest of what it showed
```

- **`assurance`** is ordered weakest first. A sign-in's level is the level whose `acr` list holds the identity
  provider's `acr` claim; an `acr` not listed matches no level, and the sign-in is refused. A level name or an
  `acr` value may appear only once.
  `proved_at` (optional) names the ID token `claim`, an object of moments, and the `keys` in it that say when the level
  was proved, so the desk ages a sign-in by its proof and not only by `auth_time`
  ([desk](desk.md#when-the-provider-proves-a-level-earlier-proved_at)). Refused at load: an empty `claim`, no `keys`, a
  key named twice, and a level without `proved_at` that is stronger than one with it.
- **`floor`** is the weakest requirement the deployment accepts: every requirement's `min_assurance` must be at
  least the floor's and its `max_sign_in_age` at most the floor's, or the file is refused.
- **`requirements`** are named; the policy names one per gated call. An answer counts only from a member of one of
  `approver_groups` (`claim` is the token claim, `value` one of its values), through one of `allowed_surfaces`, at
  `min_assurance` or above, signed in at most `max_sign_in_age` before answering. With no answer by
  `answer_deadline` the Approval expires; a yes not used within `use_window` expires. The name `none` is reserved.
- **`surfaces`**: `kind: native` is the built-in desk; `kind: integrated` is another system answering through the
  [Answers API](answers-api.md) with its own registry entry (`kind: surface`, the same name). `cap` is the highest
  level the surface may vouch: an answer vouching more is refused (`above-cap`), and a requirement may not allow a
  surface whose cap is below the requirement's minimum. A native surface must keep `binds_digest: true` (the
  default); an integrated one may set it to `false`, and then answers without the digest of what it showed.

An Approval keeps a copy of the requirement it was asked under. An answer, and later the claim that spends a yes,
must meet the stricter of that copy and the requirement as configured now (groups and surfaces intersected, the
higher level, the shorter durations), so tightening a requirement applies to Approvals already open; removing it
makes them unanswerable.

**Keep `claim` equal to `approvals.idp.groups_claim`.** The desk reads groups from that one claim, so a requirement
naming another claim has no approver the desk can vouch for. `config check` does not catch this.

## `wait_route`: the wait server's route at the gateway

```yaml
# The gateway's route to the wait server, and the header that carries the attested principal on it.
wait_route:
  server: approvals-wait
  principal_header: x-approvals-principal
```

`server` is the gateway's name for the wait server's route (agentgateway: the target's `name`; Envoy: the route's
`context_extensions` server). On that route the gate passes every `tools/call` without asking policy, one rule
for every adapter (`ext_mcp`, `ext_authz` and the Check API, which answers `pass`). The `ext_mcp` and `ext_authz`
mappings set `principal_header` to the principal the gateway attested, replacing any copy the client sent; on
every other route they remove that header from a request they pass, so no tool server sees a copy a client sent.
A Check API caller does both itself ([the Check API](check-api.md#the-wait-through-your-gateway)).

**Naming rule:** no real tool server may use the name in `wait_route.server`. A tool server routed under that name
would have every call passed without policy.

## `gate`

```yaml
gate:
  listeners:
    health: { host: 0.0.0.0, port: 8081 }
  drain: 5s # default; on a stop signal, /readyz answers 503 this long before the listeners close
  check_budget: 5s # default; below every hook_timeout
  approvals:
    address: dns:///approvals.example.com:9443
    ca: /etc/tool-approvals/ca.pem # leave out to use the system roots
    credential: { env: GATE_APPROVALS_BEARER }
  check_api:
    grpc: { host: 0.0.0.0, port: 9443, tls: { cert: /etc/tool-approvals/gate.pem, key: /etc/tool-approvals/gate-key.pem } }
    json: { host: 0.0.0.0, port: 8443, tls: { cert: /etc/tool-approvals/gate.pem, key: /etc/tool-approvals/gate-key.pem } }
    exposed_wait_tool: approvals-wait_approval_wait # the wait tool's name as agents see it through the gateway
  ext_mcp:
    listener: { host: 0.0.0.0, port: 9444, tls: { cert: /etc/tool-approvals/gate.pem, key: /etc/tool-approvals/gate-key.pem } }
    hook_timeout: 10s # default; the gateway's own timeout on the hook
    principal_key: principal
    exposed_wait_tool: approvals-wait_approval_wait
  ext_authz:
    listener: { host: 0.0.0.0, port: 9445, tls: { cert: /etc/tool-approvals/gate.pem, key: /etc/tool-approvals/gate-key.pem } }
    hook_timeout: 70s # no default: raise Envoy's ext_authz timeout to match
    principal_path: [envoy.filters.http.jwt_authn, payload, sub] # filter name, then keys
    server_key: server # default; the route's context_extensions key naming its server
    exposed_wait_tool: approval_wait # Envoy does not prefix tool names
  # client_capabilities: # optional; left out, nothing a client declares is filtered
  #   extensions: { deny: ["io.modelcontextprotocol/tasks"] } # or capabilities; each one of allow and deny
  policy:
    kind: rules
    rules: # first match wins; rules target tools: server and tool, each a case-sensitive glob (default "*")
      - { server: files, tool: "delete_*", require: reviewed }
      - { server: billing, require: reviewed }
      - { server: "*", tool: "read_*", require: none }
    default: none
```

### The capability filter: `client_capabilities`

On MCP revision `2026-07-28` a client declares, on each request, what it can do: the client capabilities, at
`_meta["io.modelcontextprotocol/clientCapabilities"]`. The gate passes them as sent. `gate.client_capabilities` is an
optional filter for an operator who does not want some of them to reach tool servers. Left out, nothing is filtered:

```yaml
gate:
  client_capabilities:                              # leave it out: nothing is filtered (the default)
    capabilities: { deny: [sampling] }              # members of the client capabilities
    extensions: { deny: ['io.modelcontextprotocol/tasks'] }   # ids inside its `extensions`
```

`capabilities` and `extensions` are each optional, and each gives exactly one of `allow` and `deny`: a list of exact
names. `allow` keeps only the names listed; `deny` keeps every name but those listed. A list not set keeps everything at
its level. Names are compared exactly, after JSON unescaping; another spelling is another name.

- `allow: []` cuts everything at its level.
- With `capabilities: { allow: [...] }`, list `extensions` too, or every extension is cut with it.
- `extensions` may be an object (its keys are the ids) or a list of strings. A list element that is not a string has no
  name: `allow` cuts it, `deny` keeps it. Client capabilities that are not an object, or `extensions` that is neither
  an object nor a list, hold no names and are left as they are.
- The filter reads `tools/call` requests only, and none on the wait route. Capabilities a client sends once, on
  `initialize` (revisions before `2026-07-28`), are not filtered. `task` is a params field, not a capability.
- `_meta` is not part of what an approval covers, so a yes holds whether or not something was cut.

One rule behind every gateway: what the filter does not let through is cut where the gateway can forward edited params,
and the call is refused where it cannot. A refused agent is told which names to stop declaring.

| Gateway | A call declaring a filtered name |
|---|---|
| agentgateway (`ext_mcp`) | Goes on with the name cut out |
| Envoy (`ext_authz`) | Refused: ext_authz cannot change the body. Before filtering a name your clients always declare, know that until they stop they reach only the wait tool through Envoy |
| Check API | Goes on with the name cut out when the caller sets [`replaces_params`](check-api.md#the-request), else refused |

### Argument exemptions: `no_approval_when`

A rule that requires approval may name the exact argument sets with which a call runs without it:

```yaml
gate:
  policy:
    kind: rules
    rules:
      - server: [builds]                     # an exempting rule names server and tool as a list or {regex: …},
        tool: [deploy]                       # never a glob
        require: reviewed                    # an exemption only sits on a rule that requires approval
        no_approval_when:                    # one or more whitelists; a call that fits any one runs unasked
          - arguments:
              mode:    { values: ['dry-run', 'plan'] }                     # required unless optional: true
              target:  { regex: '[a-z][a-z0-9-]{0,62}', optional: true }   # a string, full match, RE2 syntax
              verbose: { values: [true, false], optional: true }
          - arguments: {}                    # deploy with no arguments at all
    default: none
```

**Name matchers.** `server` and `tool`, on every rule, take one of three forms: a string is a glob
(fnmatch, case-sensitive, as before); a list holds exact names; `{regex: …}` is an RE2 pattern matched against the
whole name. On a rule with `no_approval_when`, `server` and `tool` must be given, each as a list or a regex, never
a glob: a new server or tool gains no unasked call until it is named.

**Rules target tools, never agents.** A rule has four keys: `server`, `tool`, `require` and `no_approval_when`.
Approval rules say which tools need a person, the same for every agent, and an exemption is a property of the tool
and its arguments: no agent is exempted over another. Which agents may call a tool at all is the gateway's
authorization, so an agent that should not use a tool has it disabled there. A rule that still gives `principal` or
`attributes` is refused at load as an unknown key.

**Matching.** When the matched rule has `no_approval_when`, the call runs without approval if, and only if, it fits
at least one whitelist: **every** key of `arguments` is named in it (exact code points), **every** named argument
not marked `optional` is present, and **every** present value is accepted by its argument. Otherwise the rule's
`require` applies. A missing `arguments` counts as no arguments. A call carrying any top-level params field besides
`name`, `arguments` and `_meta` fits no whitelist.

- `values` accepts a value identical to one listed: same JSON type and value. Strings, integers and booleans only;
  `true` never equals `1`, `"1"` never equals `1`. No case folding, trimming or glob.
- `regex` accepts a JSON string the pattern matches in full (RE2's full match, never the pattern wrapped as
  `^…$`), read as UTF-8 text. `.` excludes newline unless the pattern says `(?s)`. A non-string value is not
  accepted.
- `null`, floats, arrays and objects are never accepted. There are no nested paths.
- Examples that need approval: `{mode:"Dry-Run"}`, `{mode:"dry-run", force:true}`, `{mode:"dry-run", MODE:"x"}`,
  `{target:"web"}` (mode missing), `{mode:"dry-run", target:"Web 1"}`, `{mode:"dry-run", verbose:1}`.

Rules stay first match wins: an exempting rule placed after a broader rule that matches the same calls never
applies. A gated call on an exempting rule is told, in the Pending words, every whitelist of that rule ("This tool
runs without approval when called with only: …", each name and pattern written as a JSON string), so an agent can
choose an exempt form. That text is at most 10,000 characters: forms that do not fit are left out, and it then ends by
saying that more exist. By then its Approval is
filed, and stays in the approvers' queue until answered or past its `answer_deadline`.

**Read as JSON Schema**, for authors who know it: a whitelist is `properties` with `additionalProperties: false`;
an argument without `optional: true` is in `required`; `values` is `enum` without numeric equality (`1` is not
`1.0`, and floats are never listed); `regex` is `pattern` anchored at both ends (`pattern` alone is an unanchored
search) and in RE2 syntax rather than ECMA-262. Pasting a tool's `inputSchema` is not a whitelist: it describes what
the tool accepts, which would exempt every call.

**Patterns.** Every regex, on any rule, must compile under RE2 (no backreferences or lookaround) and may not set
the `i` flag: RE2's `(?i)` folds Unicode case (`(?i)k` matches U+212A, the Kelvin sign), where matching promises
none. Single-quote every regex and string value in YAML: in a double-quoted string `"\b"` is a backspace and an
unknown escape is a load error.

**The match-anything floor.** A regex on an exempting rule (an argument's `regex`, or a `{regex: …}` name matcher
there) is refused if it fully matches the empty string, or fully matches **every** one of these newline-free,
printable-ASCII probes: `a`, `Z`, `0`, `-`, a space, `prod; rm -rf /`, `../../etc/passwd`, `$(id)`, `` `id` ``,
`a|b&c>d<e`, `'"\`, and every printable ASCII character once (U+0020 to U+007E in order). It refuses `.*`, `.+`,
`[^\n]+`, `[ -~]+` and `[a-z]*`, and accepts `[a-z][a-z0-9-]{0,62}`. Open-ended repetition (`*`, `+`, `{n,}`) is
allowed: `[a-z][a-z0-9-]*` passes. It is a floor, not a judge: `[a-z0-9]{1,1000}` passes it too, so keep patterns
as narrow as the tool allows.

| Key | Meaning |
|---|---|
| `listeners.health` | `/healthz` and `/readyz` over plain HTTP ([operations](../operations.md#health-endpoints)) |
| `drain` | On `SIGTERM` or `SIGINT`, `/readyz` answers 503 for this long while every listener still serves; then the listeners close ([operations](../operations.md#stopping)). The wait server and Approvals have the same key. Default `5s` |
| `check_budget` | The whole check (policy, claim, request) must finish within it, or the call is refused as `unavailable`. Must be below every `hook_timeout`. When the gateway's hook sends a gRPC deadline, the check finishes 250 ms before it instead, if that is sooner, so the verdict still reaches the gateway; a deadline with less than 250 ms left is refused as `unavailable` at once. What is left of it is sent to Approvals as each call's gRPC deadline, and Approvals commits nothing (no yes is spent) once too little of it is left to answer in time. Default `5s` |
| `approvals` | Approvals' requests listener as a gRPC target (`dns:///host:port`: every address the name resolves to is used in turn), the CA that signed its certificate (system roots when left out), and the gate's bearer |
| `check_api` | The [Check API](check-api.md): `grpc`, `json`, or both. `exposed_wait_tool` is named in the refusal's words |
| `ext_mcp` | The [agentgateway](agentgateway.md) hook. `principal_key`: the key in the processor's `metadata` that carries the principal. `hook_timeout`: the gateway's own timeout on the hook (agentgateway's default is 10 s) |
| `ext_authz` | The [Envoy](envoy.md) hook. `hook_timeout` has no default: set Envoy's `ext_authz` timeout to it. `principal_path`: the filter's dynamic-metadata namespace, then the keys down to the principal string. `server_key`: the `context_extensions` key naming the route's server |
| `client_capabilities` | Optional [capability filter](#the-capability-filter-client_capabilities): which client capabilities and extensions a call may declare to its tool server. Left out, nothing is filtered |
| `policy` | `kind: rules` is the built-in policy; AuthZEN and OPA adapters are planned (milestone 5). A rule matches when its server and tool matchers both match (a glob, a list of exact names, or `{regex: …}`: [name matchers](#argument-exemptions-no_approval_when)). The first matching rule decides; with none matching, `default` does. `require` names a requirement, or `none` for no approval |

Each mapping listener is optional; a gate serves the ones present. `exposed_wait_tool` is the wait tool's name as
agents see it through that gateway: with agentgateway's `prefixMode: always` it is `<wait_route.server>_<tool>`;
Envoy routes each server on its own path and does not prefix, so there it is `wait.tool` itself.
Every mapping is an optional adapter in front of one gateway-neutral core: the core sees only the principal, the
server, the hook's deadline and whether the gateway can replace params, never a gateway's own keys. Policy sees
only the server, the tool, the arguments and the other params fields.

## `wait`

```yaml
wait:
  listeners:
    mcp: { host: 0.0.0.0, port: 8443, tls: { cert: /etc/tool-approvals/wait.pem, key: /etc/tool-approvals/wait-key.pem } }
    health: { host: 0.0.0.0, port: 8081 }
  drain: 5s # default
  tool: approval_wait # default
  approvals: # leave out and the wait server answers discovery but refuses every call ("not configured")
    address: dns:///approvals.example.com:9443
    ca: /etc/tool-approvals/ca.pem
    credential: { env: WAIT_APPROVALS_BEARER }
  max_hold: 15m # default
  tasks: enabled # default; disabled: no MCP Tasks, every wait is a held call
  task_poll_interval: 5s # default
```

| Key | Meaning |
|---|---|
| `listeners.mcp` | Streamable HTTP at `/mcp`, stateless: any replica serves any request |
| `tool` | The wait tool's name on the wait server. Default `approval_wait` |
| `approvals` | As for the gate, with the wait server's bearer |
| `max_hold` | A held call returns `still-waiting` after this long; the agent calls again. Default `15m` |
| `tasks` | `enabled` serves [MCP Tasks](wait.md#mcp-tasks) for the wait tool; `disabled` neither advertises nor serves them, so every wait is a held call (`tasks/get` is an unknown method). Default `enabled` |
| `task_poll_interval` | The `pollIntervalMs` a Wait Task suggests. Default `5s` |

The behaviour is in [the wait tool and MCP Tasks](wait.md).

## `approvals`

```yaml
approvals: # `approvals migrate` reads only approvals.database
  listeners:
    requests: { host: 0.0.0.0, port: 9443, tls: { cert: /etc/tool-approvals/approvals.pem, key: /etc/tool-approvals/approvals-key.pem } }
    approvers: { host: 0.0.0.0, port: 8080 } # the desk, behind a TLS-terminating proxy at public_url
    health: { host: 0.0.0.0, port: 8081 }
    answers_grpc: { host: 0.0.0.0, port: 9446, tls: { cert: /etc/tool-approvals/approvals.pem, key: /etc/tool-approvals/approvals-key.pem } }
    answers_json: { host: 0.0.0.0, port: 8446, tls: { cert: /etc/tool-approvals/approvals.pem, key: /etc/tool-approvals/approvals-key.pem } }
    admin: { host: 0.0.0.0, port: 8447, tls: { cert: /etc/tool-approvals/approvals.pem, key: /etc/tool-approvals/approvals-key.pem } }
  drain: 5s # default
  database:
    dsn: { file: /run/secrets/approvals-dsn } # postgresql://approvals@db.example.com/approvals, direct, no pooler
    lock_timeout: 1s # default; at most a quarter of gate.check_budget
    pool_size: 5 # default; connections kept open per replica
    max_overflow: 10 # default; more under load
    pool_timeout: 1s # default; how long a request waits for a connection
  retention: 90d # default; at least the longest answer_deadline + use_window
  caps:
    waiting_per_principal: 10 # default
    live_waits_per_principal: 10 # default
  idp:
    issuer: https://id.example.com
    client_id: approvals-desk
    client_secret: { file: /run/secrets/idp-client-secret }
    groups_claim: groups # default
  desk:
    surface: desk # a native surface
    public_url: https://approvals.example.com
    session_key: { file: /run/secrets/desk-session-key } # at least 32 bytes
    form_key: { file: /run/secrets/desk-form-key } # at least 32 bytes, separate from the session key
    web_app: # the web app manifest the list links, so the desk can be installed (Web Push on iOS needs it)
      name: Approvals # default; the installed app's name
      icons: # default: the desk's own
        - { file: /etc/tool-approvals/icon-192.png, sizes: 192x192, type: image/png }
        - { file: /etc/tool-approvals/icon-512.png, sizes: 512x512 } # type: image/png is the default
  delivery:
    attempt_timeout: 5s # default; one webhook or push attempt
    give_up_after: 24h # default; a channel failing longer than this dead-letters events older than it (retention is at least it)
```

| Key | Meaning |
|---|---|
| `listeners.requests` | ApprovalRequests (gRPC), for the gate and the wait server only. Needs `tls` |
| `listeners.approvers` | The [desk](desk.md), plain HTTP behind a TLS-terminating proxy that serves `public_url` |
| `listeners.answers_grpc`, `listeners.answers_json` | The [Answers API](answers-api.md) for integrated surfaces, over gRPC and as proto3 JSON; each optional, each needs `tls` |
| `listeners.admin` | The [audit report](audit.md) for operators; optional; needs `tls` |
| `database.dsn` | Any libpq connection string, straight to Postgres with no pooler in between: Approvals holds a `LISTEN` connection and takes advisory locks ([operations](../operations.md#postgres)) |
| `database.lock_timeout` | How long a unit of work waits for any lock (a principal's, a row's, the commit-order lock) before it fails and the request is refused as unavailable; never longer than what is left of the caller's deadline. At most a quarter of `gate.check_budget` when the file has both: one check can meet four lock waits in a row (claim's row and commit-order locks, then request's principal and commit-order locks). Default `1s` |
| `database.pool_size`, `database.max_overflow`, `database.pool_timeout` | Each replica's connection pool: connections kept open (default `5`), more opened under load (default `10`), and how long a request waits for one before it is refused as unavailable (default `1s`, on the scale of a lock wait and well inside `gate.check_budget`). The change feed holds one more connection of its own |
| `retention` | An ended Approval (with its waits, answer and events) is deleted this long after it ended. At least the longest `answer_deadline` + `use_window` of a requirement, so a Wait Task never outlives its Approval. Default `90d` |
| `caps.waiting_per_principal` | Approvals one principal may have waiting; past it the gate answers `queue_full`. Default `10` |
| `caps.live_waits_per_principal` | Open waits one principal may hold; past it a wait is refused. Default `10` |
| `idp` | The OpenID Provider the desk signs approvers in with: discovery at `<issuer>/.well-known/openid-configuration`, a confidential client, the groups claim. See [the desk](desk.md#identity-provider-requirements) |
| `desk.surface` | The native surface the desk answers as |
| `desk.public_url` | The desk's external HTTPS address; the sign-in callback is `<public_url>/callback` |
| `delivery.attempt_timeout` | One webhook or Web Push attempt; past it the channel pauses with backoff. Default `5s` |
| `delivery.give_up_after` | Once a channel has been failing (paused since its last 2xx) for longer than this, an event older than this is dead-lettered and delivery moves on. Default `24h`; `retention` must be at least it when any channel is configured |
| `desk.web_app.name` | The installed web app's `name` and `short_name` in the [manifest](desk.md#installing-the-desk-as-a-web-app). Default `Approvals` |
| `desk.web_app.icons` | The manifest's icons, each a `file` the desk reads when it starts (refused if unreadable or empty) and serves at `/icons/<n>`, its `sizes` (`WIDTHxHEIGHT`, several separated by spaces, or `any`) and `type` (an `image/` media type, default `image/png`). Without any, the desk's own 192×192 and 512×512 PNGs |
| `desk.session_key`, `desk.form_key` | Two separate secrets of at least 32 bytes (refused if they are equal), the same on every replica. The session key signs the sign-in cookie, so whoever holds it can mint a qualifying session: guard it as answer authority |

## `channels`: where Approvals sends events

```yaml
# Where Approvals sends events: CloudEvents over signed webhooks (Standard Webhooks), and Web Push. A notice carries
# routing data and the desk link, never the call's arguments or the agent's words.
channels:
  - name: approver-notices
    kind: webhook
    url: https://hooks.example.com/approvals
    signing_secret: { env: NOTICES_SIGNING_SECRET } # whsec_ and base64 of the key
    events: notices # approval.waiting and approval.resolved
  - name: audit-archive
    kind: webhook
    url: https://audit.example.com/ingest
    signing_secret: { env: AUDIT_SIGNING_SECRET }
    events: audit # an audit sink: every event, approval.answered included
  - name: browser-push
    kind: web_push
    vapid_private_key: { env: VAPID_PRIVATE_KEY } # a PEM P-256 private key
    vapid_subject: mailto:approvers@example.com
    push_origins: [https://push.example.com] # a subscription's endpoint must start with one of these
    subscription_max_age: 30d # default; notices only this long after a browser's last registration
```

| Key | Meaning |
|---|---|
| `kind: webhook` | CloudEvents in structured JSON mode, POSTed to `url` and signed per [Standard Webhooks](https://www.standardwebhooks.com/) with `signing_secret` (`whsec_` followed by the base64 key). `events: notices` sends `approval.waiting` and `approval.resolved`; `events: audit` makes it an audit sink that receives every event |
| `kind: web_push` | Web Push of `approval.waiting` to every browser an approver registered through the desk, whose groups route the event. `vapid_private_key` is a PEM P-256 private key; `vapid_subject` a `mailto:` or `https:` contact; `push_origins` the push services' https origins: a subscription whose endpoint starts with none of them is refused, and nothing is sent anywhere else. `subscription_max_age` (default `30d`, a positive duration): a subscription receives notices only this long after its last registration, since it routes on the groups its approver held then; approvers renew by revisiting the desk's list, and someone removed from an approver group stops receiving notices within it. At most one |

Delivery is at least once and in event-id order per channel: [channels](channels.md).

## Every rule `config check` enforces

Besides each value's grammar and the unknown-key and duplicate-key refusals:

- `assurance`: no level name and no `acr` value twice.
- `surfaces`: no name twice; each `cap` a known level; a native surface binds the digest; each integrated surface has
  exactly one registry entry of kind `surface` with its name. `floor.min_assurance` a known level.
- `requirements`: not named `none`; `min_assurance` a known level; at or above the floor (level and sign-in age);
  at least one approver group and one allowed surface; every allowed surface known, with a cap at least the
  requirement's minimum. With an `approvals` section, also: every approver group's `claim` is
  `approvals.idp.groups_claim` (the only claim the desk reads groups from).
- `registry`: no bearer hash or client certificate on two entries; grants from the grant table, each one the
  entry's kind may hold; every `surface` entry names an integrated surface; a client-certificate entry granted only
  `check` and `wait.call`, and some listener serving its grants has `tls.client_ca`.
- Every listener that accepts registry bearers (`gate.check_api.*`, `gate.ext_mcp.listener`,
  `gate.ext_authz.listener`, `wait.listeners.mcp`, `approvals.listeners.requests`, `approvals.listeners.answers_grpc`,
  `approvals.listeners.answers_json`, `approvals.listeners.admin`) has `tls`.
- `gate.check_budget` below every configured `hook_timeout`; every policy `require` and `default` a known
  requirement or `none`. A rule has no `principal` or `attributes`, and `gate.ext_mcp` and `gate.ext_authz` no
  `attributes` (`Extra inputs are not permitted`).
- Every `{regex: …}` and argument `regex`, on any rule: compiles under RE2 and does not set the `i` flag.
- A rule with `no_approval_when` (paths `gate.policy.rules[i]`, `…no_approval_when[j]`, `…arguments.<name>`):
  requires approval (`an exemption needs a rule that requires approval`); its `server` does not match the wait
  route's server (`the rule's server matches the wait route, which is decided before policy`); names `server` and `tool` each as a list or a regex (`an exempting rule
  names this as a list or a regex, not a glob`, also when one is left out); when both are lists, not every listed
  pair is matched by earlier rules (`rules[k] decides every call this rule names, so its exemptions never apply`; a
  rule naming a regex is not judged); each regex there clears the match-anything floor
  (`matches anything`); `no_approval_when` not empty and no whitelist the same as another
  (`the same whitelist as no_approval_when[k]`, whatever the order of its arguments and values).
- Each exempt argument: exactly one of `values` and `regex` (`give exactly one of values and regex`); `values` not
  empty, only strings, integers and booleans, none listed twice (`a value is listed twice`) and no string holding
  NUL (`a string holds NUL`); no name empty or padded with whitespace (`an argument name is empty or padded`). Names
  are exact, so `mode` and `MODE` are two arguments and load together.
- `gate.client_capabilities`: at least one of its two lists (`name at least one of capabilities and extensions`); each
  gives exactly one of `allow` and `deny` (`give exactly one of allow and deny`), with no name twice (`a name is listed
  twice`) and a `deny` that is not empty. A filter beside `gate.ext_authz`, which cannot cut, is not an error.
- `gate.ext_authz` needs Envoy's types installed (the `envoy` extra; the image carries it).
- `channels`: no name twice; at most one `web_push`; a webhook `url` an absolute http or https URL; every
  `push_origins` entry an https origin; `vapid_subject` a `mailto:` or `https:` URI; with any channel,
  `approvals.retention` at least `approvals.delivery.give_up_after`, and `attempt_timeout` below `give_up_after`.
- `approvals.desk.surface` a known native surface; `approvals.retention` at least the longest `answer_deadline` +
  `use_window` of a requirement (how long a Wait Task may be followed).
- `approvals.database.lock_timeout` at most a quarter of `gate.check_budget`, when the file has both sections.

When a command starts it also checks that its sections are present and its secrets resolve (and that each desk key
is at least 32 bytes, that the two desk keys differ, and that each `desk.web_app.icons` file reads and is not
empty). A change takes a restart; there is no reload.
