# Tasks rule, argument exemptions and precise keys: rules in the core, the same on every gateway

> **Status:** proposed 2026-12-11; slices A and B built. Re-derived the same day from the maintainer's answers A, B
> and C (§0, §7): rules target tools only, gateway attributes are removed everywhere (Check API field 4 included),
> and the gate compares keys exactly instead of guessing how other readers fold them. §9 "Revision 2" lists the code
> changes this asks for.
> **Layer:** module and interfaces (core rules, the policy-file schema, the Check API request). It reopens one
> system-layer sentence (§2, "Reopened") and removes one system-layer noun, gateway attributes (§3).
>
> `domain (agreed)` → `system (one sentence reopened, one noun removed)` → `service (unchanged)` →
> **`module + interfaces (this page)`** → `implementation`
>
> **Asked of the maintainer:** nothing open (§7).

## 0. The maintainer's words

Verbatim, dated, tagged. Only R1 and R2 are requirements; everything else is guidance and does not freeze the design.

| Tag | Date | Words |
|---|---|---|
| Guidance (ports) | 2026-11-18 | "tool-approvals should be built on interface ports rather than hardcoding/requiring envoy as the gateway" |
| Rule (one core) | 2026-11-19 | "why is this an envoy specific question? the rules should be the same across all gateway providers" (every behaviour rule lives once in the core; an adapter only translates) |
| Guidance (agents) | 2026-12-11 | "we expect agents to be able to adapt and understand the responses from the pending tool approvals" |
| Guidance (whitelist) | 2026-12-11 | "the whitelist should be explicit but still allow some dynamic attributes like a target name. The config must account for these nuances so the infra author can craft the auto-approve precisely" |
| Guidance (matching) | 2026-12-11 | "I would suggest a list or regex rather than a full dont-care `*`" |
| Guidance (gateways) | 2026-12-11 | "I dont know. what does envoy have to do with this?" (read: one core rule, no per-gateway question) |
| Guidance (open-ended regex) | 2026-12-11 | "No, allow open-ended" |
| Guidance (arrays) | 2026-12-11 | "Not now" |
| Guidance (A, tools) | 2026-12-11 | "Tools require approvals, not agents. We target tools, not agents, at this layer." Earlier: "At the approval layer, I am only configuring which tools — that the agent already has access to — require manual authorization. That list is absolute and there are no special clients that get to subvert approval of gated tools. And any agents that shouldn't get access would simply have it disabled entirely for that agent client." |
| Guidance (B, keys) | 2026-12-11 | "If an extra space is a security hole, then we have an architectural problem. Signals for the approval service should have precise keys that the approval service can extract." |
| Guidance (C, Check API) | 2026-12-11 | Picked "(A)": remove field 4 from v1 now, reserve its number and name, let this one release through the buf breaking-change check with a one-time exception, and change the docs to say a 0.x release may remove fields. No v2 |
| **R1** requirement | 2026-11-12 | An approval answer counts only from a signed-in approver with a passkey confirmation under 2 minutes old. No agent can read, answer or change approvals |
| **R2** rule | 2026-11-16 | This repository is public open source: nothing about any one installation goes in it; an installation's values are configuration |

## 1. New terms

| Term | Meaning |
|---|---|
| Tasks declaration | On one request, `_meta["io.modelcontextprotocol/clientCapabilities"].extensions` naming `io.modelcontextprotocol/tasks`, as a member key of the object form or an element of the list form. It says the client *could* follow a task. Under SEP-2663 it is what lets a server answer that request with a task |
| Client capabilities | The object at `_meta["io.modelcontextprotocol/clientCapabilities"]` (protocol revision `2026-07-28`): the one fixed-schema object on the call path the gate reads |
| Capabilities allowlist | The capability names revision `2026-07-28` defines: `elicitation`, `experimental`, `extensions`, `roots`, `sampling`. The gate forwards only these members of the client capabilities (§2) |
| Open map | An object whose member names are data, not schema: `_meta`, `extensions`, `experimental`, `arguments`. Its names are compared exactly (RFC 8259 §8.3), never folded |
| Task request | The `task` member in `tools/call` params: an explicit ask to run this call as a task |
| Forwarded params | The params bytes the gateway forwards after a Pass: the received bytes, or the received bytes with the client capabilities rebuilt (every Tasks declaration and every member outside the allowlist cut out) |
| Replaces params | Whether a mapping's gateway can forward bytes other than the ones it received. For the agentgateway and Envoy mappings a fact fixed in the mapping's code; for the Check API the caller's request field. Never operator config |
| Exemption | `no_approval_when` on a requiring rule: one or more argument whitelists. A call that fits one runs without approval |
| Argument whitelist | Every argument an exempted call may carry, each with what it accepts (`values` or `regex`) and whether it may be left out |
| Name matcher | What a rule's `server` and `tool` hold: a glob (as before), a list of exact names, or `{regex: …}` |
| Key fold | NFKC, casefold, NFKC again, format characters (Unicode category Cf) removed. Used only at config load, to refuse a whitelist naming two arguments that fold to one name; it lives in `config/sections.py` and never reads a call |
| Match-anything floor | The load check that refuses a regex accepting the empty string or every probe in a fixed set (§3) |

## 2. Rule 1: the Tasks rule, and precise keys on the call path

### Root cause

`parse_call` treated a *declaration* (the client could follow a task) and a *request* (run this call as a task) as
one thing: both were `task-requested`. Some MCP clients declare Tasks on every call, so behind the gate they
reached only the wait tool. Stripping the declaration in one gateway's config works there, but puts a protection in
config, per gateway.

A second root cause sits under the first fix. JSON leaves it to each reader how it compares member names. The gate
compares exactly; Go's `encoding/json`, filling a typed struct, matches names case-insensitively with Unicode
folding, last key winning. So the gate and the upstream server could read the same bytes differently, and the
previous revision's look-alike folds tried to predict every such reader. The maintainer's answer B names the class:
signals need precise keys, not guesses at what a reader might fold.

### Prior art

- SEP-2663: a server may answer a declaring client with a task or a plain result; a client that did not declare
  never gets a task.
- agentgateway's ext_mcp result `mutated` replaces JSON-RPC `params` before forwarding, and the gateway does not
  re-run other RBAC on the mutated request.
- The gate already decides on exact params bytes and leaves `_meta` out of the approval fingerprint (`CallIdentity`).
- Content Disarm and Reconstruction: rebuild a document from the structure you know, drop the rest.
- Allowlist binding against mass assignment (OWASP): bind only named fields of a fixed-schema object.
- RFC 9112 §6.3: an intermediary removes ambiguous framing rather than guess which reading the next hop takes.
- I-JSON (RFC 7493): no NUL-terminated or lone-surrogate strings, so every reader sees the same text.
- Transcoders that drop unknown fields of a known message when they re-encode it.

### Alternatives

| | A. Refuse `tasks/*` off the wait route | B. Each gateway's config strips the declaration | **C. The core rebuilds the capabilities; a mapping that can forward the result does (chosen)** |
|---|---|---|---|
| Can a task stand behind a gated call? | Yes: the server still sees the declaration | No, where config is right | No per-request declaration reaches a server but the wait server; see the residual |
| Where the rule lives | Partly in gateway config | In every gateway's config | Once, in the core |
| Config missing | Fails open | Fails closed | No config exists; without the ability the gate refuses, as before |

For the keys: **cut every `_meta` key the gate does not know** was rejected. It drops other clients' metadata (trace
context, client ids), and behind Envoy, which cannot rewrite, every call carrying such a key would be refused.
**Fold-and-refuse** (the previous revision) was removed: it guesses at readers and cannot be complete.

### Reopened: one system-layer sentence

`design/system.md` (§The executor seam) says "Gated calls that declare Tasks stay refused behind gateways, because
the follow-ups would skip the gate (E3)." This record replaces it with: "A gated call's Tasks declaration is cut out
before it reaches the server, so no task and no follow-up stands behind it (E3); a gateway that cannot replace
params refuses a declaring call." E3 itself (no follow-up skips the gate) is unchanged. The executor seam stays open:
an executor would answer the gated call with its own task, on its own route, as a second caller of `claim`; the
upstream server still never sees a declaration, and the executor takes Check API verdict field 8 as reserved.

### The rule, split where the code that enforces it lives

**In `kernel/calls.py` (`parse_call`, used by the gate and by Approvals):**

> **Reading the call's `_meta`.** A `task` member in params is refused (`task-requested`). A NUL or a lone surrogate
> anywhere in `_meta`, in any key or string at any depth, is refused (`malformed`). Keys are compared exactly, after
> JSON unescaping; nothing is folded. When `_meta["io.modelcontextprotocol/clientCapabilities"]` is an object it is
> rebuilt from the capabilities allowlist: every member whose key is not exactly `elicitation`, `experimental`,
> `extensions`, `roots` or `sampling` is cut (`tasks`, the 2025-11-25 capability; `Extensions`; anything unknown).
> When the kept `extensions` is an object or a list, every member or element naming `io.modelcontextprotocol/tasks`
> exactly is cut. The parsed call carries `forward_params`: the received bytes with those cuts (the splice below),
> or none when nothing was cut. **Postcondition:** `parse_call` on `forward_params` returns the same `CallIdentity`,
> finds nothing to cut, and the bytes before and after the `_meta` value are identical to the received ones;
> otherwise the call is refused (`task-requested`).

**In `gate/core/check.py` (`CheckCore.check`):**

> **Forwarding.** Off the wait route, a parsed call with `forward_params` is refused (`task-requested`) when the
> gateway cannot replace params (`GatewayContext.replaces_params` false). Otherwise it is decided on its identity,
> which the cut never touches: Approvals receives `forward_params` in the `CallRef`, and a Pass names them
> (`Pass.params`). On the wait route nothing is parsed and every call passes unchanged.

**In `approvals/app/requests.py` (`_known`):** a `CallRef` whose params still need a cut (`forward_params` not none)
is refused (`task-requested`). The gate never sends one, so this keeps Approvals' own guard for every Requests
caller.

**In `gate/core/messages.py`:** method names are an open, exact namespace. Only `tools/call` exactly is checked;
every other method passes on unchecked, `TOOLS/CALL` and `tools / call` included (agentgateway never shows the gate
another method anyway).

**The splice (exact).** The walker works on the strictly decoded text, so offsets are characters and the result is
re-encoded as UTF-8 (lossless, because the decode was strict). A container (an object or list) holds items
`0…n-1`; item `i` spans `[s_i, e_i)`, from its key's opening quote (object) or its value's first character (list) to
its value's end. The bytes `[e_i, s_{i+1})` are a separator: whitespace, one comma, whitespace. With `K` the kept
items in order, the container is rewritten as the bytes from its opening bracket to `s_0`, then each kept item
followed, except the last kept one, by the separator that originally followed it, then the bytes from `e_{n-1}` to
its closing bracket. Cutting every item leaves `{` + the original leading whitespace + the original trailing
whitespace + `}` (or the list brackets). Everything outside the container is identical. The rebuild is two splices
in order: the `extensions` items first, then the capabilities members, each on a fresh walk of the text the one
before produced; the postcondition checks the final text.

Why it holds: the server receives no per-request declaration, so under SEP-2663 it can only answer that call
plainly; with no task behind the call there are no `tasks/*` messages to guard. A reader that folds the
capabilities' member names (the Go case) finds only the five names the revision defines, spelled exactly, so there
is nothing for it to fold onto `extensions`. Open maps are read exactly by every reader that follows JSON's own rule
for names and MCP's key format, so a differently spelled key is a different key to them as to the gate. The cut
touches only `_meta`, outside `CallIdentity`, so a yes is the same whether or not the call carried it, and the
approver sees exactly the call that runs. The postcondition fails closed on any cut the splice got wrong.

**Residual.** (1) `initialize` and every other non-`tools/call` message pass unchecked, so where a protocol version
lets a session-level capability stand in for the per-request one, a server still sees it; a server that answers
with a task despite SEP-2663 would then receive `tasks/*` follow-ups unchecked (§7 answer 4). (2) A reader that
folds the names of an open map (`_meta`, `extensions`, a method name) breaks JSON's and MCP's own rules: the same
class as a server that ignores SEP-2663.

### Capability, not a rule

Each mapping only says whether its gateway can replace params; the rule is the core's alone. **This table is the one
place the Envoy limit is described**; every other mention links here.

| Mapping | `replaces_params` | A `tools/call` off the wait route whose capabilities need a cut |
|---|---|---|
| agentgateway ext_mcp | `true` (code) | `mutated` with the forwarded params and the same header mutation; the guardrail stays last, because the gateway runs no other RBAC on a mutated request |
| Envoy ext_authz | `false` (code): ext_authz can change headers, never the body | `task-requested`: a client that declares Tasks, or sends a capability outside the allowlist, on every call reaches only the wait tool behind Envoy |
| Check API | the caller's request field | `pass_with_params` when the caller sets it, else `task-requested`. A caller that sets it must forward `forward_params` **in place of** the params span; forwarding the original body fails open, and `check-api.md` says so |

## 3. Rule 2: argument exemptions, on rules that target tools

### Root cause

`PolicyInput.arguments` reached the policy parsed, but `RulesFilePolicy` ignored it: a tool could only be gated as a
whole. An operator who wants `deploy` in dry-run mode to run unasked had no way to say so in the core.

### Rules target tools

Answer A: "Tools require approvals, not agents." A rule says which tools need a person; which agent may reach a tool
at all is the gateway's authorization. So **every** rule loses `principal` and `attributes`, not only exempting
rules. A rule has four keys: `server`, `tool`, `require` and `no_approval_when`. A file that still has either removed
key is refused at load as an unknown key, with the schema's own text (`Extra inputs are not permitted`); no special
message is added, since that would be a deprecation shim.

**Gateway attributes go too.** The gate cannot tell whether an attribute names a tool or an agent, and policy was
their only reader. They are removed from the adapters' config (`gate.ext_mcp.attributes`,
`gate.ext_authz.attributes`), the gateway port (`GatewayContext.attributes`), the policy input
(`PolicyInput.attributes`), the config check that every rule's attributes are mapped (`_rule_attributes`), the
policy's missing-attribute refusal (`MissingAttribute`), and the Check API request (field 4, below).

**What the policy port receives:** server, tool and arguments only (`PolicyInput(server, tool, arguments)`). When
the AuthZEN adapter is built (milestone 5), it sends a fixed subject naming the gate.

**The principal stays where it is not a rule:** the call's identity (a yes is spent only by the agent that asked),
the per-agent queue caps, binding a wait to the agent that opened it, and audit and events.

**The Check API request (answer C).** `gateway_attributes = 4` is removed from `check/v1` now; its number and name
are reserved, so neither is ever reused. This one release passes the breaking-change check by a one-time exception
(§9), and the API docs say that a 0.x release may remove fields. There is no v2. After the release, a gRPC caller
that still sends field 4 has it dropped as an unknown field; a JSON caller sending `gatewayAttributes` gets HTTP 400
(unknown field), as for any other.

### Prior art

- AWS IAM `Condition`: exact operators preferred to patterns; a missing key makes the condition false.
- Cedar `when { context.x == "v" }`: typed equality.
- JSON Schema `properties` + `required` + `additionalProperties: false` + `enum` + `pattern`: weighed below.
- Prefix rules such as `Bash(cmd:*)` in agent harnesses: their bypass history is why there is no match-anything.
- RE2: regular expressions in linear time, no backtracking, so a pattern cannot be made to run for ever.

### Choice

An exemption sits on the requiring rule it exempts, so it can only remove that rule's approval step, never add one.
Rules stay first-match-wins, so an exempting rule placed after a broader requiring rule never applies; the load
check below refuses the provable case, and §6 states the rest. It is an explicit whitelist over the call's **whole**
argument set: an argument the whitelist does not name means approval is required. On an exempting rule `server` and
`tool` are a list or a regex, never a glob.

**Why not a JSON Schema profile.** Infra authors know the vocabulary, and MCP tools publish `inputSchema` in it. But
a profile would keep the names and change the meanings: JSON Schema `pattern` is an unanchored ECMA-262 search, so
authors would write `^…$` and meet the `^a|b$` trap; `enum` compares numbers by value, so `1` equals `1.0`; one
whitelist entry would take three keywords in three places. And a copy of a tool's `inputSchema` describes what the
tool *accepts*, which pasted in would exempt every call. `configuration.md` gives the JSON Schema reading of each key.

### Schema

```yaml
gate:
  policy:
    kind: rules
    rules:
      - server: [builds]                     # an exempting rule names server and tool as a list or {regex: …}
        tool: [deploy]
        require: reviewed                    # an exemption only sits on a rule that requires approval
        no_approval_when:                    # one or more whitelists; a call that fits any one runs unasked
          - arguments:
              mode:    { values: ['dry-run', 'plan'] }                     # required unless optional: true
              target:  { regex: '[a-z][a-z0-9-]{0,62}', optional: true }   # a string, full match, RE2 syntax
              verbose: { values: [true, false], optional: true }
          - arguments: {}                    # deploy with no arguments at all
    default: none
```

`server` and `tool` on every rule take a name matcher: a string is a glob as before; a list holds exact names;
`{regex: …}` is an RE2 full match. `configuration.md` advises single-quoting every regex and string value: in a YAML
double-quoted string `"\b"` is a backspace and an unknown escape is a load error.

### Matching (exact text for `configuration.md`)

> When the matched rule has `no_approval_when`, the call runs without approval if, and only if, it fits at least
> one whitelist: **every** key of `arguments` is named in it (exact code points), **every** named argument not
> marked `optional` is present, and **every** present value is accepted by its argument. Otherwise the rule's
> `require` applies. A missing `arguments` counts as no arguments.

- `values` accepts a value identical to one listed: same JSON type and value. Strings, integers and booleans only;
  `true` never equals `1`, `"1"` never equals `1`. No case folding, trimming or glob.
- `regex` accepts a JSON string the pattern matches in full: the binding's `fullmatch` (RE2 `ANCHOR_BOTH`), never
  the pattern wrapped as `^…$`; patterns are `str` (RE2's UTF-8 mode), never `bytes`. `.` excludes newline unless
  the pattern says `(?s)`. A non-string value is not accepted.
- `null`, floats, arrays and objects are never accepted. There are no nested paths. Arrays stay out (§7 answer 3).
- Examples that need approval: `{mode:"Dry-Run"}`, `{mode:"dry-run", force:true}`, `{mode:"dry-run", MODE:"x"}`,
  `{target:"web"}` (mode missing), `{mode:"dry-run", target:"Web 1"}`, `{mode:"dry-run", verbose:1}`.

**The match-anything floor (exact).** A regex on an exempting rule (an argument's `regex`, or a `{regex: …}` name
matcher there) is refused at load if it fully matches the empty string, or fully matches **every** probe in this
fixed set of newline-free, printable-ASCII strings:

| Probe | Why |
|---|---|
| `a`, `Z`, `0`, `-`, ` ` (a space) | one per class: lower, upper, digit, punctuation, space |
| `prod; rm -rf /` | shell separator, flags, path |
| `../../etc/passwd` | path traversal |
| `$(id)` and `` `id` `` | command substitution |
| `a\|b&c>d<e` | pipes and redirects |
| `'"\` | quotes and backslash |
| every printable ASCII character once, U+0020 to U+007E in order (95 characters) | the whole printable range |

This refuses `.*`, `.+`, `(?s).+`, `[\s\S]+`, `[^\n]+`, `[ -~]+`, `\S*|\s*`, `[a-z]*` and `.{1,95}`; it accepts
`[a-z][a-z0-9-]{0,62}`. It is a floor, not a judge: `.{1,94}`, `[a-z0-9]{1,1000}` and `[a-z][a-z0-9-]*` pass it.
Open-ended repetition (`*`, `+`, `{n,}`) is allowed (§7 answer 2).

**Load errors (the gate does not start).** Paths are `gate.policy.rules[i]`, `…no_approval_when[j]`,
`…arguments.<name>`; the exact texts are in §9.

- `principal` or `attributes` on any rule; `attributes` under `gate.ext_mcp` or `gate.ext_authz`: unknown keys.
- `no_approval_when` on a `require: none` rule, or on a rule whose `server` matcher matches the wait route's server
  name (glob, list or regex): decided before policy, so dead config.
- An exempting rule that leaves out `server` or `tool`, or gives one as a glob string.
- An exempting rule whose `server` and `tool` are both lists and every listed pair is matched by an earlier rule:
  it can never apply. (A regex is not judged.)
- An argument with neither or both of `values` and `regex`; an empty `values`; a duplicated value; a value of a type
  that cannot be listed (YAML is read with strict types); a string holding NUL.
- An argument name that is empty or padded, or two names in one whitelist equal under the key fold.
- A whitelist identical to another on the same rule; an empty `no_approval_when` list.
- Any regex, on any rule, that RE2 cannot compile or that sets the `i` flag (RE2's `(?i)` uses Unicode simple
  folding: `(?i)k` matches U+212A, the Kelvin sign). On an exempting rule, a regex below the match-anything floor.

Nothing new can raise at run time.

**Storage and layers.** The value types live in the kernel (`kernel/whitelists.py`): pure data, no regex engine,
so the gate core's `Require` and `Pending` can carry them and the wording can render them. A value is a tagged
`Value(kind, value)` with `ValueKind` in `{STR, INT, BOOL}`, so Python's `True == 1` cannot collapse two values.
The compiled patterns live in `config/patterns.py`, the one module that imports RE2 (`google-re2`, module `re2`).
Matching is one pure function, `fits`, in `gate/policy/arguments.py`. `Require` carries `exemptions` (default
empty: a third-party policy that sets none is unchanged).

**It cannot widen access, and R1 is untouched.** tool-approvals grants no access: the gateway's authorization
decides which calls reach the gate. An exemption only turns `Require` into `NoApproval` for a call its rule already
matched and that fits a whitelist the operator wrote, whichever agent made it. Exemptions live in operator config no
agent can write; approvals and answers are not touched.

### How it shows

- **An exempted call** is `NoApproval`: no Approval, no ticket, logged by the gate like every `require: none` call.
- **A gated call whose rule has exemptions:** `Require.exemptions` travels into `Pending.exemptions`, and the Pending
  words gain one sentence per whitelist, so the agent can choose an exempt form itself: `This tool runs without
  approval when called with only: "mode" one of "dry-run", "plan"; optionally "target" matching
  "[a-z][a-z0-9-]{0,62}"; optionally "verbose" one of true, false.` Every name, string value and pattern is one
  JSON string literal (`kernel.wording.quoted`), so a backtick, quote or newline inside one cannot end the quoting.
  The call has by then already filed an Approval (§6).
- **The approval page** is unchanged; it already shows the exact arguments.

## 4. Conformance cases

The shared golden cases (`tests/gate/cases.py`) run through every mapping. The expected result of a call whose
capabilities need a cut depends only on `replaces_params` (§2 table).

| Call-path case | `replaces_params` true | false |
|---|---|---|
| Ungated call declaring Tasks (object form) | Pass, declaration cut out | `task-requested` |
| Gated call declaring Tasks, no yes yet | `Pending`; Approvals got the cut bytes | `task-requested` |
| Gated call declaring Tasks, a yes held for the same call without it | Pass, declaration cut out | `task-requested` |
| Declaration under an escaped key; among other extensions; first, middle, last and only member | Only that member cut; other bytes identical | `task-requested` |
| List form, once, twice, and once escaped (`io.modelcontextprotocol\/tasks`) | Every occurrence cut | `task-requested` |
| Capabilities with `Extensions` beside `extensions`, each naming the Tasks id | `Extensions` cut, the id cut from `extensions` | `task-requested` |
| A `tasks` capability member; an unknown member `vendor`; first, middle, last and only member | That member cut; other bytes identical | `task-requested` |
| Capabilities holding only allowlisted members and no Tasks id | Pass unchanged | Pass unchanged |
| `IO.modelcontextprotocol/clientCapabilities` naming the Tasks id (an open `_meta` key) | Pass unchanged | Pass unchanged |
| Extension id `io.modelcontextprotocol/Tasks`, `io.modelcontextprotocol/ tasks`, `io.modelcontextprotocol∕tasks` | Pass unchanged (another id) | Pass unchanged |
| A NUL or a lone surrogate in `_meta`: a progress-token string, an `experimental` key, a path key, an extension id | `malformed` | `malformed` |
| `task` member | `task-requested` | `task-requested` |
| `_meta` a string or an array | `malformed` | `malformed` |
| Wait route declaring Tasks | Pass unchanged | same |
| Approvals' Requests API given params that need a cut | `task-requested` | same |
| Method `TOOLS/CALL`, `tools / call`, `tools∕call` (Envoy, Check API caller's rule) | passes on unchecked | same |

| Exemption case (rule of §3) | Expected |
|---|---|
| `{mode:"dry-run"}`; `{mode:"plan", target:"web-1"}`; `{mode:"plan", verbose:false}`; `{}`; no `arguments` | Pass, Approvals never asked |
| `{mode:"Dry-Run"}`, `{mode:"dry-run "}`, `{mode:["dry-run"]}`, `{target:"web"}` | `Pending` |
| `{mode:"dry-run", force:true}`, `{mode:"dry-run", MODE:"x"}`, `{mode:"dry-run", "ſode":"x"}` | `Pending` |
| `{mode:"plan", target:"Web 1"}`, `{target:"web\n"}`, `{target:7}`, `{verbose:1}`, `{mode:null}` | `Pending` |
| `{mode:"dry-run"}` from two different principals | Pass for both |
| Tool `deploy2`; server `builds2` | `Pending` |
| Pending words of a gated call on that rule | Names both whitelists; a pattern holding a backtick and a newline renders as one JSON string |

Per mapping: ext_mcp answers `mutated` with the exact bytes and the header mutation; the agentgateway end-to-end
suite shows the upstream receives the rebuilt params and a Wait Task still opens and is read; a Check API caller
that does not set `replaces_params` gets `task-requested`, one that does gets `pass_with_params`, and a JSON body
with `gatewayAttributes` gets HTTP 400. Kernel tests: the postcondition refuses a deliberately broken splice (a test
seam), and a fuzz over capabilities shapes shows every output parses with the same identity and needs no further
cut. Config tests: one per load error; the floor against every pattern listed in §3; `(a)\1` raises `re2.error`.

## 5. Docs and docstrings to change

- `design/system.md`: the reopened sentence (§2); the gateway-attributes noun, port and mapping rows, and the
  CheckRequest block (field 4 reserved); milestone 2's "gateway-attribute policy" marked removed by this record.
- `design/service.md`: declaring calls behind gateways; the policy config check and the missing-attribute failure row
  removed.
- `design/module.md`: `GatewayContext` (no attributes; `replaces_params`), `PolicyInput` (server, tool, arguments),
  `ParsedCall.forward_params`, `Pass.params`, `Require.exemptions`, `Pending.exemptions`, `kernel/whitelists.py`,
  `config/patterns.py`, `gate/policy/arguments.py`, `gate/mappings/metadata.py` (renamed from `attributes.py`);
  `kernel/folding.py` and the gateway-attributes noun gone; the release row: a 0.x release may remove a contract
  field, reserving its number and name.
- Docstrings: `kernel/calls.py` (module and `parse_call`), `gate/core/check.py` (`CheckCore.check`, `Pass`),
  `gate/core/messages.py` (exact methods; the `tasks/*` rationale rests on the cut), `gate/core/ports.py`,
  `gate/policy/rules_file.py`, `gate/mappings/check_api.py`.
- `wait.md`: "the gated call itself is never a task" is explained by the Tasks rule.
- `agentgateway.md`: the guardrail may answer `mutated`, and why it stays last; §Gateway attributes deleted.
- `envoy.md`: one line linking the capability limit; §Gateway attributes for policy deleted.
- `check-api.md`: the request block without field 4 (reserved), `replaces_params`, `pass_with_params`,
  `forward_params` replacing the params span; `REASON_TASK_REQUESTED` and `REASON_MALFORMED` rewritten to §2 (no
  fold variants; NUL or lone surrogate anywhere in `_meta`); "v1 changes only by adding" becomes "v1 changes by
  adding; while the project is on 0.x a release may also remove a field, reserving its number and name, and is
  marked breaking". `answers-api.md` gets the same sentence.
- `README.md`: the MCP Tasks section, the Check API block and verdict table, and any rule showing `principal` or
  `attributes`.
- `configuration.md` and `examples/config.yaml`: rules of four keys, name matchers, `no_approval_when`, its matching
  text, why rules target tools (the gateway decides who may call a tool), the floor and its probes, load errors, the
  example of §3, the JSON Schema reading, single-quoting; `ext_mcp.attributes` and `ext_authz.attributes` deleted.
- CHANGELOG through semantic-release: the PR's squash title is `feat!:` (or carries a `BREAKING CHANGE:` footer),
  which releases one minor version on 0.x.

## 6. Costs

- **No per-agent or per-attribute requirement level.** The milestone-2 attribute-based policy is gone. An operator
  who needs a split (say, per tenant) maps it to different server names at the gateway.
- **Breaking for operators and callers:** config files with `principal`, `attributes` or adapter `attributes` must
  be edited; Check API callers stop sending `gateway_attributes` (JSON callers get 400 until they do). One minor
  release on 0.x.
- **A one-time hole in the contract check:** the release passes `buf breaking` by an exception for field deletion
  in `check.proto` against `v0.8.1` only; the exception's CI branch is dead once a later tag exists and is deleted
  in the first change after that release.
- **Client capabilities outside the allowlist are cut.** The 2026-07-28 schema calls the set open, so a client's own
  capability never reaches a server through the gate, and behind Envoy a call carrying one is refused
  (`task-requested`).
- **Envoy ext_authz:** the capability limit in §2.
- **A span splice in the kernel:** a security-relevant byte operation, now two passes, guarded by the run-time
  postcondition and by tests.
- **agentgateway's `mutated` path is unproven** on v1.7: the end-to-end suite is the build gate.
- **The residuals of §2:** session-level capabilities, servers that ignore SEP-2663, and readers that fold the names
  of open maps (`TOOLS/CALL` now passes on to a server that would fold it).
- **A native dependency:** `google-re2`. Python's `re` backtracks, so it is not safe for operator patterns matched
  against agent-chosen strings.
- **Exemptions trust the author's model of the tool.** A listed value the server reads differently still runs
  unasked. The gate does not see tool schemas.
- **Strictness costs convenience:** a tool that gains a new optional argument needs its whitelist updated before
  calls using it run unasked. That fails closed. A tool taking an array of targets cannot be exempted.
- **Rule order:** an exempting rule shadowed by an earlier one is refused only when provable; one shadowed through a
  regex loads and never applies.
- **The match-anything floor is a floor, not a judge:** `[a-z0-9]{1,1000}` and open-ended patterns pass it, by
  choice.
- **Pending words arrive after the Approval is filed.** An agent that then retries in an exempt form leaves that
  Approval in the approvers' queue until answered or past its `answer_deadline`, counting toward the agent's
  `waiting_per_principal` cap meanwhile.
- **Size of Revision 2:** about 250 lines of code removed and 120 added, 300 lines of tests changed, twelve docs.

## 7. Questions, answers and what happens next

### Answered, 2026-12-11 (general guidance)

1. **Which keys does "a list or regex rather than a full dont-care `*`" cover on an exempting rule?** `server` and
   `tool`: a list or a regex. Who may call a tool is the gateway's authorization (§0, guidance A, earlier words).
2. **Should a regex have to bound its length?** "No, allow open-ended". `*`, `+` and `{n,}` are accepted.
3. **Should a whitelist accept an array of target names?** "Not now". Arrays are never accepted.
4. **Also refuse `tasks/*` off the wait route, as defence in depth?** Not added; the maintainer did not object. The
   residual of §2 is accepted.
5. **Does "no special clients" bind ordinary rules too, and `attributes`?** Answer A: "Tools require approvals, not
   agents. We target tools, not agents, at this layer." **Taken as:** `principal` and `attributes` leave every rule,
   and gateway attributes leave the gate (§3 "Rules target tools").
6. **Should the declaration path's keys get the look-alike fold too?** Answer B: "Signals for the approval service
   should have precise keys that the approval service can extract." **Taken as:** no folds on the call path at all;
   open maps exact, the client capabilities rebuilt from the allowlist, NUL and lone surrogates refused across
   `_meta`, the method look-alike check removed (§2).
7. **How does field 4 leave the Check API?** Answer C, "(A)": removed from v1 now, number and name reserved, one
   release through `buf breaking` by a one-time exception, docs say a 0.x release may remove fields; no v2.

### Next

The implementer makes §9 "Revision 2" on this branch; it ships with slices A and B as one minor release.

## 8. Review answers

Two reviews of the first revision and reviews of the built slices, 2026-12-11. Every P0 and P1 was answered in the
text. The answers that still shape the design:

| Finding | Answer |
|---|---|
| Floor missed `.+`; "one per ASCII class" undefined | §3 floor: newline-free printable probes, listed exactly |
| List form left a declaration standing | §2: every exact occurrence cut, both forms |
| Fold variants of the declaration path | Superseded by answer B: the capabilities object is rebuilt from the allowlist (§2) |
| No run-time check of the forwarded bytes | §2 postcondition, in the kernel beside the cut |
| Where the rule lives; which bytes Approvals gets | §2 split by enforcing code; `CallRef` carries the cut bytes |
| Claim wider than the code (`initialize`) | §2 scoped to per-request declarations; residual stated |
| Regex flavour gaps | §3: `i` flag refused, `fullmatch`, `str` patterns, `re2.error` test |
| Pending words had no path; a filed Approval | §3 `Pending.exemptions`; §6 cost |
| System decision reversed silently | §2 "Reopened"; §5 |
| Provable shadowing | §3 load error; §6 cost |
| A NUL or lone surrogate reads as the real key to some servers | Refused anywhere in `_meta` (§2), replacing the declaration-path-only check |
| `optional` coerced by pydantic | `StrictBool` (§9 erratum) |
| Pending words could break backtick quoting | Every name, value and pattern a JSON string literal (§3) |
| A look-alike of the Tasks id passed uncut | Superseded by answer B: ids are exact; a look-alike is another extension (§2 residual) |

## 9. Slices

Slices A (the Tasks rule) and B (argument whitelists) are built on this branch. Revision 2 is one slice after them.
The interfaces below are the state after Revision 2; an implementer who needs a change returns it as a question.

### Interfaces after Revision 2

```python
# kernel/calls.py
CLIENT_CAPABILITIES: Final = frozenset({"elicitation", "experimental", "extensions", "roots", "sampling"})


@dataclass(frozen=True, slots=True)
class ParsedCall:
    identity: CallIdentity
    arguments: Mapping[str, object]
    forward_params: bytes | None  # the params with the client capabilities rebuilt; None when nothing was cut


def parse_call(principal: Principal, server: ServerName, params: bytes) -> ParsedCall | CallRejected: ...


# declares_tasks(meta) is unchanged: exact keys, its one reader the wait server.


# gate/core/ports.py
@dataclass(frozen=True, slots=True)
class GatewayContext:
    principal: Principal
    server: ServerName
    deadline: timedelta | None
    replaces_params: bool  # ext_mcp True, ext_authz False, Check API the request's field


@dataclass(frozen=True, slots=True)
class PolicyInput:
    server: ServerName
    tool: ToolName
    arguments: Mapping[str, object]  # parsed, read-only


@dataclass(frozen=True, slots=True)
class Require:
    requirement: RequirementName
    exemptions: tuple[Whitelist, ...] = ()


# gate/core/check.py
@dataclass(frozen=True, slots=True)
class Pass:
    attested: Principal | None = None
    params: bytes | None = None  # forward these in place of the received params; never set with `attested`


@dataclass(frozen=True, slots=True)
class Pending:
    ticket: Ticket
    exemptions: tuple[Whitelist, ...] = ()


# config/views.py
@dataclass(frozen=True, slots=True)
class RuleView:
    server: NameMatcher
    tool: NameMatcher
    require: RequirementName | None
    exemptions: tuple[ExemptionView, ...]  # () unless `no_approval_when`


# config/sections.py
def key_fold(text: str) -> str:
    """NFKC, casefold, NFKC again, then every character of Unicode category Cf removed."""


class Rule(Section):
    server: NameMatcherField = DEFAULT_PATTERN
    tool: NameMatcherField = DEFAULT_PATTERN
    require: Text
    no_approval_when: Annotated[tuple[Exemption, ...], Field(min_length=1)] | None = None
```

`kernel/whitelists.py`, `config/patterns.py`, `gate/policy/arguments.py`, `ExemptionView`, `NameMatcher` and the
`Argument` and `Exemption` sections are unchanged from slice B (`optional` is `StrictBool`).

```proto
message CheckRequest {
  reserved 4;
  reserved "gateway_attributes";
  // The gateway's authentication of the agent, never the call body.
  string principal = 1;
  // The gateway's route, never the call body.
  string server = 2;
  // The exact JSON-RPC params bytes of the call; the gateway forwards them unchanged, except on
  // pass_with_params, where it forwards forward_params in their place.
  bytes params = 3;
  // The caller can forward params other than the ones it sent (pass_with_params). Default false.
  bool replaces_params = 5;
}
```

`CheckResponse`, `PassWithParams` and the verdicts are unchanged (8 stays reserved for the executor).

**Load error texts** (each prefixed by its path; `R` = `gate.policy.rules[i]`):

| Path | Text |
|---|---|
| `R.principal`, `R.attributes`, `gate.ext_mcp.attributes`, `gate.ext_authz.attributes` | `Extra inputs are not permitted` |
| `R.no_approval_when` | `an exemption needs a rule that requires approval` |
| `R.no_approval_when` | `the rule's server matches the wait route, which is decided before policy` |
| `R.server` / `.tool` | `an exempting rule names this as a list or a regex, not a glob` (also when left out) |
| `R.no_approval_when` | `rules[k] decides every call this rule names, so its exemptions never apply`; with several, `rules[k], rules[m] decide every call …` |
| `R.no_approval_when[j].arguments.<name>` | `give exactly one of values and regex` |
| `R.no_approval_when[j].arguments.<name>.values` | `a value is listed twice` / `a string holds NUL` |
| `R.no_approval_when[j].arguments` | `an argument name is empty or padded` / `'<a>' and '<b>' are the same name under the key fold` |
| `R.no_approval_when[j]` | `the same whitelist as no_approval_when[k]` |
| any `…regex` | `does not compile under RE2`, `sets the i flag`, `matches anything` |

**Agent words** (`wording._REJECTED`, `_REJECTED_NEXT`), `TASK_REQUESTED`: "it asks to run as a task, or carries
client capabilities this gateway cannot remove (the Tasks extension, or a capability the protocol does not define)"
/ "Make the call again without a `task` member, without declaring the Tasks extension, and with only the client
capabilities the protocol defines." No new reason; `MALFORMED` words unchanged.

### Errata to the frozen text of slices A and B

- Slice B's schema showed `optional: bool = False`; it is built as `StrictBool`.
- Slice A did not name the NUL and lone-surrogate refusal; Revision 2 widens it to all of `_meta`.

### Revision 2: the code changes

One slice on this branch, landing green on every repo check. Commit type `feat!` (contract and config break).

1. **Kernel, call path** (`kernel/calls.py`). Delete `kernel/folding.py` and its import. Add `CLIENT_CAPABILITIES`.
   In `_read_call`, after `_meta` is found to be an object, `_check_strings(value)` on it (NUL or lone surrogate at
   any depth → `malformed`). `_path_member` becomes an exact lookup (no fold, no `_check_name`). `_names_tasks`
   becomes `isinstance(name, str) and name == TASKS_EXTENSION` (no look-alike, no `_check_name`).
   `_cut_declarations` becomes `_rebuild_capabilities(text, meta) -> str | None`: find the capabilities member
   exactly; if it is not an object, `None`; splice the Tasks items out of `extensions` when it is an object or a
   list; walk the capabilities again on that text and splice out every member whose key is not in
   `CLIENT_CAPABILITIES`; return the text when anything was cut. The postcondition (`_cut_holds`) is unchanged and
   now covers both passes. Module and `parse_call` docstrings follow §2.
2. **Messages** (`gate/core/messages.py`). Delete `lookalike_tools_call`; `classify_message` refuses only a
   `notifications/*` method carrying an id; every other non-`tools/call` method is `PassOn`. Docstring follows §2.
3. **Key fold** moves into `config/sections.py` (same body), used only by `Exemption._distinct_under_the_key_fold`.
4. **Rules target tools.** `config/sections.py`: `Rule` loses `principal` and `attributes`; `ExtMcp.attributes`,
   `ExtAuthz.attributes`, `ExtAuthzAttribute`, `KeyPath` and `GatewayAdapter.attributes` are deleted.
   `config/views.py`: `RuleView` loses `principal` and `attributes`; `ExtMcpView.attributes`,
   `ExtAuthzView.attributes` and `ExtAuthzAttributeView` are deleted. `config/checks.py`: delete
   `_rule_attributes`, `_NO_PRINCIPAL` and the principal check in `_exemptions`; `_shadowed` takes every earlier
   rule as a decider (no principal or attribute filter), texts unchanged.
5. **Gateway port and policy.** `GatewayContext.attributes` and `PolicyInput.attributes` and `.principal` are
   deleted; `CheckCore.check` builds `PolicyInput(context.server, parsed.identity.tool, parsed.arguments)`.
   `gate/policy/rules_file.py`: delete `MissingAttribute` and `_attributes_match`; a rule matches when its server
   and tool matchers match.
6. **Mappings.** `ext_mcp.py` and `ext_authz.py` drop `_attributes`, `_attribute` and `present`.
   `gate/mappings/attributes.py` is renamed `gate/mappings/metadata.py` holding `struct_string` alone; the two
   import-linter contracts in `pyproject.toml` (C10-envoy, C10-agentgateway) name the new module.
   `check_api.py` builds `GatewayContext` without attributes.
7. **Check API proto.** `check.proto` as above; regenerate the stubs (`scripts/generate_contract.py`), and
   `buf format` and `buf lint` stay clean.
8. **The one-time `buf breaking` exception** (`.github/workflows/ci.yml`, the "buf breaking against the latest
   release tag" step). When `$latest` is `v0.8.1`, run `buf breaking` with an inline `--config` that keeps the
   module and `FILE`, adds `FIELD_NO_DELETE_UNLESS_NUMBER_RESERVED` and `FIELD_NO_DELETE_UNLESS_NAME_RESERVED`,
   and ignores only `FIELD_NO_DELETE` for `proto/tool_approvals/contract/check/v1/check.proto`; otherwise run it as
   today. A comment names this record. `buf.yaml` is unchanged. Verify locally: without the exception the branch
   fails on field 4; with it, it passes; with the `reserved` lines removed it fails again. Open a repository issue
   to delete the branch after the release.
9. **Wording.** `TASK_REQUESTED` words as above.
10. **Tests.** `tests/kernel/test_folding.py` deleted; its key-fold cases move to `tests/config`. `test_calls.py`:
    fold-variant and look-alike cases become the §4 rows (pass unchanged, or member cut); NUL and lone-surrogate
    cases across `_meta`; allowlist cases; the fuzz draws capability names from the allowlist and arbitrary text
    and drops the look-alike filter. `tests/gate/cases.py`: §4 rows. `test_messages.py` and `test_ext_authz.py`:
    look-alike methods pass on. `test_policy.py`: principal and attribute matching and `MissingAttribute` cases
    deleted. `harness.py`, `test_core.py`, `test_ext_mcp.py`, `test_ext_authz.py`, `test_check_api.py`,
    `test_golden.py`: no attributes. `tests/conformance`: case 12 and `attributes_of` deleted, and the gateways'
    test configs drop attribute mappings. `tests/serving/test_http.py`: a body with `gatewayAttributes` is 400.
    `tests/config/refusals.yaml` and its base config: rules without `principal` and `attributes`; the
    attribute-mapping cases deleted; the exempting-principal cases become one case each for `principal` and
    `attributes` on a rule (`Extra inputs are not permitted`) and one for `gate.ext_mcp.attributes`; the shadowing
    case drops its principal-list variant.
11. **Docs:** §5.
