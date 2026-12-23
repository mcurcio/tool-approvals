# The gate is just a gate: call parameters, an optional capability filter and argument exemptions

> **Status:** proposed 2026-12-11, re-derived 2026-12-14 from the maintainer's answers (§0, §7). The argument
> exemptions and tool-only rules (§3) are built. The Tasks block that was built with them is **withdrawn**: §2
> replaces it and is built too (§9 "Revision 3").
> **Layer:** module and interfaces (core rules, the policy-file schema, the Check and Answers APIs). It reopens three
> system-layer statements (§2 "Reopened") and removes one system-layer noun, gateway attributes (§3).
>
> `domain (call identity gains one field)` → `system (three statements reopened, one noun removed)` →
> `service (unchanged)` → **`module + interfaces (this page)`** → `implementation`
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
| Guidance (experimental, config checks) | 2026-12-14 | Leave `clientCapabilities.experimental` alone. Drop the config-load check for look-alike argument names; keep the `i`-flag refusal, the shadowed-rule check, the duplicate-list refusal and the exempt forms in the Pending text (recorded from his answers, not a quote) |
| Guidance (unknown capabilities) | 2026-12-14 | "Neither, by design. It's up to the user to configure. Both of your options assume a whitelist design that blocks anything unexpected, but that's not future proofed to new MCP specs. A user might want a blacklist design where the proxy allows everything through except for what they don't recognize." |
| Guidance (just a gate) | 2026-12-14 | "C. The gate is just a gate -- it allows a human to intercept and approve/deny operations. The gate is not obligated to filter, but it is a nice additional capability of the tool-approval system for the adapters that can handle it (agentgateway)." |
| Guidance (params fields) | 2026-12-14 | "D": a `tools/call` may carry top-level params fields beyond `name`, `arguments` and `_meta`. Pass any such field, and include it in the call identity and in what the approver sees; only `_meta` stays out |
| Guidance (filter, no rewrite) | 2026-12-14 | "A or C" (A: refuse the call and say which capability to drop; C: refuse the config at startup). How it is read: §7 answer 11 |
| Guidance (advertisement) | 2026-12-14 | "yes", to: record editing the server's advertised capabilities as considered, not built |
| Guidance (letter case) | 2026-12-14 | "A", to: "an agent sends one call with name: read_x and also Name: delete_all; the gate checks read_x, but a server that ignores letter case in field names could run delete_all without asking. A: refuse a call if an extra field is name, arguments or _meta in different letter case; all other extra fields still pass. B: leave it and document it." |
| **R1** requirement | 2026-11-12 | An approval answer counts only from a signed-in approver with a passkey confirmation under 2 minutes old. No agent can read, answer or change approvals |
| **R2** rule | 2026-11-16 | This repository is public open source: nothing about any one installation goes in it; an installation's values are configuration |

## 1. New terms

| Term | Meaning |
|---|---|
| Client capabilities | The object at `_meta["io.modelcontextprotocol/clientCapabilities"]` (protocol revision `2026-07-28`): what the client says, on this one request, that it can do |
| Tasks declaration | Client capabilities whose `extensions` name `io.modelcontextprotocol/tasks`: the client *could* follow a task. Under SEP-2663 it is what lets a server answer that request with one |
| Other params | Every top-level member of the `tools/call` params except `name`, `arguments` and `_meta`: today `task` (2025-11-25), `inputResponses` and `requestState` (2026-07-28), and whatever a later revision adds |
| Capability filter | The optional setting `gate.client_capabilities`: exact names of client capabilities and of extensions to let through (`allow`) or to cut (`deny`). Not set: nothing is filtered |
| Replaces params | Whether a mapping's gateway can forward params other than the ones it received. A fact in the mapping's code for agentgateway and Envoy, the caller's request field for the Check API; never operator config |
| Exemption | `no_approval_when` on a requiring rule: one or more argument whitelists. A call that fits one runs without approval |
| Argument whitelist | Every argument an exempted call may carry, each with what it accepts (`values` or `regex`) and whether it may be left out |
| Name matcher | What a rule's `server` and `tool` hold: a glob (as before), a list of exact names, or `{regex: …}` |
| Match-anything floor | The load check that refuses a regex accepting the empty string or every probe in a fixed set (§3) |

## 2. Rule 1: what the gate reads, passes and filters

### Root cause

The gate blocked what it did not expect: a `task` member, a Tasks declaration, an unknown capability, an unknown params
field. Two premises held that up, and both are gone.

1. **"A task's follow-ups escape the approved call."** They skip the hook (E3), but they start no work (next
   section). The work is the `tools/call`, which the gate has already passed or a person approved.
2. **"What the protocol does not define today is unsafe."** Such a list is out of date with the next MCP revision. A
   field the gate does not know is better shown to the approver than refused.

### Evidence: Tasks follow-ups start no work

| Message | Revision | What it does |
|---|---|---|
| `tasks/get` | both | Reads a task's state. [SEP-2663](https://modelcontextprotocol.io/seps/2663-tasks-extension) calls it "a pure, idempotent read" |
| `tasks/update` | `2026-07-28` | Delivers `inputResponses` the running task asked for. A server SHOULD ignore a key "not currently outstanding for the task" |
| `tasks/cancel` | both | Asks the server to stop the task |
| `tasks/result`, `tasks/list` | [`2025-11-25`](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/tasks) | Read the result of the original request; list existing tasks |

A task comes into being only as the answer to a request such as `tools/call`, so no `tasks/*` message runs a tool. E3
stays a fact and drives no rule. What it still costs is in §6: `tasks/update` can steer work already approved.

### Prior art

- Envoy `ext_authz`, NIST SP 800-162: the decision point answers yes or no; it need not transform the request.
- RFC 9110 §5.1: an intermediary forwards header fields it does not recognise, unless configured to block them.
- Envoy `disallowed_headers`: filtering is an operator's setting, with names, beside the check.
- "What is shown is what is hashed is what runs" ([system design](system.md#design-rules), rule 1).

### Alternatives

| | A. Refuse or cut what the gate does not know (built, withdrawn) | B. Pass unknown params fields, outside the identity | **C. Pass them, inside the identity; filter only when configured (chosen)** |
|---|---|---|---|
| A new MCP revision | Breaks until the gate is updated | Works | Works |
| Does the approver see everything that runs? | Yes, by refusing the rest | No: a field could change after the yes | Yes, except `_meta` and headers (as before) |
| Who decides what is filtered | The project | Nobody | The operator |

**Considered, not built: editing the capabilities a server advertises** (the `initialize` or `server/discover`
result), as a hint to clients about what each gateway supports. It can only hint: a client's capabilities are a list
of their own, with only extensions on both sides, and MCP has an error for a *missing* client capability (`-32021`)
but none for an unwanted one. agentgateway could do it, with a response phase our adapter does not have. Envoy's
ext_authz cannot edit a response, so the hint would be missing on the gateway that has the limit. The refusal below
already enforces the difference.

### Reopened: three system-layer statements

| `design/system.md` says | Now |
|---|---|
| §Domain model: identity is "principal, server, tool, argument bytes" | … argument bytes **and the other params**. `_meta` is not part of it |
| §Domain model, "Refused before an Approval exists": a call asking to run as a task or declaring Tasks, or carrying any top-level key besides `name`, `arguments` and `_meta` | Neither is refused. Only a malformed call (one with `name`, `arguments` or `_meta` in another letter case included) or a too large one, or one whose client capabilities the operator filters where the gateway cannot cut them |
| §The executor seam: a gated call's Tasks declaration is cut out or refused | The gate does not act on Tasks. The server may answer a passed or approved call with a task of its own; its follow-ups start no work. The seam itself stays open and needs nothing from this record |

### The rules, split where the code that enforces them lives

**Reading a call, in `kernel/calls.py` (`parse_call`, used by the gate and by Approvals):**

> The params are one JSON object with a non-empty string `name`, an object `arguments` if any, an object `_meta` if
> any, and **any other top-level members, of any JSON type**. All of it meets the same bounds: at most 16,384 bytes of
> UTF-8, 32 levels deep, no duplicate key at any depth, no number that overflows a float, and no NUL or lone surrogate
> in any key or string. A top-level key that is not exactly `name`, `arguments` or `_meta` but equals one of them when
> letter case is ignored is refused, for gated and ungated tools alike. Anything else is `malformed` or `too-large`.
> Keys are otherwise compared exactly, after JSON unescaping. The call identity is the principal, the server, the
> tool, the exact bytes of
> `arguments`, and the **other params**: `{`, then each other member's exact bytes (from its key's opening quote to
> its value's end) in the order received, joined by `,`, then `}`; empty when there are none. `_meta` stays out.

So the other params are a JSON object an approver can read, and changing one byte of them, or their order, makes
another call that needs its own yes. The same strictness for every member is today's check, widened from `arguments`
and `_meta` to the whole object.

**Letter case (§7 answer 13).** A server that ignores letter case in field names could run `Name` in place of the
`name` the gate judged. "Ignored" means what Go's `encoding/json` does, the common decoder that works this way:
[`foldName`](https://github.com/golang/go/blob/master/src/encoding/json/fold.go), Unicode simple folding. Beyond the two
cases of an ASCII letter it folds U+017F (long s) to `s` and U+212A (Kelvin sign) to `k`, so `argument\u017f` is
refused; none of the three names holds a `k`. Nothing wider is refused: a space, a hyphen, a fullwidth letter or
`meta` is another field. Keys inside `arguments`, `_meta` or another member are never judged by letter case.

**Deciding, in `gate/core/check.py` (`CheckCore.check`):**

> The wait route passes at once, unparsed and unfiltered, as before. Any other call is parsed, then put through the
> capability filter when one is configured, then decided by policy, the claim and the request. With no filter
> configured the gate forwards exactly the bytes it received.

**The message rule (`gate/core/messages.py`):** only a method that is exactly `tools/call` is checked, as before. Every
other method passes on: `tasks/*`, because none of them starts work, and names that merely resemble `tools/call`, which
v0.8.1 refused (§7 answer 6).

### The capability filter (optional)

```yaml
gate:
  client_capabilities:                              # leave it out: nothing is filtered (the default)
    capabilities: { deny: [sampling] }              # members of the client capabilities
    extensions: { deny: ['io.modelcontextprotocol/tasks'] }   # ids inside its `extensions`
```

> `capabilities` and `extensions` are each optional, and each gives exactly one of `allow` and `deny`: a list of exact
> names. A member of the client capabilities is kept when `capabilities` lets its key through; an item of
> `extensions` (a member's key in the object form, a string in the list form) is kept when `extensions` lets its id
> through. `allow` keeps only the names listed; `deny` keeps every name but those listed. A list not set keeps
> everything at its level. Names are compared exactly, after JSON unescaping; another spelling is another name.

- `allow: []` is valid and cuts everything at its level. A list element that is not a string has no name: `allow` cuts
  it, `deny` keeps it. Client capabilities that are not an object, or `extensions` that is neither an object nor a
  list, hold no names and are left as they are.
- The filter reads `tools/call` requests off the wait route only. Capabilities a client sends once on `initialize`
  (revisions before `2026-07-28`) never pass the gate and are not filtered. `task` is a params field, not a capability.
- The filter touches only `_meta`, outside the identity, so a yes holds whether or not something was cut.

**The cut (exact), in `kernel/capabilities.py`.** The splice already built is kept, with the operator's lists in place
of the fixed names. It works on the strictly decoded text. A container's item `i` spans `[s_i, e_i)`, from its key's
opening quote (object) or its first character (list) to its value's end. The container becomes the text up to `s_0`,
then each kept item followed, except the last kept one, by the separator that originally followed it, then the text
from the last item's end. Cutting every item leaves the brackets and their outer whitespace. The capabilities
members go first, then, if `extensions` was kept, its items, on a fresh walk of the result. **Postcondition:** the
result reads as a params object, filtering it again cuts nothing, and every byte outside the `_meta` value is the
received one. A cut that breaks it is the gate's own fault: the call is `unavailable`, and logged.

### Capability, not a rule

One core rule: **cut where the gateway can forward edited params, refuse where it cannot.** A mapping only says which.
This table is the one place the Envoy limit is described. It matters only to an operator who configured a filter.

| Mapping | `replaces_params` | A call carrying something the filter cuts |
|---|---|---|
| agentgateway ext_mcp | `true` (code) | Goes on with the edited params (`mutated`, with the same header mutation). The guardrail stays last, because the gateway runs no other RBAC on a mutated request |
| Envoy ext_authz | `false` (code): ext_authz can change headers, never the body | Refused before policy; the agent is told which names to drop |
| Check API | the caller's request field | `pass_with_params` when the caller sets it, else refused the same way. A caller that sets it must forward `forward_params` **in place of** the params span |

A configured filter therefore holds on every gateway, and loading one while Envoy is enabled is not an error. Refusing
such a config instead (option C) would not settle a Check API caller, which says only per call whether it can replace
params.

**The refusal.** A new gate verdict, `CapabilitiesRefused`, carries the names that would have been cut. On the wire it
is `rejected` with a new reason, `REASON_CAPABILITY_FILTERED = 4`; everywhere else it is the same kind of refusal as
`Rejected` (code `-32001`). The agent reads, each name one JSON string literal, each once, in the order sent:

> The gate will not consider this call: it declares client capabilities the operator does not let through, and this
> gateway cannot remove them: capability "sampling", extension "io.modelcontextprotocol/tasks". Make the call again
> without declaring them.

`RejectReason.TASK_REQUESTED` goes away. `REASON_TASK_REQUESTED = 2` stays in `calls.proto`, marked as no longer
sent: deleting an enum value is another breaking change, and answer C allowed only field 4's.

### What the approver sees

| Surface | Change |
|---|---|
| Desk review page | When there are other params, two more blocks: "Other parameters (the approval covers these too)", each by name, and "Other parameters, as sent (the approval covers these too)", both as escaped text |
| Answers API | `ApprovalDetail.other_params = 12` (bytes, JSON text; empty when none). An integrated surface must show it |
| Shown digest | Covers the identity's five fields, so an answer binds to the other params as well |
| Events, webhooks, audit, logs | Nothing: the other params are never there, as arguments never are |

**Storage.** `approvals.other_params_json`, bytes, not null, default empty: an expand migration. The fingerprint and
the shown digest always hash the fifth field, empty or not, so no two field lists collide.

**A yes counts only for what was shown.** `Approval.claim` also compares the answer's stored digest with the
Approval's own, and ends the Approval Expired (by `REQUIREMENT_ACTOR`, as for an answer that no longer meets its
requirement) when they differ. Within one release they never differ. During a rolling upgrade an old Approvals
replica could show a call without its other params and record a yes; its digest is the old one, so a new
replica does not spend it. That holds for every yes such a replica records on an Approval a new replica opened, also
for a call with no other params: the old digest has no fifth field. It says nothing of an Approval an old replica
opened: that one has the old fingerprint, so only an old replica's claim finds it, and spends its yes as before.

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

**What the policy port receives:** the server, the tool, the arguments and the other params, never the agent
(`PolicyInput`). When the AuthZEN adapter is built (milestone 5), it sends a fixed subject naming the gate.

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
argument set: an argument the whitelist does not name means approval is required, and so do other params (§2), which
a whitelist has no way to name. On an exempting rule `server` and `tool` are a list or a regex, never a glob.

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
> `require` applies. A missing `arguments` counts as no arguments. A call carrying any top-level params field besides
> `name`, `arguments` and `_meta` fits no whitelist.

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
- An argument name that is empty or padded. (Names that merely look alike are different names.)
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
- **The Pending text is at most 10,000 characters** (UTF-16 code units). Claude Code cuts a longer tool error in the
  middle (above about 11,000), and its wait hook, which matches the whole text exactly, would not recognise a cut one and
  never wake the agent. The request and the ticket are always whole. When the sentences do not all fit, each that does
  not is left out whole, the rest keep their order, and the text ends: `This tool has more forms that run without
  approval, too long to list here.` The hook matches that sentence exactly too; it never accepts a cut text.
- **The approval page** says nothing about exemptions; it shows the exact arguments and any other params (§2).

## 4. Conformance cases

The shared golden cases (`tests/gate/cases.py`) run through every mapping. Only the filter rows depend on
`replaces_params`.

| Call-path case, no filter configured | Expected, on every mapping |
|---|---|
| Ungated call declaring Tasks (object or list form); with `tasks`, `vendor` or `experimental` capabilities | Pass, the received bytes |
| Gated call declaring Tasks, no yes yet; then a yes held for the same call without the declaration | `Pending`; then Pass, the received bytes |
| Ungated call with `task`, with `inputResponses` and `requestState`, with an unknown `vendorField` (a string, a list, null) | Pass, the received bytes |
| Gated call with `task: {"ttl":1}` | `Pending`; the Approval holds `{"task":{"ttl":1}}` |
| A yes held for that call; repeated with `ttl` 2, without `task`, with the member's whitespace changed | `Pending`, a new Approval each |
| The same, repeated exactly, with another `_meta` or the members around `name` and `arguments` moved | Pass |
| Two other params, repeated in the other order | `Pending` (another call) |
| A duplicate other member, also escaped; a NUL or a lone surrogate inside one; 33 levels deep | `malformed` |
| A NUL or a lone surrogate in `_meta`; `_meta` a string or an array | `malformed` |
| `Name`, `_META` or `argument\u017f` beside the call's own, on a gated tool and on an ungated one | `malformed` |
| `Name` inside `arguments`, `_meta` or another member; `names`, `meta` or ` name` at the top | As any other call |
| Wait route, whatever it carries | Pass unchanged |
| Methods `tasks/get`, `tasks/update`, `TOOLS/CALL`, `tools / call` (Envoy, Check API caller's rule) | Pass on unchecked |

| Filter case | `replaces_params` true | false |
|---|---|---|
| `deny` the Tasks id: declared in the object form, the list form (also twice, and escaped); first, middle, last, only member | Pass or `Pending`, that item cut; other bytes identical | `CapabilitiesRefused` naming it once |
| `deny: [sampling]`, a call carrying `sampling` and `vendor` | Only `sampling` cut | refused, naming `sampling` |
| `capabilities: {allow: [elicitation, extensions]}`, a call also carrying `vendor` and `Extensions` | Both cut | refused, naming both |
| `extensions: {allow: []}` | Every extension cut, `{}` left | refused, naming each |
| `deny: [extensions]` together with an `extensions` list | The member cut; its ids are not named | refused, naming `extensions` |
| Nothing the filter cuts; no client capabilities; another spelling of a denied name | Pass, the received bytes | the same |
| Wait route carrying a denied name | Pass unchanged | the same |

| Exemption case (rule of §3) | Expected |
|---|---|
| `{mode:"dry-run"}`; `{mode:"plan", target:"web-1"}`; `{mode:"plan", verbose:false}`; `{}`; no `arguments` | Pass, Approvals never asked |
| `{mode:"Dry-Run"}`, `{mode:"dry-run "}`, `{mode:["dry-run"]}`, `{target:"web"}` | `Pending` |
| `{mode:"dry-run", force:true}`, `{mode:"dry-run", MODE:"x"}`, `{mode:"dry-run", "ſode":"x"}` | `Pending` |
| `{mode:"plan", target:"Web 1"}`, `{target:"web\n"}`, `{target:7}`, `{verbose:1}`, `{mode:null}` | `Pending` |
| `{mode:"dry-run"}` from two different principals | Pass for both |
| Tool `deploy2`; server `builds2` | `Pending` |
| Pending words of a gated call on that rule | Names both whitelists; a pattern holding a backtick and a newline renders as one JSON string |
| Pending words of a rule whose whitelists do not all fit | Those that fit, each whole, then the fixed closing sentence; at most 10,000 characters |
| `{mode:"dry-run"}` with `inputResponses`, `requestState` or `task` beside it | `Pending` |

Per mapping: ext_mcp answers `mutated` with the exact bytes and the header mutation, and `pass` with no filter. The
agentgateway end-to-end suite shows that a declaration reaches the tool when nothing is filtered, that a filtered name
does not, that `inputResponses` and `requestState` reach the gate and the tool alike, and that a Wait Task still opens
and is read. A Check API caller without `replaces_params` gets `REASON_CAPABILITY_FILTERED`, one with it
`pass_with_params`; a JSON body with `gatewayAttributes` gets HTTP 400. Kernel tests: a deliberately broken splice (a
test seam) is refused, and a fuzz over capabilities shapes and filters shows every output keeps the identity and needs
no further cut; another shows any change to the other params changes the identity and any change to `_meta` does not.

## 5. Docs and docstrings to change

- `design/system.md`: the three reopened statements (§2); the Check API block and the limits line on declaring calls.
  The gateway-attributes changes are made.
- `design/service.md`: `CallRef.params` is "the bytes the gateway received"; the limits line on declaring calls, if any.
- `design/module.md`: the `kernel.calls` row (five identity fields, no cut, no refused key), new rows for
  `kernel.json_text` and `kernel.capabilities`; `gate.core` (the filter, `CapabilitiesRefused`); `PolicyInput`;
  `approvals.app.requests` (no Tasks refusal); the config row (no key fold; the filter's errors); the test rows.
- The docstrings of every module §9 touches; `gate/core/messages.py` says why `tasks/*` needs no check.
- `wait.md`: "The gated call itself is never a task" is replaced: a server may answer an approved call with a task; the
  approval covers the call, and the follow-ups start no work.
- `agentgateway.md`, `envoy.md`: the Tasks paragraphs say the same; both link the table in §2 for a configured filter.
- `check-api.md`: what one approval covers (the other params); `pass_with_params` and `replaces_params` in terms of the
  filter; the reason table (`REASON_CAPABILITY_FILTERED` added, `REASON_TASK_REQUESTED` no longer sent,
  `REASON_MALFORMED` without the top-level-key refusal); the known limits of §6.
- `answers-api.md`: `other_params`, and that a surface must show it. `desk.md`: the two new blocks.
- `README.md`: the MCP Tasks section and the verdict table.
- `configuration.md` and `examples/config.yaml`: `gate.client_capabilities`, its errors and its effect per gateway
  (the example leaves it commented out); the key-fold line deleted; the sentence on other params in the matching text.
- CHANGELOG through semantic-release: the PR's squash title stays `feat!:`, one minor version on 0.x.

## 6. Costs

**Of passing what the gate does not know**

- **A server that reads other spellings as one name can still be misled.** The gate refuses another letter case of
  `name`, `arguments` and `_meta`, and nothing wider. A server that also drops hyphens and underscores (Go's
  `encoding/json/v2` with its `case:ignore` option does) takes `na-me` for `name`; one that folds the keys inside
  `arguments` takes `Path` for `path`. Such a server breaks JSON's own rule for names. For a gated tool the approver
  sees every such field; for an ungated one nobody is asked.
- **`tasks/update` can steer approved work.** It delivers input to a running, approved task and nobody approves that
  input. The same already held for a client's answer to a server's elicitation.
- **Each round of a multi-round call asks again.** On `2026-07-28` a tool that needs input ends the first call with
  `input_required`, and the client sends it again with `inputResponses` and `requestState`. That is another call, so a
  gated tool asks for a second yes, and an exempted call asks for its first.
- **`requestState` is opaque.** The approver sees it and cannot judge it. It and `inputResponses` are stored with the
  Approval and shown to its approvers, so anything sensitive in them is too.
- **An integrated surface that ignores `other_params`** still sends back a digest covering it, and records a yes for
  something it did not show. `answers-api.md` says it must be shown.

**Of the filter**

- Behind Envoy, a client that always declares a filtered name is refused until it stops, by the operator's choice.
- A filter reaches per-request capabilities only, not those sent on `initialize`.
- It is a byte splice in the kernel, guarded by its postcondition and by tests; the end-to-end suite is the build gate
  for agentgateway's `mutated` path.

**Of upgrading**

- Fingerprints change: an Approval opened before the upgrade no longer matches its call, so a yes not yet spent is
  asked for again, and a standing no is asked afresh. The old ones end at their deadlines.
- The Claude Code plugin matches the gate's Pending text exactly, so the two are updated together: a plugin and a gate of
  different releases may not know each other's text, and then a held call is refused as usual but never wakes the agent.
- A yes that an old replica records during the rolling upgrade, on an Approval a new one opened, is not spent: the call
  is asked for once more, even when it has no other params.
- Config files with `principal`, `attributes` or adapter `attributes` must be edited; Check API callers stop sending
  `gateway_attributes` (JSON callers get 400 until they do).
- The one-time exception in the contract check (§9, step 8) is dead code once a later tag exists, and is deleted in the
  first change after that release.

**Of exemptions**

- **No per-agent or per-attribute requirement level.** The milestone-2 attribute-based policy is gone. An operator
  who needs a split (say, per tenant) maps it to different server names at the gateway.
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
- **Names that look alike load.** A whitelist naming both `mode` and `Mode` is accepted; they are two arguments.

**Size of Revision 3:** about 180 lines of code removed and 230 added, 350 lines of tests changed, one migration, two
additive contract changes, eleven docs.

## 7. Questions, answers and what happens next

### Answered, 2026-12-11 (general guidance)

1. **Which keys does "a list or regex rather than a full dont-care `*`" cover on an exempting rule?** `server` and
   `tool`: a list or a regex. Who may call a tool is the gateway's authorization (§0, guidance A, earlier words).
2. **Should a regex have to bound its length?** "No, allow open-ended". `*`, `+` and `{n,}` are accepted.
3. **Should a whitelist accept an array of target names?** "Not now". Arrays are never accepted.
4. **Also refuse `tasks/*` off the wait route, as defence in depth?** Not added; the maintainer did not object. The
   2026-12-14 evidence (§2) removes the reason to.
5. **Does "no special clients" bind ordinary rules too, and `attributes`?** Answer A: "Tools require approvals, not
   agents. We target tools, not agents, at this layer." **Taken as:** `principal` and `attributes` leave every rule,
   and gateway attributes leave the gate (§3 "Rules target tools").
6. **Should the declaration path's keys get the look-alike fold too?** Answer B: "Signals for the approval service
   should have precise keys that the approval service can extract." **Taken as:** no folds on the call path at all;
   every key exact, NUL and lone surrogates refused, the method look-alike check removed (§2). The fixed capabilities
   allowlist first derived from it is withdrawn by answer 9.
7. **How does field 4 leave the Check API?** Answer C, "(A)": removed from v1 now, number and name reserved, one
   release through `buf breaking` by a one-time exception, docs say a 0.x release may remove fields; no v2.

### Answered, 2026-12-14 (general guidance)

8. **Leave `experimental` alone, and which load checks stay?** `experimental` is left alone. The look-alike
   argument-name check goes; the `i`-flag refusal, the shadowed-rule check, the duplicate-list refusal and the exempt
   forms in the Pending text stay (§3).
9. **What happens to a capability the gate does not know, and to Tasks?** "Neither, by design. It's up to the user to
   configure", then "C. The gate is just a gate". **Taken as:** no Tasks block and no default filter; an optional
   filter with a deny list or an allow list (§2).
10. **May a `tools/call` carry other params fields?** "D". **Taken as:** any field passes and joins the identity and the
    approver's view (§2). An exempted call carrying one asks for approval, since an exemption is an explicit whitelist
    (guidance, 2026-12-11) and cannot name it (§3).
11. **A configured filter on a gateway that cannot rewrite?** "A or C". **Taken as:** either is acceptable; A is built,
    because C would still need A for Check API callers, which say only per call whether they can replace params (§2
    "Capability, not a rule").
12. **Record editing the advertised capabilities as considered, not built?** "yes" (§2 "Alternatives").
13. **What of `Name` beside `name`?** "A" (§0, letter case). **Taken as:** a top-level key that is `name`, `arguments` or
    `_meta` in another letter case makes the call `malformed`, behind every gateway; every other extra field still
    passes (§2 "Letter case"). It is the one exception to exact keys (answer 6).

### Next

§9 "Revision 3" is built on this branch; everything ships as one minor release.

## 8. Review answers

The findings of the reviews so far that still shape the design:

| Finding | Answer |
|---|---|
| Pending words had no path; a filed Approval | §3 `Pending.exemptions`; §6 cost |
| Pending words could break backtick quoting | Every name, value and pattern a JSON string literal (§3) |
| Tasks follow-ups start no new work, so Tasks are no approval bypass | Confirmed against both revisions (§2 "Evidence"); the block is withdrawn |
| The contract exception ignored every message deletion in `check.proto` | §9 step 8: exactly two failures, compared as text |

## 9. Slices

The argument exemptions (slice B) and the tool-only rules (Revision 2) are built and stay. The Tasks rule (slice A) and
the capabilities allowlist (Revision 2, steps 1 and 9) are built and are taken out by Revision 3. The interfaces below
are the state after Revision 3; an implementer who needs a change returns it as a question.

### Interfaces after Revision 3

```python
# kernel/calls.py
class RejectReason(StrEnum):
    MALFORMED = "malformed"
    TOO_LARGE = "too-large"


@dataclass(frozen=True, slots=True)
class CallIdentity:
    principal: Principal
    server: ServerName
    tool: ToolName
    arguments_json: bytes  # b"" when absent
    other_params_json: bytes  # the other top-level members as one JSON object, their bytes as sent; b"" when none


@dataclass(frozen=True, slots=True)
class ParsedCall:
    identity: CallIdentity
    arguments: Mapping[str, object]
    other_params: Mapping[str, object]  # parsed, read-only; empty when none


# kernel/capabilities.py: pure; imports kernel.json_text (the span walker, moved out of calls.py)
@dataclass(frozen=True, slots=True)
class NameFilter:
    names: frozenset[str]
    allow: bool  # True: keep only these names; False: keep every name but these


@dataclass(frozen=True, slots=True)
class CapabilityFilter:
    capabilities: NameFilter | None
    extensions: NameFilter | None


@dataclass(frozen=True, slots=True)
class CutNames:
    capabilities: tuple[str, ...]  # each once, in the order sent
    extensions: tuple[str, ...]  # a list element that is not a string: its JSON text


@dataclass(frozen=True, slots=True)
class Filtered:
    params: bytes
    cut: CutNames


class FilterFailed(Exception):
    """The cut broke its postcondition: the gate's own fault."""


def filter_params(params: bytes, rule: CapabilityFilter) -> Filtered | None:
    """`params` (already accepted by parse_call) with what `rule` does not keep cut out; None when nothing is cut."""


# gate/core/ports.py
@dataclass(frozen=True, slots=True)
class PolicyInput:
    server: ServerName
    tool: ToolName
    arguments: Mapping[str, object]
    other_params: Mapping[str, object]


# gate/core/check.py (CheckCore takes `capability_filter: CapabilityFilter | None`)
@dataclass(frozen=True, slots=True)
class CapabilitiesRefused:
    """The operator's filter cuts these, and this gateway cannot forward edited params."""

    cut: CutNames


type CheckVerdict = Pass | Pending | Refused | Rejected | CapabilitiesRefused | QueueFull | Unavailable


# config/sections.py
class NameList(Section):  # exactly one of the two
    allow: tuple[Text, ...] | None = None
    deny: Annotated[tuple[Text, ...], Field(min_length=1)] | None = None


class ClientCapabilities(Section):
    capabilities: NameList | None = None
    extensions: NameList | None = None
```

`Gate` gains `client_capabilities: ClientCapabilities | None = None`, and `GateView` gains
`capability_filter: CapabilityFilter | None`. `GatewayContext`, `Pass`, `Pending`, `Require`, `kernel/whitelists.py`,
`config/patterns.py` and `gate/policy/arguments.py` are unchanged.

```proto
// calls/v1 Rejected.Reason
REASON_TASK_REQUESTED = 2;  // no longer sent
REASON_CAPABILITY_FILTERED = 4;  // the operator filters a declared client capability and the gateway cannot cut it

// answers/v1 ApprovalDetail
// The call's other top-level params fields, as one JSON object of their exact bytes; empty when it has none. The
// approval covers them: show them as text beside the arguments.
bytes other_params = 12;
```

`check.proto` keeps its shape (`reserved 4`, `replaces_params = 5`, `pass_with_params = 9`); its comments speak of the
filter.

**Load error texts** (each prefixed by its path; `R` = `gate.policy.rules[i]`, `C` = `gate.client_capabilities`):

| Path | Text |
|---|---|
| `C` | `name at least one of capabilities and extensions` |
| `C.capabilities`, `C.extensions` | `give exactly one of allow and deny` / `a name is listed twice` |
| `R.principal`, `R.attributes`, `gate.ext_mcp.attributes`, `gate.ext_authz.attributes` | `Extra inputs are not permitted` |
| `R.no_approval_when` | `an exemption needs a rule that requires approval` |
| `R.no_approval_when` | `the rule's server matches the wait route, which is decided before policy` |
| `R.server` / `.tool` | `an exempting rule names this as a list or a regex, not a glob` (also when left out) |
| `R.no_approval_when` | `rules[k] decides every call this rule names, so its exemptions never apply`; with several, `rules[k], rules[m] decide every call …` |
| `R.no_approval_when[j].arguments.<name>` | `give exactly one of values and regex` |
| `R.no_approval_when[j].arguments.<name>.values` | `a value is listed twice` / `a string holds NUL` |
| `R.no_approval_when[j].arguments` | `an argument name is empty or padded` |
| `R.no_approval_when[j]` | `the same whitelist as no_approval_when[k]` |
| any `…regex` | `does not compile under RE2`, `sets the i flag`, `matches anything` |

**Agent words.** `CapabilitiesRefused`: the text in §2. `Pending`, `Refused` and the wait tool's `approved` say "with
the same parameters" where they said "with the same arguments". `MALFORMED` also names the letter-case rule;
`TOO_LARGE` is unchanged.

### Revision 3: the code changes

One slice on this branch, landing green on every repo check. Commit type `feat!`.

1. **JSON walker.** Move the decoder, `_check_depth`, `_items`, `_members`, `_member`, `_Item` and `_Range` from
   `kernel/calls.py` to `kernel/json_text.py`, with public names, unchanged.
2. **`kernel/calls.py`.** Delete `ALLOWED_PARAMS_KEYS`, `CLIENT_CAPABILITIES`, `TASKS_PREFIX`, `_TASK_PARAMS_KEY`,
   `RejectReason.TASK_REQUESTED`, `ParsedCall.forward_params`, `_rebuild_capabilities`, `_capabilities`, `_names_tasks`,
   `_not_a_client_capability`, `_cut_holds` and `_Reading`. `parse_call` checks the strings of every member and builds
   `other_params_json`; `_put_identity` hashes five fields. `declares_tasks` stays, for the wait server alone.
3. **`kernel/capabilities.py`.** As above, taking over `_splice` and `_cut`.
4. **Gate core.** `check.py`: `_considered` parses, then filters. A cut with `replaces_params` false is
   `CapabilitiesRefused`, before policy; `FilterFailed` is `Unavailable`, logged. The `CallRef` always carries the
   received params; a Pass names the filtered ones. `wording.py` as above. `messages.py`: docstring only.
5. **Mappings.** `errors.py`: `CapabilitiesRefused` joins `Refusal` as `PERMISSION_DENIED_CODE`, named `rejected`.
   `check_api.py` answers it `rejected` with the new reason. Comments in `ext_mcp.py` and `ext_authz.py`.
6. **Policy.** `rules_file.py`: a rule's exemptions are considered only when `other_params` is empty.
7. **Approvals.** `app/requests.py`: the `forward_params` refusal goes. Migration `0004` (phase `expand`) adds
   `other_params_json` with `server_default` empty and no new CHECK; `tables.py` and the `mapping.py` composite follow.
   `claim` compares digests (§2). `contract_mapping`: `review_response` fills `other_params`; the reject-reason table
   loses `TASK_REQUESTED`, so that value from an older peer is an unknown reply and fails closed. Desk: the two blocks,
   only when there are other params.
8. **The one-time `buf breaking` exception** (`ci.yml`). When `$latest` is `v0.8.1`, two runs against that tag, both
   required. (a) With an inline config using only `FIELD_NO_DELETE_UNLESS_NUMBER_RESERVED` and
   `FIELD_NO_DELETE_UNLESS_NAME_RESERVED`: passes. (b) Plain `buf breaking --error-format=json`, with no ignore: its
   lines, reduced to path, type and message and sorted, equal exactly these two:
   `FIELD_NO_DELETE`, `Previously present field "4" with name "gateway_attributes" on message "CheckRequest" was
   deleted.` and `MESSAGE_NO_DELETE`, `Previously present message "CheckRequest.GatewayAttributesEntry" was deleted
   from file.`, both in `proto/tool_approvals/contract/check/v1/check.proto`. Anything else, no output included,
   fails. Otherwise the step runs plain `buf breaking`, as before. `buf.yaml` is unchanged.
9. **Config.** The two sections, their checks and the view. Delete `key_fold`, `_FORMAT` and
   `_distinct_under_the_key_fold`.
10. **Contracts.** `calls.proto`, `answers.proto`, the comments of `check.proto`; regenerate the stubs.
11. **Tests.** The cases of §4. Delete `tests/config/test_key_fold.py` and its refusal case; add that `mode` and `MODE`
    load together, and one refusal per new load error. Kernel: the Tasks and allowlist cases become filter cases in
    `tests/kernel/test_capabilities.py`. Approvals: the migration on a populated table, a round trip of other params, a
    claim whose answer holds another digest (Expired, not spent). Desk: hostile other params render as escaped text.
    Conformance: case 6 becomes "a declaration reaches the tool"; a new case filters a made-up extension id
    (`io.example/filtered`) on the shared stack; another carries other params through every gateway that forwards them
    (agentgateway v1.7.0 drops a 2025-11-25 `task` before its hook, so there use `2026-07-28` fields).
12. **The exception itself**, by hand: the branch passes; with the `reserved` lines removed it fails; with any other
    message or field of `check.proto` deleted it fails.
13. **Docs:** §5.
