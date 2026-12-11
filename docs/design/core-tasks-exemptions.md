# Tasks rule and argument exemptions: two rules in the core, the same on every gateway

> **Status:** proposed 2026-12-11; the maintainer's answers to the first draft's three questions are folded in.
> **Layer:** module and interfaces (two core rules, one policy-file key, one Check API field and verdict).
>
> `domain (agreed)` → `system (agreed)` → `service (unchanged)` → **`module + interfaces (this page)`** → `implementation`
>
> **Asked of the maintainer:** agree the whitelist schema in §3, so the build can start. **Open questions:** §7.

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
| **R1** requirement | 2026-11-12 | An approval answer counts only from a signed-in approver with a passkey confirmation under 2 minutes old. No agent can read, answer or change approvals |
| **R2** rule | 2026-11-16 | This repository is public open source: nothing about any one installation goes in it; an installation's values are configuration |

## 1. New terms

| Term | Meaning |
|---|---|
| Tasks declaration | `_meta["io.modelcontextprotocol/clientCapabilities"].extensions` naming `io.modelcontextprotocol/tasks` on a request. It says the client *could* follow a task. Under SEP-2663 it is the only thing that lets a server answer with a task |
| Task request | The `task` member in `tools/call` params: an explicit ask to run this call as a task |
| Forwarded params | The params bytes a Pass tells the adapter to forward: the received bytes, or the received bytes with the declaration cut out |
| Replaces params | Whether a mapping can forward bytes other than the ones it received. A fact about the gateway, fixed in each mapping's code, never operator config |
| Exemption | `no_approval_when` on a requiring rule: one or more argument whitelists. A call that fits one runs without approval |
| Argument whitelist | Every argument an exempted call may carry, each with what it accepts (`values` or `regex`) and whether it may be left out |
| Name matcher | What `principal`, `server` and `tool` hold: a glob (as today), an exact name, a list of exact names, or `{regex: …}` |
| Key fold | NFKC, casefold, NFKC again, format characters removed: the normaliser `lookalike_tools_call` already uses, now shared |

## 2. Rule 1: the Tasks rule

### Root cause

`parse_call` treats a *declaration* (the client could follow a task) and a *request* (run this call as a task) as
one thing: both are `task-requested`. Refusing both is how the core guarantees no task stands behind a call it let
through. Some MCP clients declare Tasks on every call, so behind the gate they reach only the wait tool. Stripping
the declaration in one gateway's config works there, but puts a protection in config, per gateway.

### Prior art

- SEP-2663: a server may answer a declaring client with a task or a plain result; a client that did not declare
  never gets a task.
- agentgateway's ext_mcp result `mutated` replaces JSON-RPC `params` before forwarding. The gate uses only `pass`.
- Envoy ext_authz can change headers, never the body.
- The gate already decides on exact params bytes and leaves `_meta` out of the approval fingerprint (`CallIdentity`).

### Alternatives

| | A. Refuse `tasks/*` off the wait route | B. Each gateway's config strips the declaration | **C. The core cuts it out; a mapping that can forward the result does (chosen)** |
|---|---|---|---|
| Can a task stand behind a gated call? | Yes: the server still sees the declaration | No, where config is right | No: no server but the wait server ever sees a declaration |
| Where the rule lives | Partly in gateway config | In every gateway's config | Once, in the core |
| Config missing | Fails open | Fails closed | No config exists; without the ability the gate refuses, as today |

### The rule (exact text for `kernel/calls.py` and `gate/core/check.py`)

> **Tasks rule.** No Tasks declaration or task request reaches any server but the wait server. Off the wait route,
> a `task` member is refused (`task-requested`). A Tasks declaration is cut out and the call is decided as if it
> were absent; a Pass then names the forwarded params: the received bytes with exactly the declaration's member
> span (and its separating comma) removed, every other byte identical. A mapping that cannot replace params gets
> `task-requested` for a declaring call. On the wait route, both pass unchanged.

Why it holds: the server receives no declaration, so under SEP-2663 it can only answer plainly. With no task
behind the call there are no `tasks/*` messages to guard, so the message rule (`tasks/*` pass unchecked) stays as
it is and no mapping needs new config. The cut touches only `_meta`, outside `CallIdentity`, so a yes is the same
whether or not the call declared, and the approver still sees exactly the call that runs.

**Code changes:** `parse_call` keeps the `task` refusal and the `_meta`-must-be-an-object check, and reports the
declaration's member span instead of refusing it (duplicate and escaped keys are already settled by the parser).
`GatewayContext` gains `replaces_params: bool`. `Pass` gains `params: bytes | None`, set only when bytes were cut.
The Check API gains the request field `replaces_params` (default `false`) and the verdict `PASS_WITH_PARAMS` with
`forward_params`; a caller that forwards only on `PASS` fails closed. `declares_tasks` keeps its one reader, the
wait server.

### Capability, not a rule

Each mapping only says whether its gateway can replace params; the rule is the core's alone.

| Mapping | `replaces_params` | A declaring `tools/call` off the wait route |
|---|---|---|
| agentgateway ext_mcp | `true` | `mutated` with the forwarded params and the same header mutation; the guardrail stays last |
| Envoy ext_authz | `false`: ext_authz cannot change a body | `task-requested`, as today: such clients reach only the wait tool behind Envoy |
| Check API | the caller's field | `PASS_WITH_PARAMS` when the caller can forward it, else `task-requested` |

No new Envoy mapping is planned; one would be another adapter carrying the same rule.

## 3. Rule 2: argument exemptions

### Root cause

`PolicyInput.arguments` reaches the policy parsed, but `RulesFilePolicy` ignores it: a tool can only be gated as a
whole. An operator who wants `deploy` in dry-run mode to run unasked has no way to say so in the core.

### Prior art

- AWS IAM `Condition`: exact operators preferred to patterns; a missing key makes the condition false.
- Cedar `when { context.x == "v" }`: typed equality.
- JSON Schema `additionalProperties: false`: an object is valid only if every key is declared. The whitelist is
  that, plus a value set per key.
- Prefix rules such as `Bash(cmd:*)` in agent harnesses: their bypass history is why there is no match-anything.
- RE2: regular expressions in linear time, no backtracking, so a pattern cannot be made to run for ever.
- Go's `encoding/json` binds keys case-insensitively with Unicode folding, last key winning: why named keys may not
  collide under the key fold.

### Choice

An exemption sits on the requiring rule it exempts, so it can only remove the approval step, never add one, and rule
order cannot misfire. It is an explicit whitelist over the call's **whole** argument set: an argument the
whitelist does not name means approval is required. Matching on an exempting rule is a list or a regex, never `*`.

### Schema

```yaml
gate:
  policy:
    kind: rules
    rules:
      - principal: [release-bot, ci-runner]  # exempting rules name all three: an exact name, a list, or {regex: …}
        server: builds
        tool: deploy
        require: reviewed                    # an exemption only sits on a rule that requires approval
        no_approval_when:                    # one or more whitelists; a call that fits any one runs unasked
          - arguments:
              mode:    { values: ["dry-run", "plan"] }                     # required unless optional: true
              target:  { regex: "[a-z][a-z0-9-]{0,62}", optional: true }   # a string, full match, RE2 syntax
              verbose: { values: [true, false], optional: true }
          - arguments: {}                    # deploy with no arguments at all
      default: none
```

`principal`, `server` and `tool` on **every** rule now take a name matcher, so each key has one grammar: a string
is a glob as today; a list holds exact names; `{regex: …}` is an RE2 full match. On an exempting rule, all three
must be given, a string may hold no glob character (`*`, `?`, `[`), and a regex may not match anything (below).

### Matching (exact text for `configuration.md`)

> When the matched rule has `no_approval_when`, the call runs without approval if, and only if, it fits at least
> one whitelist: **every** key of `arguments` is named in it (exact code points), **every** named argument not
> marked `optional` is present, and **every** present value is accepted by its argument. Otherwise the rule's
> `require` applies. A missing `arguments` counts as no arguments.

- `values` accepts a value identical to one listed: same JSON type and value. Strings, integers and booleans only;
  `true` never equals `1`, `"1"` never equals `1`. No case folding, trimming or glob.
- `regex` accepts a JSON string that the RE2 pattern matches in full (`.` excludes newline unless the pattern says
  `(?s)`). A non-string value is not accepted.
- `null`, floats, arrays and objects are never accepted. There are no nested paths.
- Examples that need approval: `{mode:"Dry-Run"}`, `{mode:"dry-run", force:true}`, `{mode:"dry-run", MODE:"x"}`,
  `{target:"web"}` (mode missing), `{mode:"dry-run", target:"Web 1"}`, `{mode:"dry-run", verbose:1}`.

**Load errors (the gate does not start):**

- `no_approval_when` on a `require: none` rule, or on a rule whose `server` is the wait route (decided before
  policy, so dead config).
- An exempting rule that leaves out `principal`, `server` or `tool`, or gives one as a glob.
- An argument with neither or both of `values` and `regex`; an empty `values`; a duplicated value; a value of a type
  that cannot be listed; a string holding NUL.
- An argument name that is empty or padded, or two names in one whitelist equal under the key fold.
- A whitelist that is identical to another on the same rule; an empty `no_approval_when` list.
- A regex RE2 cannot compile (backreferences, lookaround, over its memory cap), or a **match-anything** regex: one
  that fully matches the empty string, or every string in a fixed probe set (one per ASCII class, a newline, a
  non-ASCII letter, and a 1 KiB string mixing all of them). This refuses `.*`, `.+`, `(?s).+`, `[\s\S]+`
  and their kin; it cannot judge whether a narrower pattern is right, which stays the author's work. An empty
  string is listed in `values`.

Nothing new can raise at run time.

**Storage and code:** a value is a tagged `(ValueKind, str | int | bool)` with `ValueKind` in `{STR, INT, BOOL}`,
so Python's `True == 1` cannot collapse two values. An argument is `ArgumentSpec(values, regex, optional)`, a
whitelist a frozen mapping of name to spec. Matching is one pure function, `fits(whitelists, arguments) -> bool`,
in `RulesFilePolicy`, which already holds `arguments`. `Require` gains `exemptions: tuple[Whitelist, ...] = ()`,
read only by the Pending words; a third-party policy that sets none is unchanged. The regex engine is RE2, through
the `google-re2` binding.

**It cannot widen access, and R1 is untouched.** tool-approvals grants no access: the gateway's authorization
decides which calls reach the gate. An exemption only turns `Require` into `NoApproval` for a call that its rule
already matched and that fits a whitelist the operator wrote. Without the key, behaviour is unchanged byte for byte.
Exemptions live in operator config no agent can write; approvals and answers are not touched.

### How it shows

- **An exempted call** is `NoApproval`: no Approval, no ticket, logged by the gate like every `require: none` call.
- **A gated call whose rule has exemptions:** the Pending words gain one sentence per whitelist, so the agent can
  choose an exempt form itself: "This tool runs without approval when called with only: `mode` one of "dry-run",
  "plan"; optionally `target` matching `[a-z][a-z0-9-]{0,62}`; optionally `verbose` one of true, false."
- **The approval page** is unchanged; it already shows the exact arguments.

## 4. Conformance cases

The shared golden cases (`tests/gate/cases.py`) run through every mapping. The expected Tasks result depends only on
`replaces_params`, fixed in each mapping's code.

| Tasks case | `replaces_params` true | false |
|---|---|---|
| Ungated call with the declaration | Pass, declaration cut out | `task-requested` |
| Gated call with the declaration, no yes yet | `Pending` | `task-requested` |
| Gated call with the declaration, a yes held for the same call without it | Pass, declaration cut out | `task-requested` |
| Declaration under an escaped key; among other extensions | Only that member cut; other bytes identical | `task-requested` |
| `task` member | `task-requested` | `task-requested` |
| `_meta` a string or an array | `malformed` | `malformed` |
| Wait route with the declaration | Pass unchanged | same |

| Exemption case (rule of §3) | Expected |
|---|---|
| `{mode:"dry-run"}`; `{mode:"plan", target:"web-1"}`; `{mode:"plan", verbose:false}`; `{}`; no `arguments` | Pass, Approvals never asked |
| `{mode:"Dry-Run"}`, `{mode:"dry-run "}`, `{mode:["dry-run"]}`, `{target:"web"}` | `Pending` |
| `{mode:"dry-run", force:true}`, `{mode:"dry-run", MODE:"x"}`, `{mode:"dry-run", "ſode":"x"}` | `Pending` |
| `{mode:"plan", target:"Web 1"}`, `{target:"web\n"}`, `{target:7}`, `{verbose:1}`, `{mode:null}` | `Pending` |
| Principal outside the list; tool `deploy2` | `Pending` |
| Pending words of a gated call on that rule | Names both whitelists |

Per mapping: ext_mcp answers `mutated` with the exact bytes and the header mutation; the agentgateway end-to-end
suite shows the upstream receives the cut params and a Wait Task still opens and is read; a `PASS`-only Check API
caller refuses `PASS_WITH_PARAMS`. Config tests: one per load error, and the match-anything probes against
`.*`, `.+`, `(?s).*`, `[\s\S]+`, `\S*|\s*`, `[a-z]*` (refused) and `[a-z][a-z0-9-]{0,62}` (accepted).

## 5. Docs to change

- `wait.md`: "the gated call itself is never a task" is now explained by the Tasks rule.
- `agentgateway.md`: the guardrail may answer `mutated`, and why it stays last.
- `envoy.md`: ext_authz cannot replace a body, so Tasks-declaring clients reach only the wait tool there.
- `check-api.md`: `replaces_params`, `PASS_WITH_PARAMS`, `forward_params`.
- `configuration.md`: name matchers, `no_approval_when`, its matching text, load errors, the example of §3, and the
  advice to quote YAML strings (unquoted `no` or `off` load as booleans and fail closed).
- `design/module.md`: `GatewayContext.replaces_params`, `Pass.params`, `Require.exemptions`, the shared key fold.
- CHANGELOG through semantic-release, `feat:`; one minor release.

## 6. Costs

- **Envoy ext_authz:** a Tasks-declaring client still reaches only the wait tool behind Envoy.
- **A span splice in the kernel:** a new, security-relevant byte operation. Its tests show the output parses and
  differs from the input only in `_meta`.
- **Check API contract change:** a new request field and a new verdict.
- **agentgateway's `mutated` path is unproven** on v1.7: the end-to-end suite is the build gate.
- **A native dependency:** `google-re2` (wheels for the supported platforms). Python's `re` backtracks, so it is
  not safe for operator patterns matched against agent-chosen strings.
- **Exemptions trust the author's model of the tool.** The whitelist closes the "another argument cancels it" gap,
  but a listed value the server reads differently still runs unasked. The gate does not see tool schemas.
- **Strictness costs convenience:** a tool that gains a new optional argument needs its whitelist updated before
  calls using it run unasked. That fails closed.
- **The match-anything check is a floor, not a judge:** `[a-z0-9]{1,1000}` passes it.
- **Size:** about 450 lines of code, 600 of tests, seven docs.

## 7. Open questions and what happens next

1. **Must an exempting rule name its agents?** *(general guidance)* Today a rule left without `principal` applies to
   every agent. Read literally, "a list or regex rather than a full dont-care `*`" means an exempting rule must list
   its agents (or a regex for them), so a new agent gains no unasked call until it is added. The draft does that.
   The alternative is to require it only of `server` and `tool`, leaving who-may to the gateway's authorization.
2. **Should a regex have to bound its length?** *(general guidance)* The load check refuses patterns that match
   anything, not broad ones such as `[a-z0-9]{1,1000}`. Refusing unbounded repetition (`*`, `+`, `{n,}`) at load
   would make every accepted value bounded, at the cost of a little more typing. The draft does not refuse it.

Next: with these settled, one PR builds both rules, the docs and the conformance cases, released as one minor
version.
