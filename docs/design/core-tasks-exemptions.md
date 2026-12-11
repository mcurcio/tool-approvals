# Tasks rule and argument exemptions: two rules in the core, the same on every gateway

> **Status:** proposed 2026-12-11, revised the same day after two reviews (answers in §8); slices A and B built.
> Revised again the same day with the maintainer's answers to §7's four questions and the build reviews' defaults
> (§7, §8). One change to the built code follows: an exempting rule names no principal (§3 "Agent-neutral").
> **Layer:** module and interfaces (two core rules, one policy-file key, one Check API field and verdict). It
> reopens one system-layer sentence (§2, "Reopened").
>
> `domain (agreed)` → `system (one sentence reopened)` → `service (unchanged)` → **`module + interfaces (this page)`** → `implementation`
>
> **Asked of the maintainer:** the new questions in §7 ("New questions"). The answered ones bind the build now.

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
| Guidance (agent-neutral) | 2026-12-11 | "At the approval layer, I am only configuring which tools — that the agent already has access to — require manual authorization. That list is absolute and there are no special clients that get to subvert approval of gated tools. And any agents that shouldn't get access would simply have it disabled entirely for that agent client." |
| Guidance (open-ended regex) | 2026-12-11 | "No, allow open-ended" |
| Guidance (arrays) | 2026-12-11 | "Not now" |
| **R1** requirement | 2026-11-12 | An approval answer counts only from a signed-in approver with a passkey confirmation under 2 minutes old. No agent can read, answer or change approvals |
| **R2** rule | 2026-11-16 | This repository is public open source: nothing about any one installation goes in it; an installation's values are configuration |

## 1. New terms

| Term | Meaning |
|---|---|
| Tasks declaration | On one request, `_meta["io.modelcontextprotocol/clientCapabilities"].extensions` naming `io.modelcontextprotocol/tasks`, as a member key of the object form or an element of the list form. It says the client *could* follow a task. Under SEP-2663 it is what lets a server answer that request with a task |
| Declaration path | The three keys leading to a declaration: `_meta` → `io.modelcontextprotocol/clientCapabilities` → `extensions`, then the extension id |
| Task request | The `task` member in `tools/call` params: an explicit ask to run this call as a task |
| Forwarded params | The params bytes the gateway forwards after a Pass: the received bytes, or the received bytes with every declaration cut out |
| Replaces params | Whether a mapping's gateway can forward bytes other than the ones it received. For the agentgateway and Envoy mappings a fact fixed in the mapping's code; for the Check API the caller's request field. Never operator config |
| Exemption | `no_approval_when` on a requiring rule: one or more argument whitelists. A call that fits one runs without approval |
| Argument whitelist | Every argument an exempted call may carry, each with what it accepts (`values` or `regex`) and whether it may be left out |
| Name matcher | What `principal`, `server` and `tool` hold: a glob (as today), a list of exact names, or `{regex: …}` |
| Agent-neutral | An exempting rule applies to every agent that reaches the gate with the call: it names no principal (§3) |
| Key fold | NFKC, casefold, NFKC again, format characters (Unicode category Cf) removed. Moves from `gate.core.messages` to `kernel/folding.py` so the kernel and config can use it |
| Lookalike fold | The key fold, then whitespace removed and the confusable slashes (U+2044, U+2215, U+29F8, U+2571) read as `/`. Lives in `kernel/folding.py`; `lookalike_tools_call` and the extension-id check both use it |
| Match-anything floor | The load check that refuses a regex accepting the empty string or every probe in a fixed set (§3) |

## 2. Rule 1: the Tasks rule

### Root cause

`parse_call` treats a *declaration* (the client could follow a task) and a *request* (run this call as a task) as
one thing: both are `task-requested`. Refusing both is how the core guarantees no task stands behind a call it let
through. Some MCP clients declare Tasks on every call, so behind the gate they reach only the wait tool. Stripping
the declaration in one gateway's config works there, but puts a protection in config, per gateway.

### Prior art

- SEP-2663: a server may answer a declaring client with a task or a plain result; a client that did not declare
  never gets a task.
- agentgateway's ext_mcp result `mutated` replaces JSON-RPC `params` before forwarding, and the gateway does not
  re-run other RBAC on the mutated request. The gate uses only `pass` today.
- The gate already decides on exact params bytes and leaves `_meta` out of the approval fingerprint (`CallIdentity`).
- Go's `encoding/json` binds object keys to struct fields case-insensitively with Unicode folding, last key
  winning: a server written that way reads `Extensions` as `extensions`.

### Alternatives

| | A. Refuse `tasks/*` off the wait route | B. Each gateway's config strips the declaration | **C. The core cuts it out; a mapping that can forward the result does (chosen)** |
|---|---|---|---|
| Can a task stand behind a gated call? | Yes: the server still sees the declaration | No, where config is right | No per-request declaration reaches a server but the wait server; see the residual below |
| Where the rule lives | Partly in gateway config | In every gateway's config | Once, in the core |
| Config missing | Fails open | Fails closed | No config exists; without the ability the gate refuses, as today |

A and C are not exclusive: §7 question 4 asked whether to add A's refusal as defence in depth; it is not added.

### Reopened: one system-layer sentence

`design/system.md` (§The executor seam) says "Gated calls that declare Tasks stay refused behind gateways, because
the follow-ups would skip the gate (E3)." This record replaces it with: "A gated call's Tasks declaration is cut out
before it reaches the server, so no task and no follow-up stands behind it (E3); a gateway that cannot replace
params refuses a declaring call." E3 itself (no follow-up skips the gate) is unchanged. The executor seam stays open:
an executor would answer the gated call with its own task, on its own route, as a second caller of `claim`; the
upstream server still never sees a declaration, and the executor takes Check API verdict field 8 as reserved.

### The rule, split where the code that enforces it lives

**In `kernel/calls.py` (`parse_call`, used by the gate and by Approvals):**

> **Reading a declaration.** A `task` member in params is refused (`task-requested`). Along the declaration path, a
> key that is not one of the path's keys but equals one under the key fold is refused (`malformed`), and so is an
> extension id (a member key of the object form, a string element of the list form) that equals
> `io.modelcontextprotocol/tasks` under the lookalike fold without being identical; ids and keys are compared after
> JSON unescaping. A key of an object on the path, or an extension id, holding a NUL or a lone surrogate is refused
> (`malformed`): a server that ends a string at its NUL, or drops a lone surrogate, could read it as the real one.
> Every member and element that names `io.modelcontextprotocol/tasks` exactly is cut, in either form.
> The parsed call carries `forward_params`: the received bytes with those items cut (the splice below), or none when
> nothing was declared. **Postcondition:** `parse_call` on `forward_params` returns the same `CallIdentity`, finds
> nothing to cut, and the bytes before and after the `_meta` value are identical to the received ones; otherwise
> the call is refused (`task-requested`).

**In `gate/core/check.py` (`CheckCore.check`):**

> **Forwarding a declaration.** Off the wait route, a parsed call with `forward_params` is refused
> (`task-requested`) when the gateway cannot replace params (`GatewayContext.replaces_params` false). Otherwise it is
> decided as if the declaration were absent: Approvals receives `forward_params` in the `CallRef`, and a Pass names
> them (`Pass.params`). On the wait route nothing is parsed and both pass unchanged.

**In `approvals/app/requests.py` (`_known`):** a `CallRef` whose params still declare Tasks (`forward_params` not
none) is refused (`task-requested`). The gate never sends one, so this keeps Approvals' own guard for every Requests
caller.

**The splice (exact).** The walker works on the strictly decoded text, so offsets are characters and the result is
re-encoded as UTF-8 (lossless, because the decode was strict). A container (the `extensions` object or list) holds
items `0…n-1`; item `i` spans `[s_i, e_i)`, from its key's opening quote (object) or its value's first character
(list) to its value's end. The bytes `[e_i, s_{i+1})` are a separator: whitespace, one comma, whitespace. With `K`
the kept items in order, the container is rewritten as the bytes from its opening bracket to `s_0`, then each kept
item followed, except the last kept one, by the separator that originally followed it, then the bytes from `e_{n-1}`
to its closing bracket. Cutting every item leaves `{` + the original leading whitespace + the original trailing
whitespace + `}` (or the list brackets). Everything outside the container is identical.

The walker is new code, not a report: today `_members` yields only top-level spans. `_members` becomes a thin use
of one general item walker (`_items`, object or list at any offset), which decodes keys with the same `_DECODER`
(escapes settled, duplicate keys at any depth already refused) and yields each item's start, value start and end.

Why it holds: the server receives no per-request declaration, so under SEP-2663 it can only answer that call
plainly; with no task behind the call there are no `tasks/*` messages to guard, so the message rule (`tasks/*` pass
unchecked) stays as it is and no mapping needs new config. The cut touches only `_meta`, outside `CallIdentity`, so a
yes is the same whether or not the call declared, and the approver sees exactly the call that runs. The fold check
closes the path a folding server would read and an exact reader would not; the postcondition fails closed on any
cut the splice got wrong.

**Residual.** The claim covers per-request declarations only. `initialize` and every other non-`tools/call`
message pass unchecked (`gate/core/messages.py`), so where a protocol version lets a session-level capability stand
in for the per-request declaration, a server still sees one; and a server that answers with a task despite SEP-2663
would then receive `tasks/*` follow-ups unchecked. Accepted (§7 answer 4).

### Capability, not a rule

Each mapping only says whether its gateway can replace params; the rule is the core's alone. **This table is the one
place the Envoy limit is described**; every other mention links here.

| Mapping | `replaces_params` | A declaring `tools/call` off the wait route |
|---|---|---|
| agentgateway ext_mcp | `true` (code) | `mutated` with the forwarded params and the same header mutation; the guardrail stays last, because the gateway runs no other RBAC on a mutated request |
| Envoy ext_authz | `false` (code): ext_authz can change headers, never the body | `task-requested`, as today: a client that declares Tasks on every call reaches only the wait tool behind Envoy. No other Envoy mapping is planned; one would be another adapter carrying the same rule |
| Check API | the caller's request field | `pass_with_params` when the caller sets it, else `task-requested`. A caller that sets it must forward `forward_params` **in place of** the params span; forwarding the original body fails open, and `check-api.md` says so |

## 3. Rule 2: argument exemptions

### Root cause

`PolicyInput.arguments` reaches the policy parsed, but `RulesFilePolicy` ignores it: a tool can only be gated as a
whole. An operator who wants `deploy` in dry-run mode to run unasked has no way to say so in the core.

### Prior art

- AWS IAM `Condition`: exact operators preferred to patterns; a missing key makes the condition false.
- Cedar `when { context.x == "v" }`: typed equality.
- JSON Schema `properties` + `required` + `additionalProperties: false` + `enum` + `pattern`: weighed below.
- Prefix rules such as `Bash(cmd:*)` in agent harnesses: their bypass history is why there is no match-anything.
- RE2: regular expressions in linear time, no backtracking, so a pattern cannot be made to run for ever.
- Go's `encoding/json` key folding (above): why named arguments may not collide under the key fold.

### Choice

An exemption sits on the requiring rule it exempts, so it can only remove that rule's approval step, never add one.
Rules stay first-match-wins, so an exempting rule placed after a broader requiring rule never applies; the load
check below refuses the provable case (every named call decided earlier), and §6 states the rest. It is an explicit
whitelist over the call's **whole** argument set: an argument the whitelist does not name means approval is
required. Matching `server` and `tool` on an exempting rule is a list or a regex, never a glob; the rule names no
principal (below).

**Why not a JSON Schema profile.** Infra authors know the vocabulary, and MCP tools publish `inputSchema` in it. But
a profile would keep the names and change the meanings: JSON Schema `pattern` is an unanchored ECMA-262 search, so
authors would write `^…$` and meet the `^a|b$` trap; `enum` compares numbers by value, so `1` equals `1.0`; one
whitelist entry would take three keywords in three places. And a copy of a tool's `inputSchema` describes what the
tool *accepts*, which pasted in would exempt every call. `configuration.md` gives the JSON Schema reading of each key
for authors who know it.

### Schema

```yaml
gate:
  policy:
    kind: rules
    rules:
      - server: [builds]                     # an exempting rule names server and tool as a list or {regex: …},
        tool: [deploy]                       # and no principal: it applies to every agent
        require: reviewed                    # an exemption only sits on a rule that requires approval
        no_approval_when:                    # one or more whitelists; a call that fits any one runs unasked
          - arguments:
              mode:    { values: ['dry-run', 'plan'] }                     # required unless optional: true
              target:  { regex: '[a-z][a-z0-9-]{0,62}', optional: true }   # a string, full match, RE2 syntax
              verbose: { values: [true, false], optional: true }
          - arguments: {}                    # deploy with no arguments at all
    default: none
```

`principal`, `server` and `tool` on **every** rule take a name matcher, so each key has one grammar: a string is a
glob as today; a list holds exact names; `{regex: …}` is an RE2 full match. On an exempting rule `server` and
`tool` must be given as a list or a regex, and `principal` must be left out.

**Agent-neutral.** The maintainer's answer (§0, §7 answer 1): approval rules say which tools need a person, and
"there are no special clients that get to subvert approval of gated tools"; an agent that should not use a tool has
it "disabled entirely for that agent client", which is the gateway's authorization, not this policy. So an exemption
is a property of the tool and its arguments alone: an exempting rule never names or matches principals. The
`principal` key on a rule with `no_approval_when` is refused at load in every form, the glob `*` included, so no
exempting rule reads as if it were scoped to some agents. Left out, it is the default glob `*`: the rule matches
every principal, as any rule without the key does today. `attributes` on an exempting rule are unchanged (§7, new
question 1). `configuration.md` advises single-quoting every regex and string value: in a YAML
double-quoted string `"\b"` is a backspace and an unknown escape is a load error.

### Matching (exact text for `configuration.md`)

> When the matched rule has `no_approval_when`, the call runs without approval if, and only if, it fits at least
> one whitelist: **every** key of `arguments` is named in it (exact code points), **every** named argument not
> marked `optional` is present, and **every** present value is accepted by its argument. Otherwise the rule's
> `require` applies. A missing `arguments` counts as no arguments.

- `values` accepts a value identical to one listed: same JSON type and value. Strings, integers and booleans only;
  `true` never equals `1`, `"1"` never equals `1`. No case folding, trimming or glob.
- `regex` accepts a JSON string the pattern matches in full: the binding's `fullmatch` (RE2 `ANCHOR_BOTH`), never
  the pattern wrapped as `^…$`; patterns are `str` (RE2's UTF-8 mode), never `bytes` (Latin-1). `.` excludes newline
  unless the pattern says `(?s)`. A non-string value is not accepted.
- `null`, floats, arrays and objects are never accepted. There are no nested paths. Arrays stay out (§7 answer 3:
  "Not now").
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
Open-ended repetition (`*`, `+`, `{n,}`) is allowed (§7 answer 2: "No, allow open-ended").
The probes need no newline: `.` already excludes it, so a newline probe is what let `.+` through before.

**Load errors (the gate does not start).** Paths are `gate.policy.rules[i]`, `…no_approval_when[j]`,
`…arguments.<name>`; the exact problem texts are frozen in §9 Slice B.

- `no_approval_when` on a `require: none` rule, or on a rule whose `server` matcher matches the wait route's server
  name (glob, list or regex): decided before policy, so dead config.
- An exempting rule that gives `principal` at all (agent-neutral, above).
- An exempting rule that leaves out `server` or `tool`, or gives one as a glob string.
- An exempting rule whose `server` and `tool` are both lists and every listed pair is matched by an earlier rule
  with no `attributes` whose `principal` is the glob `*` (written or left out): it can never apply. (A regex, an
  earlier rule with attributes, or an earlier rule naming principals is not judged.)
- An argument with neither or both of `values` and `regex`; an empty `values`; a duplicated value; a value of a type
  that cannot be listed (YAML is read with strict types, so `1` stays an integer); a string holding NUL.
- An argument name that is empty or padded, or two names in one whitelist equal under the key fold.
- A whitelist identical to another on the same rule; an empty `no_approval_when` list.
- Any regex, on any rule, that RE2 cannot compile (backreferences, lookaround, over its memory cap) or that sets the
  `i` flag: RE2's `(?i)` uses Unicode simple folding (`(?i)k` matches U+212A, the Kelvin sign), against "no case
  folding". On an exempting rule, a regex below the match-anything floor.

Nothing new can raise at run time.

**Storage and layers.** The value types live in the kernel (`kernel/whitelists.py`): pure data, no regex engine,
so the gate core's `Require` and `Pending` can carry them and the wording can render them. A value is a tagged
`Value(kind, value)` with `ValueKind` in `{STR, INT, BOOL}`, so Python's `True == 1` cannot collapse two values;
an argument is `ArgumentSpec(values, pattern, optional)` with the pattern's source text; a whitelist a read-only
mapping of name to spec. The compiled patterns live in `config/patterns.py`, the one module that imports RE2
(through the `google-re2` binding, module `re2`); the config view carries each exemption's whitelist with its
compiled patterns. Matching is one pure function, `fits`, in `gate/policy/arguments.py`. `Require` gains
`exemptions` (default empty: a third-party policy that sets none is unchanged).

**It cannot widen access, and R1 is untouched.** tool-approvals grants no access: the gateway's authorization
decides which calls reach the gate. An exemption only turns `Require` into `NoApproval` for a call that its rule
already matched and that fits a whitelist the operator wrote, whichever agent made it: no principal is exempted
over another. Without the key, behaviour is unchanged byte for byte.
Exemptions live in operator config no agent can write; approvals and answers are not touched.

### How it shows

- **An exempted call** is `NoApproval`: no Approval, no ticket, logged by the gate like every `require: none` call.
- **A gated call whose rule has exemptions:** `Require.exemptions` travels into `Pending.exemptions`, and the Pending
  words gain one sentence per whitelist, so the agent can choose an exempt form itself: `This tool runs without
  approval when called with only: "mode" one of "dry-run", "plan"; optionally "target" matching
  "[a-z][a-z0-9-]{0,62}"; optionally "verbose" one of true, false.` Every name, string value and pattern is one
  JSON string literal (`kernel.wording.quoted`), so a backtick, quote or newline the operator wrote inside one
  cannot end the quoting; a pattern's backslashes read doubled (`"\\d"`). The words reach every mapping through
  `agent_text`, as today. The call has by then already filed an Approval (§6).
- **The approval page** is unchanged; it already shows the exact arguments.

## 4. Conformance cases

The shared golden cases (`tests/gate/cases.py`) run through every mapping. The expected Tasks result depends only on
`replaces_params` (§2 table).

| Tasks case | `replaces_params` true | false |
|---|---|---|
| Ungated call with the declaration (object form) | Pass, declaration cut out | `task-requested` |
| Gated call with the declaration, no yes yet | `Pending`; Approvals got the cut bytes | `task-requested` |
| Gated call with the declaration, a yes held for the same call without it | Pass, declaration cut out | `task-requested` |
| Declaration under an escaped key; among other extensions; first, middle, last and only member | Only that member cut; other bytes identical | `task-requested` |
| List form, once, twice, and once escaped (`io.modelcontextprotocol\/tasks`) | Every occurrence cut | `task-requested` |
| `Extensions` beside `extensions`; `IO.modelcontextprotocol/clientCapabilities`; id `io.modelcontextprotocol/Tasks` (object and list) | `malformed` | `malformed` |
| Id `io.modelcontextprotocol/ tasks`, `io.modelcontextprotocol\u2215tasks` (division slash), `io.modelcontextprotocol\u2044tasks` (object and list) | `malformed` | `malformed` |
| A NUL or a lone surrogate in a path key or an extension id | `malformed` | `malformed` |
| `task` member | `task-requested` | `task-requested` |
| `_meta` a string or an array | `malformed` | `malformed` |
| Wait route with the declaration | Pass unchanged | same |
| Approvals' Requests API given declaring params | `task-requested` | same |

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
suite shows the upstream receives the cut params and a Wait Task still opens and is read; a Check API caller that
does not set `replaces_params` gets `task-requested`, and one that does gets `pass_with_params`. Kernel tests: the
postcondition refuses a deliberately broken splice (a test seam), and a fuzz over the declaration shapes shows every
output parses with the same identity. Config tests: one per load error; the floor against every pattern listed in §3
(refused and accepted); `(a)\1` raises `re2.error`, so a binding that silently falls back to Python's `re` fails CI.

## 5. Docs and docstrings to change

- `design/system.md`: the reopened sentence (§2).
- `design/service.md`: wherever it repeats that declaring calls are refused behind gateways.
- `design/module.md`: `GatewayContext.replaces_params`, `ParsedCall.forward_params`, `Pass.params`,
  `Require.exemptions`, `Pending.exemptions`, `kernel/folding.py`, `kernel/whitelists.py`, `config/patterns.py`,
  `gate/policy/arguments.py`.
- Docstrings: `kernel/calls.py` (module and `parse_call`), `gate/core/check.py` (`CheckCore.check`, `Pass`),
  `gate/core/messages.py` (the `tasks/*` rationale now rests on the cut, not the refusal).
- `wait.md`: "the gated call itself is never a task" is now explained by the Tasks rule.
- `agentgateway.md`: the guardrail may answer `mutated`, and why it stays last.
- `envoy.md`: one line linking the capability limit.
- `check-api.md`: `replaces_params`, `pass_with_params`, `forward_params` replacing the params span, the new field 3
  wording.
- `README.md`: the MCP Tasks section, and the Check API block and verdict table (`replaces_params`,
  `pass_with_params`).
- `configuration.md`: name matchers, `no_approval_when`, its matching text, agent-neutral exempting rules (no
  `principal`, and why: the gateway decides who may call a tool), the floor and its probes (open-ended repetition
  allowed), load errors, the example of §3, the JSON Schema reading, and single-quoting.
- CHANGELOG through semantic-release, `feat:`; one minor release.

## 6. Costs

- **Envoy ext_authz:** the capability limit in §2.
- **A span splice in the kernel:** a new, security-relevant byte operation, guarded by the run-time postcondition
  and by tests.
- **Check API contract change:** a new request field and a new verdict (additive; an old caller never sets the field,
  and an unknown verdict is a refusal).
- **agentgateway's `mutated` path is unproven** on v1.7: the end-to-end suite is the build gate.
- **The residual of §2:** session-level capabilities and servers that ignore SEP-2663.
- **A native dependency:** `google-re2` (wheels for the supported platforms). Python's `re` backtracks, so it is
  not safe for operator patterns matched against agent-chosen strings.
- **Exemptions trust the author's model of the tool.** The whitelist closes the "another argument cancels it" gap,
  but a listed value the server reads differently still runs unasked. The gate does not see tool schemas.
- **Strictness costs convenience:** a tool that gains a new optional argument needs its whitelist updated before
  calls using it run unasked. That fails closed. A tool taking an array of targets cannot be exempted (§7 answer 3).
- **Rule order:** an exempting rule shadowed by an earlier one is refused only when provable; one shadowed through a
  regex or an attribute rule loads and never applies.
- **The match-anything floor is a floor, not a judge:** `[a-z0-9]{1,1000}` and open-ended patterns such as
  `[a-z][a-z0-9-]*` pass it, by choice (§7 answer 2).
- **An exemption cannot be scoped to some agents.** An operator who wants one agent to run a tool's dry run unasked
  and another not cannot say so here; per-agent access is the gateway's authorization (§3 "Agent-neutral").
- **Pending words arrive after the Approval is filed.** A non-exempt call files an Approval before the agent learns
  the exempt forms; an agent that then retries in an exempt form leaves that Approval in the approvers' queue until
  answered or past its `answer_deadline`, and it counts toward the agent's `waiting_per_principal` cap
  (`queue-full`) meanwhile.
- **Size:** about 600 lines of code, 800 of tests, nine docs.

## 7. Questions, answers and what happens next

### Answered, 2026-12-11 (general guidance)

1. **Which keys does "a list or regex rather than a full dont-care `*`" cover on an exempting rule?** The draft
   required all three of `principal`, `server` and `tool` as a list or a regex, and asked whether to leave who-may to
   the gateway's authorization instead. **Answer:** "At the approval layer, I am only configuring which tools — that
   the agent already has access to — require manual authorization. That list is absolute and there are no special
   clients that get to subvert approval of gated tools. And any agents that shouldn't get access would simply have
   it disabled entirely for that agent client." **Taken as:** exemptions are agent-neutral; an exempting rule names
   no principal, and giving one is a load error (§3 "Agent-neutral"). `server` and `tool` stay a list or a regex.
   `attributes` and ordinary rules: new question 1.
2. **Should a regex have to bound its length?** **Answer:** "No, allow open-ended". **Taken as:** `*`, `+` and
   `{n,}` are accepted; the match-anything floor stays as written (§3).
3. **Should a whitelist accept an array of target names?** **Answer:** "Not now". **Taken as:** arrays are never
   accepted (§3); the cost stays in §6.
4. **Also refuse `tasks/*` off the wait route, as defence in depth?** Not added; the maintainer did not object to
   that default. The residual of §2 is accepted.

### New questions

1. **Does "no special clients" bind ordinary rules too, and `attributes`?** *(asked as: absolute requirement or
   general guidance, your call; your words say "that list is absolute")* Background: before this record, every
   policy rule already took a `principal` glob, and this record lets it be a list or a regex too. On an ordinary
   rule that key decides which requirement an agent's call gets, so a rule `principal: [some-agent]`, `tool:
   [deploy]`, `require: none` placed before a rule requiring approval for `deploy` lets that one agent run `deploy`
   unasked: a special client skipping approval of a gated tool, done without `no_approval_when`. The same holds for
   `attributes`, which match values the gateway supplies (one may carry the client's name), on ordinary and
   exempting rules alike. This revision changes neither: it refuses `principal` only on exempting rules. The
   choices are (a) keep `principal` and `attributes` on ordinary rules, read as "which requirement level", with the
   gap above stated in `configuration.md`; (b) refuse `principal` on every rule, so the policy is a list of tools
   alone; (c) refuse it only where it can lower approval: on a rule whose requirement is `none` or weaker than a
   later rule matching the same tool. Each of (b) and (c) also needs an answer for `attributes`.
2. **Should the declaration path's keys get the lookalike fold too?** *(general guidance)* Background: the build
   default you saw applies the method lookalike check (whitespace removed, confusable slashes) to the Tasks
   extension id. The path keys (`_meta`, `io.modelcontextprotocol/clientCapabilities`, `extensions`) still get the
   key fold only, so `io.modelcontextprotocol\u2215clientCapabilities` (a division slash) is read as an unrelated key
   and passes. Applying the same fold there would refuse it as `malformed`; nothing that is the real key changes.
   This revision does not, because the default named the id only.

Next: the implementer makes the code changes below (§9 "Revision of 2026-12-11"); the new questions change nothing
built until answered. Released with slices A and B as one minor version.

## 8. Review answers

Two reviews of the first revision, 2026-12-11. Every P0 and P1 is answered in the text; where it moved:

| Finding | Answer |
|---|---|
| Floor misses `.+`; "one per ASCII class" undefined | §3 floor rewritten: newline-free printable probes, listed exactly; `.+`, `[^\n]+`, `[ -~]+` refused |
| List form leaves a declaration standing | §2: every exact occurrence cut, both forms; conformance rows added |
| Key fold blind spot on the declaration path | §2: fold-variant keys and ids are `malformed` |
| No run-time check of the forwarded bytes | §2 postcondition, in the kernel beside the cut (one home; Approvals benefits too) |
| The span is new code | §2: the general walker and the exact splice |
| Where the rule lives; which bytes Approvals gets | §2 split by enforcing code; `CallRef` carries the cut bytes; Approvals refuses declaring params |
| Claim wider than the code (`initialize`) | §2 scoped to per-request declarations; residual stated; §7 q4 |
| Defence in depth for `tasks/*` | §7 q4, not added |
| Regex flavour gaps | §3: `i` flag refused, `fullmatch`, `str` patterns, `re2.error` test |
| YAML example does not parse; quoting | §3 example fixed (`default` at four spaces), single-quoting advised |
| Wait-route load error wording | §3: "whose `server` matcher matches" |
| Pending words have no path; filed Approval | §3 `Pending.exemptions`; §6 cost |
| Check API wording | §1 term, §2 table, §5 `check-api.md` |
| System decision reversed silently | §2 "Reopened"; §5 adds system.md, service.md, docstrings |
| "Rule order cannot misfire" false | §3 claim removed; provable shadowing a load error; §6 cost |
| `Whitelist` layer unnamed | §3 storage and layers: kernel types, config patterns, policy matching |
| JSON Schema not weighed | §3 "Why not a JSON Schema profile" |
| Arrays of target names | §7 q3, §6 |
| `attributes` globs on an exempting rule | §7 q1(b) |
| Key fold cannot be shared from `gate.core` | moves to `kernel/folding.py` (§1, §5) |
| Proto field numbers and field 3 comment | §9 Slice A: request field 5, verdict field 9 (8 stays reserved), field 3 reworded |
| Envoy told in four places | §2 table only; others link |

Reviews of the built slices, 2026-12-11. Their defaults, which the maintainer saw and did not object to:

| Finding | Answer |
|---|---|
| A NUL or lone surrogate on the declaration path reads as the real key to some servers | §2: refused as `malformed` (built in the fix after slice B) |
| `optional` was frozen as `bool`, which pydantic coerces (`'yes'`, `1`) | Stays `StrictBool` as built; §9 erratum |
| A regex in the Pending words could hold a backtick or newline and break the backtick quoting | §3 "How it shows": every name, string value and pattern a JSON string literal |
| A lookalike of the Tasks id (whitespace, confusable slash) passed uncut | §2: the lookalike fold, the methods' check, refuses it as `malformed` |
| The load-error table quoted names unlike the code | §9 table aligned with the code's texts |

## 9. Slices

Two slices, landed in order: **A, then B branching from A's landed tip** (they share `check.py`, `ports.py`,
`wording.py` and `cases.py`). Each slice lands green on every repo check. The interfaces below are frozen: an
implementer who needs a change returns it as a question.

### Slice A: the Tasks rule

**Owned files:** `src/tool_approvals/kernel/folding.py` (new), `kernel/calls.py`, `gate/core/messages.py`,
`gate/core/ports.py`, `gate/core/check.py`, `gate/core/wording.py` (`_REJECTED` entries only),
`gate/mappings/ext_mcp.py`, `gate/mappings/ext_authz.py`, `gate/mappings/check_api.py`,
`approvals/app/requests.py`, `proto/tool_approvals/contract/check/v1/check.proto` and its generated stubs in
`src/tool_approvals/contract/check/v1/` (`generate_contract.py`), tests under `tests/kernel`, `tests/gate`, `tests/approvals`,
`tests/e2e` (agentgateway), and the docs `design/system.md`, `design/service.md`, `design/module.md` (Tasks
entries), `reference/wait.md`, `reference/agentgateway.md`, `reference/envoy.md`, `reference/check-api.md`.

**Frozen interface:**

```python
# kernel/folding.py
def key_fold(text: str) -> str:
    """NFKC, casefold, NFKC again, then every character of Unicode category Cf removed."""


def lookalike_fold(text: str) -> str:
    """key_fold(text), then whitespace removed and U+2044, U+2215, U+29F8 and U+2571 read as `/`."""


# kernel/calls.py
@dataclass(frozen=True, slots=True)
class ParsedCall:
    identity: CallIdentity
    arguments: Mapping[str, object]
    forward_params: bytes | None  # the params with every Tasks declaration cut out; None when none was declared


def parse_call(principal: Principal, server: ServerName, params: bytes) -> ParsedCall | CallRejected: ...


# declares_tasks(meta) is unchanged: exact keys, its one reader the wait server.


# gate/core/messages.py
def lookalike_tools_call(method: str) -> bool: ...  # method != TOOLS_CALL and lookalike_fold(method) == TOOLS_CALL


# gate/core/ports.py
@dataclass(frozen=True, slots=True)
class GatewayContext:
    principal: Principal
    server: ServerName
    attributes: Mapping[str, str]
    deadline: timedelta | None
    replaces_params: bool  # required: ext_mcp True, ext_authz False, Check API the request's field


# gate/core/check.py
@dataclass(frozen=True, slots=True)
class Pass:
    attested: Principal | None = None
    params: bytes | None = None  # forward these in place of the received params; None: as received.
    # Never set together with `attested` (the wait route is never cut).
```

Rejection reasons are the existing `RejectReason` values: `task-requested` (a `task` member; a declaring call where
`replaces_params` is false; a failed postcondition) and `malformed` (a fold-variant key, a lookalike id, or a NUL
or lone surrogate on the declaration path). No new reason. Agent words (`wording._REJECTED`, `_REJECTED_NEXT`):

- `TASK_REQUESTED`: "it asks to run as a task, or declares the Tasks extension where this gateway cannot remove
  the declaration" / "Make the call again without a `task` member and without declaring the Tasks extension."

```proto
message CheckRequest {
  string principal = 1;
  string server = 2;
  // The exact JSON-RPC params bytes of the call; the gateway forwards them unchanged, except on
  // pass_with_params, where it forwards forward_params in their place.
  bytes params = 3;
  map<string, string> gateway_attributes = 4;
  // The caller can forward params other than the ones it sent (pass_with_params). Default false.
  bool replaces_params = 5;
}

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
  string agent_text = 7;  // empty for pass and pass_with_params
}

// Forward the call with forward_params replacing the params span; only when the request set replaces_params.
message PassWithParams {
  bytes forward_params = 1;
}
```

Mappings: ext_mcp maps `Pass(params=b)` to `McpRequestResult(mutated=b, header_mutation=…)`; ext_authz and a Check
API request without `replaces_params` never receive one (the core refuses first), and if one ever arrived they answer
it as `unavailable` (fail closed).

**Tests:** the Tasks rows of §4 in `cases.py`; kernel splice, fold and postcondition tests with the fuzz; Approvals
refusing declaring params; ext_mcp `mutated`; Check API both ways; the agentgateway end-to-end run.

### Slice B: argument whitelists

**Owned files:** `src/tool_approvals/kernel/whitelists.py` (new), `config/patterns.py` (new),
`config/sections.py` (`Rule`, name matchers, `Exemption`), `config/views.py` (`RuleView`, `NameMatcher`,
`ExemptionView`), `config/checks.py` and the view builder, `gate/policy/rules_file.py`,
`gate/policy/arguments.py` (new), `gate/core/ports.py` (`Require`), `gate/core/check.py` (`Pending`),
`gate/core/wording.py` (Pending branch), `pyproject.toml` and `uv.lock` (`google-re2`), tests under `tests/config`,
`tests/gate`, `tests/kernel`, and the docs `reference/configuration.md`, `design/module.md` (exemption entries).

**Frozen interface:**

```python
# kernel/whitelists.py  (pure data; no regex engine)
class ValueKind(StrEnum):
    STR = "str"
    INT = "int"
    BOOL = "bool"


@dataclass(frozen=True, slots=True)
class Value:
    kind: ValueKind
    value: str | int | bool


def value_of(json_value: object) -> Value | None:
    """The tagged value of a parsed JSON value; None for null, a float, an array or an object.
    bool is tested before int."""


@dataclass(frozen=True, slots=True)
class ArgumentSpec:
    values: tuple[Value, ...]  # non-empty, or () when `pattern` is set
    pattern: str | None  # RE2 source text, matched in full; None when `values` is set
    optional: bool


@dataclass(frozen=True, slots=True)
class Whitelist:
    arguments: Mapping[str, ArgumentSpec]  # read-only, in file order


# config/patterns.py  (the one importer of re2)
class PatternProblem(StrEnum):
    NOT_RE2 = "does not compile under RE2"
    CASE_FOLD = "sets the i flag"
    MATCH_ANYTHING = "matches anything"


class PatternError(ValueError):
    problem: PatternProblem


MATCH_ANYTHING_PROBES: Final[tuple[str, ...]]  # exactly the §3 probes


@dataclass(frozen=True, slots=True)
class FullMatch:
    source: str

    def matches(self, value: str) -> bool: ...  # re2 fullmatch on str


def compile_pattern(source: str) -> FullMatch: ...  # raises PatternError(NOT_RE2 | CASE_FOLD)
def refuse_match_anything(pattern: FullMatch) -> None: ...  # raises PatternError(MATCH_ANYTHING)


# config/views.py
@dataclass(frozen=True, slots=True)
class NameMatcher:
    glob: str | None
    names: frozenset[str] | None
    regex: FullMatch | None  # exactly one of the three is set

    def matches(self, name: str) -> bool: ...  # glob: fnmatchcase, as today


@dataclass(frozen=True, slots=True)
class ExemptionView:
    whitelist: Whitelist
    patterns: Mapping[str, FullMatch]  # argument name → compiled pattern, for each argument with one


@dataclass(frozen=True, slots=True)
class RuleView:
    principal: NameMatcher
    server: NameMatcher
    tool: NameMatcher
    require: RequirementName | None
    attributes: Mapping[str, str]
    exemptions: tuple[ExemptionView, ...]  # () unless `no_approval_when`


# gate/policy/arguments.py
def fits(exemption: ExemptionView, arguments: Mapping[str, object]) -> bool: ...


# gate/core/ports.py
@dataclass(frozen=True, slots=True)
class Require:
    requirement: RequirementName
    exemptions: tuple[Whitelist, ...] = ()


# gate/core/check.py
@dataclass(frozen=True, slots=True)
class Pending:
    ticket: Ticket
    exemptions: tuple[Whitelist, ...] = ()
```

`RulesFilePolicy.decide`: the first matching rule decides; a matched requiring rule whose any exemption `fits` is
`NoApproval`, else `Require(requirement, tuple(e.whitelist for e in rule.exemptions))`. `CheckCore` copies
`Require.exemptions` into `Pending` on `Ticketed`.

**Rules-file schema** (`config/sections.py`, pydantic, strict scalars):

```python
class RegexName(Section):
    regex: Text


type NameMatcherField = Text | Annotated[tuple[Text, ...], Field(min_length=1)] | RegexName


class Argument(Section):
    values: Annotated[tuple[StrictStr | StrictInt | StrictBool, ...], Field(min_length=1)] | None = None
    regex: Text | None = None
    optional: StrictBool = False  # erratum: frozen as `bool`, built and kept strict


class Exemption(Section):
    arguments: dict[Text, Argument]


class Rule(Section):
    principal: NameMatcherField = DEFAULT_PATTERN
    server: NameMatcherField = DEFAULT_PATTERN
    tool: NameMatcherField = DEFAULT_PATTERN
    attributes: dict[Text, Text] = {}
    require: Text
    no_approval_when: Annotated[tuple[Exemption, ...], Field(min_length=1)] | None = None
```

**Load error texts** (each prefixed by its path; `R` = `gate.policy.rules[i]`):

| Path | Text |
|---|---|
| `R.no_approval_when` | `an exemption needs a rule that requires approval` |
| `R.no_approval_when` | `the rule's server matches the wait route, which is decided before policy` |
| `R.principal` | `an exempting rule names no principal: it applies to every agent, and who may call the tool is the gateway's authorization` (any form, `*` included) |
| `R.server` / `.tool` | `an exempting rule names this as a list or a regex, not a glob` (also when left out) |
| `R.no_approval_when` | `rules[k] decides every call this rule names, so its exemptions never apply`; with several, `rules[k], rules[m] decide every call …` |
| `R.no_approval_when[j].arguments.<name>` | `give exactly one of values and regex` |
| `R.no_approval_when[j].arguments.<name>.values` | `a value is listed twice` / `a string holds NUL` |
| `R.no_approval_when[j].arguments` | `an argument name is empty or padded` / `'<a>' and '<b>' are the same name under the key fold` (Python `repr` of each name, first written first) |
| `R.no_approval_when[j]` | `the same whitelist as no_approval_when[k]` |
| any `…regex` | `PatternProblem` text: `does not compile under RE2`, `sets the i flag`, `matches anything` |

An empty `values` or `no_approval_when`, and a value of a type that cannot be listed, are pydantic errors at the
same paths.

**Pending sentence** (appended to the Pending words, one per whitelist, in file order; `Q(x)` is
`kernel.wording.quoted(x)`, one JSON string literal; values as JSON): `This tool runs without approval when called
with only: Q(<name>) one of <v1>, <v2>; optionally Q(<name>) matching Q(<pattern>).` Arguments in file order,
`optionally ` before each optional one, joined by `; `. An empty whitelist reads `This tool runs without approval
when called with no arguments.`

**Tests:** the exemption rows of §4 in `cases.py`; one config test per load error; the floor and the `re2.error`
test; `fits` unit tests over values, types and the key set; the Pending words.

### Errata to the frozen text

- Slice B's schema showed `optional: bool = False`; it is built and frozen as `StrictBool`, so `optional: 'yes'` or
  `optional: 1` is a load error, as every other flag in the file.
- Slice A did not name the NUL and lone-surrogate refusal on the declaration path; it was added in the fix after
  slice B and is now in §2 and §4.

### Revision of 2026-12-11: the code changes it asks for

One small slice after B, on the same branch. **Owned files:** `kernel/folding.py`, `kernel/calls.py`,
`gate/core/messages.py`, `config/checks.py`, `gate/core/wording.py`, `tests/kernel`, `tests/gate`, `tests/config`
(`refusals.yaml` and its tests), `reference/configuration.md`, `design/module.md`, `README.md` where it shows an
exempting rule.

1. **Lookalike fold in the kernel.** `kernel/folding.py` gains `lookalike_fold` (above), holding the confusable-slash
   table now in `gate/core/messages.py`; `lookalike_tools_call` becomes `method != TOOLS_CALL and
   lookalike_fold(method) == TOOLS_CALL`. In `kernel/calls.py`, `_names_tasks` refuses an id that is not
   `TASKS_EXTENSION` but whose `lookalike_fold` equals it, with `_Malformed("a lookalike of the Tasks extension
   id")` (this replaces the key-fold-only test). Path keys keep the key fold (§7 new question 2).
2. **No principal on an exempting rule.** In `config/checks.py`, `_EXEMPTING_KEYS` becomes `("server", "tool")`; a
   rule with `no_approval_when` that has `principal` in `model_fields_set` yields `gate.policy.rules[i].principal:
   an exempting rule names no principal: it applies to every agent, and who may call the tool is the gateway's
   authorization`, whatever its form, and its floor is not checked.
3. **Shadowing without principals.** `_shadowed` judges only when `server` and `tool` are both lists; the deciders
   are earlier rules with no `attributes` whose `principal` is the glob `*` (`Rule.principal == "*"`, the default
   included); it yields when every `(server, tool)` pair is matched by one, with the existing texts.
4. **Pending quoting.** `wording._accepts` renders the name as `quoted(name)` and the pattern as
   `matching {quoted(pattern)}`; values stay `json.dumps(value, ensure_ascii=False)`, which is what `quoted` does
   for strings. No backticks remain in the sentence.
5. **Tests and docs.** `refusals.yaml`: the shared exempting rule drops `principal`; the glob-principal and
   regex-principal cases become "an exempting rule giving principal" (a list, a regex, and `'*'`, each refused with
   the text in 2); the shadowing case uses an earlier rule without `principal`, plus one with a principal list that
   is not judged. `cases.py`: §4's new exemption and Tasks rows. Wording test: a pattern holding a backtick and a
   newline. `configuration.md`, `module.md` and `README.md` follow §3 and §5.
