# Answer event: waking the agent when its call is answered

> **Status:** approved 2026-11-30; slice 1 built. **Layer:** system (a new part and its interfaces); the domain model in
> [system design](system.md#domain-model) stays as agreed, with one refinement (a cause on `still-waiting`, §2).
> Service and module layers are decided in the slices.
>
> `domain (agreed)` → **`system (this page)`** → `service (skipped: no new service)` → `module` → `interfaces` → `implementation`
>
> **Asked of the maintainer:** agree the shape (a Claude Code plugin whose background hook holds the existing wait
> through a wait-only gateway route and wakes the agent), so slice 1 can start. **Open questions:** none; what only
> a live run can show is listed [under the tracer](#6-costs-gaps-and-what-happens-next), cloud first.

## 0. The maintainer's words

Verbatim, dated, tagged. Only R1 and R2 are requirements; everything else is guidance and does not freeze the design.

| Tag | Date | Words |
|---|---|---|
| Problem | 2026-11-30 | "the agent tried to wait on the calls, 3 attempts of 60 seconds each before it gave up and I had to manually tell the agent that its call was approved. To make this a robust system, we need a plugin under the hood that runs the approval checks and injects a side event into the agent when the call is approved or rejected" |
| Guidance (scope) | 2026-11-30 | "Claude Code first" (one Claude Code plugin, for cloud sessions and the desktop app; the shared answer feed built so another agent harness fits later without changes) |
| Guidance (re-run) | 2026-11-30 | "Agent repeats it" (the plugin wakes the agent with "approved, make the same call again"; the plugin never holds the agent's rights to call tools) |
| **R1** requirement | 2026-11-12 | An approval answer counts only from a signed-in approver with a passkey confirmation under 2 minutes old. No agent can read, answer or change approvals. The plugin may learn only the answer to its own held call (as the existing wait does); it never answers, lists other tickets, or reads the approvals store |
| **R2** rule | 2026-11-16 | This repository is public open source: nothing about any one installation goes in it; an installation's values are configuration |
| Guidance | 2026-11-18 | The core stays gateway-neutral (a port); gateways and harnesses are adapters |
| Guidance (global) | standing | Coordinate by events, never timers or polls standing in for events. Smallest design that meets the literal asks |

## 1. Today: why the agent gave up

```
agent ─tools/call (gated)──► gateway ─► gate: pending, ticket T ─► isError result: "call approvals-wait_approval_wait with T"
agent ─approval_wait(T)────► gateway ─► wait server: hold open, SEND NOTHING until an outcome (≤ max_hold, 15 min)
   ✗ Claude Code: no first response byte in 60 s ─► the call fails ─► agent retries ×3 ─► gives up
   ✗ a person approves on the desk ─► the outcome reaches a wait nobody holds any more ─► agent never hears
```

| Fact | Source |
|---|---|
| The refusal tells the agent to call the wait tool, then repeat the call | `src/tool_approvals/gate/core/wording.py:31-33`; [check-api.md:98](../reference/check-api.md) |
| Through agentgateway a refusal is a `tools/call` result with `isError: true` | [agentgateway.md:148](../reference/agentgateway.md) |
| A held wait sends nothing until the hold ends | [agentgateway.md:101](../reference/agentgateway.md) |
| The server holds for up to `max_hold` (15 min), then answers `still-waiting` | `src/tool_approvals/wait/core/hold.py:59-82`; `src/tool_approvals/config/sections.py:333`; [wait.md:39-48](../reference/wait.md) |
| Claude Code gives an HTTP or claude.ai-connector MCP request until its **first response byte** the greatest of 60 s, the tool timeout and `MCP_TIMEOUT`; no response or progress for 5 min aborts; a call running 2 min moves to a background task | [code.claude.com/docs/en/mcp](https://code.claude.com/docs/en/mcp) (time limits) |
| Wait Tasks are not read back through agentgateway v1.7.0 by a client that omits `Mcp-Name` | [agentgateway.md:165-168](../reference/agentgateway.md) |

So the 60 s is Claude Code's first-byte limit meeting a silent held call. That the live session used an HTTP or
connector server, and not a Wait Task, is the likely reading: **UNVERIFIED** (the session was not read).
Underneath it is a deeper gap: even a working wait depends on the agent choosing to call it and staying on it.

## 2. Requirements and new terms

| # | Requirement | Source |
|---|---|---|
| R1 | Answers count only from a signed-in approver with a fresh passkey confirmation; no agent reads, answers or changes approvals; the plugin learns only its own held call's answer | Maintainer, 2026-11-12 |
| R2 | Nothing installation-specific in this repository; installation values are configuration | Maintainer, 2026-11-16 |

| New term | Definition | Why needed | Existing term it could be |
|---|---|---|---|
| Harness adapter | Code at the agent's side that adapts one agent harness (Claude Code first) to the wait: notices a held call, holds its wait, wakes the agent | The gateway side has *mappings*; nothing yet adapts the harness | *Mapping* adapts gateways, not harnesses, so a sibling term. Not *channel*: that already means an approver notifier here |
| Wake | The one message the harness adapter puts into the agent's session when its held call's wait ends | Names the "side event" | None here. Claude Code's *channels* are a different mechanism (§3) |
| Waiter route | A gateway route, on a host of its own, whose only target is the wait server, accepting only a token audience of its own | Gives the plugin a credential that can wait and do nothing else | The existing wait route is a target on the agents' route, reached with the agent's full token |

**One domain refinement.** `still-waiting` gains a cause: `hold-ended` (`max_hold` passed or the server is
stopping) or `replaced` (a newer wait on the same ticket ended this one). The server already knows which: a
replacement is `open_wait` ending the earlier wait (`src/tool_approvals/approvals/domain/approval.py:234-244`), a
hold end is `hold.py:59-82`. Today both read alike ([wait.md:48](../reference/wait.md)). Nothing else changes:
Approval, Ticket, Principal, the other outcomes and the Wait Task stay as they are; the plugin's wait **is** an
ordinary wait ([system.md §The wait](system.md#the-wait)).

## 3. How a Claude Code agent is woken

Every candidate in Claude Code's extension model, against what this needs: wake an **idle** agent, in cloud
sessions and the desktop app, under the hood.

| Mechanism | Wakes an idle agent | Cloud session | Desktop app | Under the hood | Cost |
|---|---|---|---|---|---|
| **Hook with `asyncRewake`** (recommended) | **Yes**: exit 2 "wakes Claude immediately even when the session is idle"; stderr reaches Claude as a system reminder ([hooks](https://code.claude.com/docs/en/hooks)) | A plugin added at claude.ai/customize/plugins reaches cloud sessions ([plugins/install](https://code.claude.com/docs/en/plugins/install)); its hooks firing there, and a held hook surviving an idle VM: **UNVERIFIED** | Yes: local sessions read the same settings and plugins ([settings](https://code.claude.com/docs/en/settings)) | Yes: fires on the refused call | One background process per firing; `timeout` still enforced (default 600 s, ceiling **UNVERIFIED**) |
| Wait Task through a claude.ai connector | Yes: in the cloud "Claude usually picks up the result unprompted, even in a session that stopped for inactivity"; task tracking survives VM reclaim ([mcp](https://code.claude.com/docs/en/mcp), [cloud sessions](https://code.claude.com/docs/en/claude-code-on-the-web)) | Connector only: "servers from `.mcp.json` or a plugin get no tasks" ([mcp](https://code.claude.com/docs/en/mcp)) | Yes | **No**: the agent must call the wait, as the refusal tells it | Blocked behind agentgateway v1.7.0 unless the client sends `Mcp-Name` (**UNVERIFIED** for Claude Code) |
| Held wait streaming a first byte and progress | Backgrounded after 2 min, result "as a task notification"; idle wake **UNVERIFIED** ([mcp](https://code.claude.com/docs/en/mcp)) | Same | Same | **No** | Wait server streams; gateway forwarding of streamed bytes **UNVERIFIED** |
| Plugin monitor | Output "reaches Claude as notifications"; idle wake **UNVERIFIED** ([plugins/components](https://code.claude.com/docs/en/plugins/components)) | **UNVERIFIED** | Yes | Yes | No `userConfig` in its command ([plugins-reference](https://code.claude.com/docs/en/plugins-reference)); a hand-off from a hook to learn tickets |
| MCP channel (`claude/channel`) | Yes ([channels](https://code.claude.com/docs/en/channels)) | **UNVERIFIED** | Start-up flag | Partly | `--channels` per session, research preview, allowlisted plugins only |
| Background Bash or Monitor tool | Yes on exit | Capped at 30 min to 2 h ([tools-reference](https://code.claude.com/docs/en/tools-reference)) | No cap | **No**: the agent starts it | The agent must remember to |

**Recommendation: a Claude Code plugin with a `PostToolUseFailure` command hook set to `asyncRewake`**, matched on
every MCP tool (`mcp__.*`: a plugin's hook matcher is fixed in `hooks.json`, while the gateway's name is
configuration), which then keeps only the configured gateway server by the input's `mcp_server.name` and
`mcp_server.source`, since the docs say to "Base trust decisions on `source` rather than on `name` or the
`mcp__<server>__` tool-name prefix" ([hooks](https://code.claude.com/docs/en/hooks)). The refused call is an MCP
error result, which fires the hook with `tool_name`, `tool_input` and `error` ("generally the same text Claude
receives"; "treat the rest of the string as display text, not a stable format": same page). The hook reads the
ticket, holds the wait for it, and exits 2 with the wake text when the outcome arrives.

The owner asked for a plugin under the hood, so the agent-driven rows are not the deliverable. The Wait Task through
a connector is the only documented way to survive a cloud VM being reclaimed, so the tracer runs it beside the hook
in the cloud (§6) rather than assuming either.

## 4. The proposed shape

```
 CLAUDE CODE SESSION (local or cloud)                         │ GATEWAY (any)                  │ TOOL-APPROVALS
 agent ─tools/call (agent's token, agents' route)───────────► │ ─guardrail─► gate ─► pending T │
   ◄── isError: "…ticket T…" ─────────────────────────────── │                                │
   ├─ PostToolUseFailure ─► PLUGIN HOOK (asyncRewake)         │                                │
   │     gateway tool? source? ticket shape? lock T free?     │                                │
   │     approval_wait(T) with the WAITER token ────────────► │ ─waiter route (wait only)─► wait server ─► Approvals
   │     … on still-waiting/hold-ended: wait again on T …     │                                │  (another principal's T = unknown)
   │                                                          │   a person answers on the desk (R1) ─┘
   │     ◄── approved | refused | expired | used | replaced ─ │ ◄───────────────────────────── │
   │     exit 2, stderr = wake text                           │                                │
   ◄── WAKE (system reminder, idle or not) ─┘                 │                                │
 agent repeats the identical call ──────────────────────────► │ ─► gate spends the yes ─► runs once
```

| Part | Does | Never does |
|---|---|---|
| Wait hook (`PostToolUseFailure`, `asyncRewake`) | On a gateway tool's pending refusal, takes a lock for T in `${CLAUDE_PLUGIN_DATA}` (an OS file lock, released when the process ends); if another hook holds it, exits 0 and says nothing; else runs the waiter and wakes the agent | Make, replay or alter a tool call; answer; look up a ticket it did not see refused |
| Words hook (`PreToolUse` on the agent's own `approval_wait`) | While the lock for T is held, turns the call away and hands its `reason` and `work_ref` (from `tool_input`) to the waiter through the lock file plus a signal to the waiter's process (an event, not a poll). The waiter re-opens its wait with them and ignores the `replaced` its own re-open causes; the first words given are kept (`approval.py:159`) | Count as a security control: it only keeps the agent off the 60 s path. Without the plugin, the agent's wait works as today |
| Waiter (harness-neutral client) | One ticket in, one outcome out, through the waiter route. Re-opens on `hold-ended`; on `replaced` it does not re-open (someone else holds the wait) and reports it | Use a timer or poll in place of the outcome |
| Gateway, gate, wait server, Approvals | As today, plus the waiter route and the `still-waiting` cause | — |

**The waiter route.** In agentgateway, `jwtAuth` sits on a route and every target on the route shares it
([agentgateway.md:17-55](../reference/agentgateway.md)), so the agent's token reaches every tool. The waiter route
is a second route on its own listener host with one target, the wait server, configured as the existing wait
target is (`backendAuth`, principal header `set` from the same expression, the client copy removed, `requestTimeout`
above `max_hold`: [agentgateway.md:95-101](../reference/agentgateway.md)), and `jwtAuth` accepting only the waiter
audience. The waiter token carries the agent's principal (`sub`) and that audience, so a copy can only wait on that
principal's own tickets, which the agent may already do. How an installation's identity provider issues such a
token is configuration (**UNVERIFIED** per provider); slice 1 checks its `sub` equals the one the gate attests.

**What tool-approvals adds.** No new endpoint: the wait already pushes one ticket's outcome to its opener
(`hold.py:66-74`, on the first terminal report of Approvals' outcome stream). It adds the plugin and the waiter as one
more adapter, the `still-waiting` cause, the waiter route in the gateway reference pages, and a tested promise about
how the pending refusal carries the ticket (today its wording, `wording.py:32`; a structured field if the tracer shows
the hook can see one).

**Why R1 holds.**

| R1 clause | How it holds |
|---|---|
| Answers only from a signed-in approver with a fresh passkey | Unchanged: answers need a surface bearer and a fresh step-up ([answers-api.md](../reference/answers-api.md), [desk.md](../reference/desk.md)); the plugin has no answer path, and the waiter token reaches no route but the wait |
| No agent reads, answers or changes approvals | The waiter token reaches only the wait tool, as the agent's own principal; the wait server reads the principal from the gateway's header alone ([wait.md:27-37](../reference/wait.md)). Its bytes may sit where the agent's Bash can use them (a cloud network secret is attached to any VM request to its host, [cloud-environments](https://code.claude.com/docs/en/cloud-environments)); used that way it still only waits |
| The plugin learns only its own held call's answer | A wait is bound to its opener; another principal's ticket reads as unknown (`approval.py:238-239`; [wait.md:53-54](../reference/wait.md)). A tool behind the same gateway could fake a refusal; at most the plugin then waits on another of the same principal's tickets, which the agent could already do, and a faked "approved" runs nothing, since the gate checks the repeated call |

**Harness-neutral.** The waiter is the shared answer feed's client. Another agent harness reuses it unchanged and
supplies only its own wake.

```ts
// The waiter: one ticket in, one outcome out. Harness-neutral; the only part a second harness reuses.
type WaiterInput = {
  ticket: string;            // from the refusal the harness saw; checked with is_ticket (kernel/names.py:43)
  waiterRoute: string;       // installation configuration: the waiter route's address
  waitTool: string;          // installation configuration: the wait tool's name on that route
  words?: { reason?: string; work_ref?: string };  // the agent's own words, when it gave any
  // The waiter token is configuration: the agent's principal as sub, the waiter audience only.
};

type WaiterOutcome =
  | { state: "approved" }                       // the yes is waiting to be spent by the identical call
  | { state: "refused"; comment?: string }      // a person said no; their words, quoted
  | { state: "expired" }                        // no answer in time, or the yes was not used in time
  | { state: "used" }                           // the yes was already spent
  | { state: "replaced" }                       // a newer wait on T, not this waiter's, took over
  | { state: "cannot-wait"; reason: string };   // unknown ticket, too many waits, Approvals unreachable
```

## 5. What the agent sees

| Moment | The agent sees |
|---|---|
| The refused call | The gate's refusal as today. The agent may end its turn or go on with other work |
| It calls `approval_wait` anyway | Turned away: "The approvals plugin is already waiting on this ticket and has passed your reason to the approver. It will tell you the answer." |
| **Approved** | Wake: "A person approved your call to «tool» (ticket «T»). Make the same call again now, with exactly the same parameters; it runs once." |
| **Refused** | Wake: "A person refused your call to «tool». Their comment, quoted: «…». Calling again with the same parameters is refused while their answer stands." |
| **Expired** | Wake: "No one answered your call to «tool» in time. Calling it again asks for a new approval." |
| Used, replaced, or the plugin cannot wait | Wake with the wait tool's own words for that state ([wait.md:41-48](../reference/wait.md)); for `replaced`, that another wait on the ticket took over |

«…» marks quoted data: the tool name comes from the hook's input and the comment from the approver, so both are
escaped and the comment capped, because the wake arrives as a system reminder.

The agent always repeats the call itself, so a yes is spent only by a call the agent chose to make, with its own
rights, inside the use window.

## Canonical shape

| | |
|---|---|
| Domain | The plugin opens an ordinary **wait** on a **Ticket** as its **Principal**; `still-waiting` gains a cause. One new part on the agents' side of the [shape](system.md#shape): the harness adapter, beside the gateway mappings |
| Pattern: Ports and Adapters ([Cockburn](https://alistair.cockburn.us/hexagonal-architecture/)) | The waiter is a client of the existing wait port; each harness is an adapter, as each gateway already is |
| Pattern: Asynchronous Request-Reply ([Azure pattern](https://learn.microsoft.com/azure/architecture/patterns/async-request-reply)) | Already the wait's pattern; the plugin only moves who waits from the agent to the harness |
| Pattern: Event notification | The wake is a completion event into the session (Claude Code's [async hook](https://code.claude.com/docs/en/hooks) re-wake), never a poll by the agent |

## Design rules (design choices, not requirements)

1. **Wait-only credential.** The plugin's token reaches the waiter route alone, as the agent's principal.
2. **The agent repeats; the plugin never calls.** The plugin's only output is the wake.
3. **One waiter per ticket per machine, ended only by an outcome.** A second refusal of T finds the lock held and
   stays silent; `hold-ended` re-opens; `replaced` ends the waiter without re-opening, so two waits never chase
   each other.

## 6. Costs, gaps and what happens next

**Costs**

- One background process and one open request per held call, for up to the answer deadline.
- A re-open every `max_hold` (15 min): a long-poll refresh driven by the server's hold timer. The answer itself
  still arrives as a pushed event within the hold; the refresh is what an HTTP hold costs.
- Installation configuration: the waiter route (gateway side) and its address and tool name; the waiter token (a
  sensitive plugin `userConfig` value, which Claude Code stores in "the platform's secure credential store" and
  exports to hooks as `CLAUDE_PLUGIN_OPTION_<KEY>` ([plugins-reference](https://code.claude.com/docs/en/plugins-reference));
  in the cloud a network secret for the waiter host, which "Sessions can reach … even when the environment's
  network access level wouldn't otherwise allow them" ([cloud-environments](https://code.claude.com/docs/en/cloud-environments)));
  a hook `timeout` of at least `answer_deadline` + `use_window` (2 h 15 min in the example configuration).
- The wake is Claude Code-specific; a second harness writes its own.

**Not covered**

- Sessions without the plugin; `-p` runs (async hooks are killed at teardown, [hooks](https://code.claude.com/docs/en/hooks));
  subagent calls (where the wake lands: **UNVERIFIED**); a local session restarted or resumed while a hook holds
  (the hook dies and nothing re-arms the ticket; the agent's own wait still works); cloud threads in a project
  (whether plugin hooks apply there: **UNVERIFIED**, [settings](https://code.claude.com/docs/en/settings)).

**Deferred:** a second harness adapter; `tasks/cancel` (milestone 4). **Not planned:** the plugin replaying a call;
Claude Code channels while they need a start-up flag and an allowlist.

**Tracer bullet, cloud first** (the riskiest seam). One gated test tool behind agentgateway with the waiter route;
the plugin's two hooks running the waiter; the agent ends its turn; approve on the desk after 2 h; the idle agent
wakes and repeats the call, which runs once. On the same cloud surface, the comparator: the same call with the wait
as a Wait Task through a connector. Go or no-go for cloud is decided on this before anything else is built.

| Shown by the tracer | If it fails |
|---|---|
| A claude.ai-added plugin's hooks fire in a cloud session, and an idle VM keeps a 2 h held hook alive and wakes | Ship desktop only (the likely result); cloud by the Wait Task if its comparator works, else not covered |
| A hook `timeout` of hours is accepted | Counts as failing the ask: a wake with `still-waiting` hands the wait back to the agent |
| What the hook's `error` (and any structured content) holds for an MCP `isError` result | The ticket contract is the wording, tested as such |
| The waiter token's `sub` equals the principal the gate attests, on both surfaces | No install: the ticket would read as unknown |

**Slices**

| # | Slice | Done when |
|---|---|---|
| 1 | Tracer: plugin skeleton, the waiter, the waiter route, the `still-waiting` cause, wake on `approved`; cloud go/no-go, then desktop | The idle agent repeats the call and it runs once; each tracer row answered |
| 2 | Every outcome's wake; the lock; the words hook; the ticket contract test; two refusals of one ticket hold one wait | Each row in §5 observed end to end; no re-open loop on `replaced` |
| 3 | Installation as configuration: waiter route, token sources, hook timeout; reference page `docs/reference/claude-code.md` | A fresh install from the docs alone works, with nothing installation-specific in the repository |
| 4 | (Later) a second harness adapter reusing the waiter | Out of this gate |

<sub>History: 2026-11-30 first draft; revised after security and feasibility review (wait-only credential, one
waiter per ticket, the agent's words kept, cloud first).</sub>
