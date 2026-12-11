"""The rules between sections, checked when the file is read, before any secret is resolved.

Each check returns every problem it finds, so a refused file lists them all. A name a check needs from a section
the file leaves out is unknown: a requirement naming a level needs `assurance`, a policy naming a requirement
needs `requirements`.
"""

import importlib.util
import itertools
from collections import Counter
from collections.abc import Iterator
from typing import TYPE_CHECKING, Final

from tool_approvals.config import channel_checks
from tool_approvals.config.patterns import PatternError, compile_pattern, refuse_match_anything
from tool_approvals.config.sections import (
    DEFAULT_PATTERN,
    GATEWAY_ADAPTERS,
    NO_APPROVAL,
    BearerCredential,
    ClientCertCredential,
    Exemption,
    Listener,
    RegexName,
    Rule,
)
from tool_approvals.config.views import exemption_view, name_matcher
from tool_approvals.kernel.methods import CALLER_METHODS, OPERATOR_METHODS, SURFACE_METHODS, Method
from tool_approvals.kernel.names import AssuranceName
from tool_approvals.kernel.requirements import meets_floor

if TYPE_CHECKING:
    from tool_approvals.config.file import ConfigFile

# The lock waits one check can meet in a row, each bounded by approvals.database.lock_timeout: Claim's row lock and
# EVENTS lock, then Request's principal lock and EVENTS lock. All of them must fit in gate.check_budget, so a slow
# lock is refused by Approvals as unavailable (and logged there as a lock wait) well before the gate's budget runs
# out mid-commit.
LOCK_WAITS_PER_CHECK: Final = 4
# The grants each registry entry kind may hold.
_KIND_METHODS: Final = {"caller": CALLER_METHODS, "surface": SURFACE_METHODS, "operator": OPERATOR_METHODS}


def problems(cfg: "ConfigFile") -> list[str]:
    """Every cross-section problem in `cfg`; empty when it may be read."""
    return [
        *_assurance(cfg),
        *_surfaces(cfg),
        *_requirements(cfg),
        *_registry(cfg),
        *_listeners(cfg),
        *_gate(cfg),
        *_approvals(cfg),
        *_answerable(cfg),
        *_lock_waits(cfg),
        *channel_checks.problems(cfg),
    ]


def _repeated(values: list[str]) -> list[str]:
    return sorted(value for value, count in Counter(values).items() if count > 1)


def _assurance(cfg: "ConfigFile") -> Iterator[str]:
    levels = cfg.assurance or ()
    for name in _repeated([level.name for level in levels]):
        yield f"assurance: the level {name!r} is named twice"
    for acr in _repeated([acr for level in levels for acr in level.acr]):
        yield f"assurance: the acr {acr!r} is listed twice"


def _level(cfg: "ConfigFile", where: str, name: str) -> Iterator[str]:
    if cfg.scale().rank(AssuranceName(name)) is None:
        yield f"{where}: unknown assurance level {name!r}"


def _surfaces(cfg: "ConfigFile") -> Iterator[str]:
    surfaces = cfg.surfaces or ()
    for name in _repeated([surface.name for surface in surfaces]):
        yield f"surfaces: the surface {name!r} is named twice"
    for surface in surfaces:
        where = f"surfaces.{surface.name}"
        yield from _level(cfg, f"{where}.cap", surface.cap)
        if surface.kind == "native" and not surface.binds_digest:
            yield f"{where}: a native surface must bind the digest (binds_digest: true)"
    if cfg.floor is not None:
        yield from _level(cfg, "floor.min_assurance", cfg.floor.min_assurance)


def _requirements(cfg: "ConfigFile") -> Iterator[str]:
    scale = cfg.scale()
    surfaces = {surface.name: surface for surface in cfg.surfaces or ()}
    for name, section in (cfg.requirements or {}).items():
        where = f"requirements.{name}"
        if name == NO_APPROVAL:
            yield f"{where}: {NO_APPROVAL!r} is reserved: a policy's `require: {NO_APPROVAL}` asks for no approval"
        yield from _level(cfg, f"{where}.min_assurance", section.min_assurance)
        requirement = section.kernel(name)
        minimum = scale.rank(requirement.min_assurance)
        # An unknown level is reported once, above, not again as below the floor.
        floor = cfg.floor.kernel() if cfg.floor is not None else None
        known_levels = floor is not None and None not in (minimum, scale.rank(floor.min_assurance))
        if floor is not None and known_levels and not meets_floor(requirement, floor, scale):
            yield f"{where}: below the floor (its minimum level or sign-in age is looser than `floor`'s)"
        if not section.approver_groups:
            yield f"{where}.approver_groups: empty, so no one can answer it"
        if not section.allowed_surfaces:
            yield f"{where}.allowed_surfaces: empty, so it can be answered nowhere"
        for surface_name in section.allowed_surfaces:
            surface = surfaces.get(surface_name)
            if surface is None:
                yield f"{where}.allowed_surfaces: unknown surface {surface_name!r}"
                continue
            cap = scale.rank(AssuranceName(surface.cap))
            if minimum is not None and cap is not None and cap < minimum:
                yield (
                    f"{where}: the surface {surface_name!r} it allows caps at {surface.cap!r}, below its minimum "
                    f"{section.min_assurance!r}"
                )


def _registry(cfg: "ConfigFile") -> Iterator[str]:
    entries = cfg.registry or ()
    bearers = [
        (entry.name, c.bearer_sha256) for entry in entries if isinstance(c := entry.credential, BearerCredential)
    ]
    certs = [
        (entry.name, c.client_cert_sha256)
        for entry in entries
        if isinstance(c := entry.credential, ClientCertCredential)
    ]
    for what, named in (("bearer hash", bearers), ("client certificate", certs)):
        for repeated in _repeated([digest.hex() for _, digest in named]):
            names = ", ".join(name for name, digest in named if digest.hex() == repeated)
            yield f"registry: one {what} on two entries ({names})"
    yield from _grants_by_kind(cfg)
    yield from _surface_entries(cfg)
    yield from _client_certificates(cfg)


def _grants_by_kind(cfg: "ConfigFile") -> Iterator[str]:
    """Each entry holds only the grants its kind may: no `caller` reaches an answers or admin method, a `surface`
    only answers, an `operator` only reads the audit report."""
    for entry in cfg.registry or ():
        for grant in entry.grants:
            if grant not in _KIND_METHODS[entry.kind]:
                yield f"registry.{entry.name}: kind {entry.kind} may not be granted {grant}"


def _surface_entries(cfg: "ConfigFile") -> Iterator[str]:
    """Each integrated surface has exactly one registry entry of kind `surface` with its name, and each such entry
    names an integrated surface."""
    integrated = {surface.name for surface in cfg.surfaces or () if surface.kind == "integrated"}
    entries = [entry.name for entry in cfg.registry or () if entry.kind == "surface"]
    for name in _repeated(entries):
        yield f"registry: the name {name!r} is on two entries"
    for name in dict.fromkeys(entries):
        if name not in integrated:
            yield f"registry.{name}: kind surface, but no integrated surface is named {name!r}"
    for name in sorted(integrated - set(entries)):
        yield f"surfaces.{name}: an integrated surface with no registry entry of kind surface"


# The grants a client-certificate credential may carry, and the listeners that serve each (question 10): the calls
# a gateway makes. Calls between this project's own services keep their bearers.
_CERTIFICATE_LISTENERS: Final = {
    Method.CHECK: (
        "gate.check_api.grpc",
        "gate.check_api.json",
        *(f"gate.{name}.listener" for name in GATEWAY_ADAPTERS),
    ),
    Method.WAIT_CALL: ("wait.listeners.mcp",),
}


def _client_certificates(cfg: "ConfigFile") -> Iterator[str]:
    """A client-certificate entry is granted only what a gateway calls, and some listener serving one of its grants
    asks for client certificates. Such a listener asks every caller for one, bearer callers too (question 9)."""
    asking = {where for where, listener in _bearer_listeners(cfg) if listener.tls and listener.tls.client_ca}
    for entry in cfg.registry or ():
        if not isinstance(entry.credential, ClientCertCredential):
            continue
        where = f"registry.{entry.name}"
        if not set(entry.grants) <= set(_CERTIFICATE_LISTENERS):
            yield f"{where}: a client-certificate credential is accepted only for check and wait.call"
            continue  # reported once: no listener serves the grants it may not carry
        serving = {listener for grant in entry.grants for listener in _CERTIFICATE_LISTENERS[grant]}
        if not serving & asking:
            yield (
                f"{where}: a client-certificate credential, but no listener serving its grants asks for client "
                "certificates (tls.client_ca)"
            )


def _bearer_listeners(cfg: "ConfigFile") -> Iterator[tuple[str, Listener]]:
    """Every listener whose callers authenticate with a registry bearer."""
    if cfg.gate is not None:
        if cfg.gate.check_api is not None:
            if cfg.gate.check_api.grpc is not None:
                yield "gate.check_api.grpc", cfg.gate.check_api.grpc
            if cfg.gate.check_api.json_ is not None:
                yield "gate.check_api.json", cfg.gate.check_api.json_
        for name, adapter in cfg.gate.adapters():
            yield f"gate.{name}.listener", adapter.listener
    if cfg.wait is not None:
        yield "wait.listeners.mcp", cfg.wait.listeners.mcp
    if cfg.approvals is not None:
        listeners = cfg.approvals.listeners
        yield "approvals.listeners.requests", listeners.requests
        if listeners.answers_grpc is not None:
            yield "approvals.listeners.answers_grpc", listeners.answers_grpc
        if listeners.answers_json is not None:
            yield "approvals.listeners.answers_json", listeners.answers_json
        if listeners.admin is not None:
            yield "approvals.listeners.admin", listeners.admin


def _listeners(cfg: "ConfigFile") -> Iterator[str]:
    for where, listener in _bearer_listeners(cfg):
        if listener.tls is None:
            yield f"{where}: carries registry bearers, so it needs tls"


def _gate(cfg: "ConfigFile") -> Iterator[str]:
    gate = cfg.gate
    if gate is None:
        return
    for name, adapter in gate.adapters():
        if not gate.check_budget < adapter.hook_timeout:
            yield f"gate.check_budget: not below gate.{name}.hook_timeout"
        if adapter.needs is not None and not _installed(adapter.needs.module):
            extra = adapter.needs.name
            yield f"gate.{name}: needs the {extra} extra, which is not installed (tool-approvals[{extra}])"
    known = set(cfg.requirements or {})
    named = [(f"gate.policy.rules[{index}].require", rule.require) for index, rule in enumerate(gate.policy.rules)]
    for where, name in [*named, ("gate.policy.default", gate.policy.default)]:
        if name != NO_APPROVAL and name not in known:
            yield f"{where}: unknown requirement {name!r}"
    yield from _rule_attributes(cfg)
    yield from _exemptions(cfg)


def _installed(module: str) -> bool:
    """Whether `module` can be imported (its parent packages are imported to find it)."""
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):  # a parent missing, or blocked in sys.modules
        return False


def _rule_attributes(cfg: "ConfigFile") -> Iterator[str]:
    """Every attribute a policy rule reads is supplied by every enabled gateway adapter, and by at least one enabled
    mapping (the Check API's caller sends its own)."""
    gate = cfg.gate
    if gate is None:
        return
    mapped = {name: set(adapter.attributes) for name, adapter in gate.adapters()}
    for index, rule in enumerate(gate.policy.rules):
        for name in rule.attributes:
            where = f"gate.policy.rules[{index}].attributes.{name}"
            for mapping, names in mapped.items():
                if name not in names:
                    yield f"{where}: not mapped by gate.{mapping}.attributes"
            if gate.check_api is None and not any(name in names for names in mapped.values()):
                yield f"{where}: no enabled mapping supplies it"


# The keys an exempting rule must name as a list or a regex, never a glob.
_EXEMPTING_KEYS: Final = ("server", "tool")
# Why an exempting rule names no principal: an exemption is a property of the tool and its arguments alone.
_NO_PRINCIPAL: Final = (
    "an exempting rule names no principal: it applies to every agent, and who may call the tool is the gateway's "
    "authorization"
)


def _exemptions(cfg: "ConfigFile") -> Iterator[str]:
    """Each rule with `no_approval_when` can take effect and says exactly what it exempts: it requires approval, its
    server is not the wait route (decided before policy), it gives no `principal` in any form (it applies to every
    agent), it names server and tool as a list or a regex that clears the match-anything floor, no earlier rule
    provably decides every call it names, and its whitelists are distinct, each argument regex clearing the floor
    too."""
    gate = cfg.gate
    if gate is None:
        return
    rules = gate.policy.rules
    for index, rule in enumerate(rules):
        if rule.no_approval_when is None:
            continue
        where = f"gate.policy.rules[{index}]"
        if rule.require == NO_APPROVAL:
            yield f"{where}.no_approval_when: an exemption needs a rule that requires approval"
        if cfg.wait_route is not None and name_matcher(rule.server).matches(cfg.wait_route.server):
            yield f"{where}.no_approval_when: the rule's server matches the wait route, which is decided before policy"
        if "principal" in rule.model_fields_set:
            yield f"{where}.principal: {_NO_PRINCIPAL}"
        for key in _EXEMPTING_KEYS:
            match getattr(rule, key):
                case str():
                    yield f"{where}.{key}: an exempting rule names this as a list or a regex, not a glob"
                case RegexName(regex=source):
                    yield from _floor(f"{where}.{key}.regex", source)
        yield from _shadowed(where, rules[:index], rule)
        yield from _whitelists(where, rule.no_approval_when)


def _floor(where: str, source: str) -> Iterator[str]:
    try:
        refuse_match_anything(compile_pattern(source))
    except PatternError as refused:
        yield f"{where}: {refused.problem}"


def _shadowed(where: str, earlier: tuple[Rule, ...], rule: Rule) -> Iterator[str]:
    """When the rule names its server and tool as lists, and every listed pair is matched by an earlier rule with no
    attributes whose principal is the glob `*` (written or left out), first match wins there for every agent and the
    exemptions never apply. A regex, an earlier rule with attributes, or an earlier rule naming principals is not
    judged."""
    lists = [getattr(rule, key) for key in _EXEMPTING_KEYS]
    if not all(isinstance(names, tuple) for names in lists):
        return
    deciders = [
        (name_matcher(other.server), name_matcher(other.tool), index)
        for index, other in enumerate(earlier)
        if not other.attributes and other.principal == DEFAULT_PATTERN
    ]
    deciding: set[int] = set()
    for server, tool in itertools.product(*lists):
        first = next((index for s, t, index in deciders if s.matches(server) and t.matches(tool)), None)
        if first is None:
            return
        deciding.add(first)
    named = ", ".join(f"rules[{index}]" for index in sorted(deciding))
    verb = "decides" if len(deciding) == 1 else "decide"
    yield f"{where}.no_approval_when: {named} {verb} every call this rule names, so its exemptions never apply"


def _whitelists(where: str, exemptions: tuple[Exemption, ...]) -> Iterator[str]:
    seen: list[object] = []
    for index, exemption in enumerate(exemptions):
        at = f"{where}.no_approval_when[{index}]"
        for name, argument in exemption.arguments.items():
            if argument.regex is not None:
                yield from _floor(f"{at}.arguments.{name}.regex", argument.regex)
        whitelist = _same_meaning(exemption)
        if whitelist in seen:
            yield f"{at}: the same whitelist as no_approval_when[{seen.index(whitelist)}]"
        seen.append(whitelist)


def _same_meaning(exemption: Exemption) -> object:
    """What a whitelist accepts, independent of the order its arguments and values are written in."""
    return {
        name: (frozenset(spec.values), spec.pattern, spec.optional)
        for name, spec in exemption_view(exemption).whitelist.arguments.items()
    }


def _approvals(cfg: "ConfigFile") -> Iterator[str]:
    approvals = cfg.approvals
    if approvals is None:
        return
    kinds = {surface.name: surface.kind for surface in cfg.surfaces or ()}
    desk = approvals.desk.surface
    if desk not in kinds:
        yield f"approvals.desk.surface: unknown surface {desk!r}"
    elif kinds[desk] != "native":
        yield f"approvals.desk.surface: {desk!r} is not a native surface"
    # A Wait Task lives (its ttl) until the answer deadline plus the use window: retention keeps the Approval that
    # long at least, so a task is never told its wait is unknown while it may still be followed.
    lifetimes = [section.answer_deadline + section.use_window for section in (cfg.requirements or {}).values()]
    if lifetimes and approvals.retention < max(lifetimes):
        yield "approvals.retention: below the longest answer_deadline + use_window of a requirement"


def _lock_waits(cfg: "ConfigFile") -> Iterator[str]:
    """approvals.database.lock_timeout well below gate.check_budget, when the file configures both."""
    if cfg.gate is None or cfg.approvals is None:
        return
    if cfg.approvals.database.lock_timeout * LOCK_WAITS_PER_CHECK > cfg.gate.check_budget:
        yield (
            f"approvals.database.lock_timeout: more than 1/{LOCK_WAITS_PER_CHECK} of gate.check_budget "
            f"({LOCK_WAITS_PER_CHECK} lock waits in a row must fit in one check)"
        )


def _answerable(cfg: "ConfigFile") -> Iterator[str]:
    """Every requirement's approver groups read from the claim the desk's IdP sends."""
    approvals = cfg.approvals
    if approvals is None:
        return
    claim = approvals.idp.groups_claim
    for name, section in (cfg.requirements or {}).items():
        where = f"requirements.{name}"
        for index, group in enumerate(section.approver_groups):
            if group.claim != claim:
                yield (
                    f"{where}.approver_groups[{index}].claim: {group.claim!r}, but approvals.idp.groups_claim is "
                    f"{claim!r}, so no sign-in can carry it"
                )
