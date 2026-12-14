"""The rules-file policy: first match wins; a rule targets tools, never agents: it matches on server and tool alone,
each a glob matched case-sensitively, a list of exact names or a full RE2 match."""

import os
from collections.abc import Mapping
from types import MappingProxyType

import pytest

from tests.gate.harness import DEPLOY_EXEMPTIONS, DEPLOY_WHITELISTS, names, rule
from tool_approvals.config.patterns import compile_pattern
from tool_approvals.config.views import NameMatcher, RulesView
from tool_approvals.gate.core.ports import NoApproval, PolicyInput, PolicyVerdict, Require
from tool_approvals.gate.policy.rules_file import RulesFilePolicy
from tool_approvals.kernel.names import RequirementName, ServerName, ToolName

STRICT = RequirementName("strict")
LIGHT = RequirementName("light")
RULES = RulesView(
    rules=(
        rule("files", "read_*", None),
        rule("files", "delete_*", STRICT),
        rule("m?il", "*", LIGHT),
    ),
    default=STRICT,
)


def _input(
    server: str, tool: str, arguments: Mapping[str, object] | None = None, other: Mapping[str, object] | None = None
) -> PolicyInput:
    return PolicyInput(
        ServerName(server),
        ToolName(tool),
        MappingProxyType(dict(arguments or {})),
        MappingProxyType(dict(other or {})),
    )


@pytest.mark.parametrize(
    ("server", "tool", "verdict"),
    [
        ("files", "read_file", NoApproval()),
        ("files", "delete_file", Require(STRICT)),
        ("mail", "send", Require(LIGHT)),
        ("mail", "read_inbox", Require(LIGHT)),  # the first rule needs both fields
        ("files", "send", Require(STRICT)),  # no rule: the default
        ("Files", "read_file", Require(STRICT)),  # case-sensitive
        ("files", "READ_file", Require(STRICT)),
    ],
)
async def test_first_matching_rule_decides(server: str, tool: str, verdict: PolicyVerdict) -> None:
    assert await RulesFilePolicy(RULES).decide(_input(server, tool)) == verdict


async def test_glob_matching_stays_case_sensitive_where_the_platform_folds_case(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # On Windows os.path.normcase lowercases, so a platform-dependent fnmatch would match "READ_file" to "read_*".
    monkeypatch.setattr(os.path, "normcase", str.lower)
    assert await RulesFilePolicy(RULES).decide(_input("files", "READ_file")) == Require(STRICT)


async def test_a_default_of_none_needs_no_approval() -> None:
    policy = RulesFilePolicy(RulesView(rules=(), default=None))
    assert await policy.decide(_input("any", "tool")) == NoApproval()


# ---- name matchers and argument exemptions ----

DEPLOY_RULES = RulesView(
    rules=(rule(names("builds"), names("deploy"), LIGHT, exemptions=DEPLOY_EXEMPTIONS),),
    default=STRICT,
)


def _call(tool: str, arguments: Mapping[str, object]) -> PolicyInput:
    return _input("builds", tool, arguments)


@pytest.mark.parametrize("arguments", [{"mode": "dry-run"}, {"mode": "plan", "target": "web-1"}, {}])
async def test_a_call_fitting_a_whitelist_runs_without_approval(arguments: Mapping[str, object]) -> None:
    assert await RulesFilePolicy(DEPLOY_RULES).decide(_call("deploy", arguments)) == NoApproval()


@pytest.mark.parametrize("value", [{}, None, "s"])
async def test_a_call_carrying_another_params_field_fits_no_whitelist(value: object) -> None:
    call = _input("builds", "deploy", {"mode": "dry-run"}, {"task": value})
    assert await RulesFilePolicy(DEPLOY_RULES).decide(call) == Require(LIGHT, DEPLOY_WHITELISTS)


async def test_a_rule_requiring_nothing_lets_a_call_with_another_params_field_run() -> None:
    assert await RulesFilePolicy(RULES).decide(_input("files", "read_file", None, {"task": {}})) == NoApproval()


async def test_a_call_fitting_no_whitelist_requires_approval_and_carries_the_whitelists() -> None:
    verdict = await RulesFilePolicy(DEPLOY_RULES).decide(_call("deploy", {"mode": "apply"}))
    assert verdict == Require(LIGHT, DEPLOY_WHITELISTS)


@pytest.mark.parametrize(
    "tool", ["deploy2", "Deploy", "deplo*"], ids=["tool outside the list", "a name in another case", "a glob is a name"]
)
async def test_a_rule_naming_tool_lists_matches_only_those_exact_names(tool: str) -> None:
    assert await RulesFilePolicy(DEPLOY_RULES).decide(_call(tool, {"mode": "dry-run"})) == Require(STRICT)


async def test_a_listed_name_holding_glob_characters_matches_only_itself() -> None:
    listed = NameMatcher(None, frozenset({"ci-*", "build?", "[ab]"}), None)
    policy = RulesFilePolicy(RulesView(rules=(rule(listed, "*", None),), default=STRICT))
    for server in ("ci-*", "build?", "[ab]"):
        assert await policy.decide(_input(server, "x")) == NoApproval()
    for server in ("ci-runner", "build1", "a"):
        assert await policy.decide(_input(server, "x")) == Require(STRICT)


async def test_a_regex_name_matcher_matches_in_full() -> None:
    rules = RulesView(rules=(rule("*", NameMatcher(None, None, compile_pattern("ci-[0-9]+")), None),), default=STRICT)
    policy = RulesFilePolicy(rules)
    assert await policy.decide(_input("files", "ci-12")) == NoApproval()
    assert await policy.decide(_input("files", "ci-12x")) == Require(STRICT)
    assert await policy.decide(_input("files", "xci-12")) == Require(STRICT)


async def test_the_default_carries_no_whitelists() -> None:
    verdict = await RulesFilePolicy(DEPLOY_RULES).decide(_call("build", {}))
    assert verdict == Require(STRICT)
    assert isinstance(verdict, Require)
    assert verdict.exemptions == ()
