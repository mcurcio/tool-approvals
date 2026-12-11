"""The rules-file policy: the configured rules, first match wins."""

from collections.abc import Mapping
from fnmatch import fnmatchcase
from typing import Final

from tool_approvals.config.views import RulesView, RuleView
from tool_approvals.gate.core.ports import NoApproval, Policy, PolicyInput, PolicyVerdict, Require
from tool_approvals.gate.policy.arguments import fits
from tool_approvals.kernel.names import RequirementName


class MissingAttribute(LookupError):
    """A rule whose principal, server and tool match names a gateway attribute the call does not carry: the policy
    cannot tell whether the rule matches, so it decides nothing and the call is refused (Unavailable)."""


class RulesFilePolicy(Policy):
    def __init__(self, rules: RulesView) -> None:
        self._rules: Final = rules

    async def decide(self, call: PolicyInput) -> PolicyVerdict:
        """The first matching rule decides; none matching, the default does. A rule is considered only once its
        principal, server and tool matchers all match (`NameMatcher`: a glob by fnmatchcase, exact names, or a
        full RE2 match); then it matches when each of its attribute patterns matches the call's attribute of that
        name (fnmatchcase). An attribute a considered rule names and the call lacks raises MissingAttribute. A
        rule's `require: none` is NoApproval; a requiring rule is NoApproval when the call's arguments fit any of
        its exemptions (`gate.policy.arguments.fits`), else Require carrying its whitelists, so the agent can be
        told the exempt forms."""
        for rule in self._rules.rules:
            if _route_matches(rule, call) and _attributes_match(rule.attributes, call.attributes):
                return _rule_verdict(rule, call.arguments)
        return _verdict(self._rules.default)


def _route_matches(rule: RuleView, call: PolicyInput) -> bool:
    return rule.principal.matches(call.principal) and rule.server.matches(call.server) and rule.tool.matches(call.tool)


def _rule_verdict(rule: RuleView, arguments: Mapping[str, object]) -> PolicyVerdict:
    if rule.require is None or any(fits(exemption, arguments) for exemption in rule.exemptions):
        return NoApproval()
    return Require(rule.require, tuple(exemption.whitelist for exemption in rule.exemptions))


def _attributes_match(patterns: Mapping[str, str], attributes: Mapping[str, str]) -> bool:
    for name, pattern in patterns.items():
        value = attributes.get(name)
        if value is None:
            raise MissingAttribute(name)
        if not fnmatchcase(value, pattern):
            return False
    return True


def _verdict(requirement: RequirementName | None) -> PolicyVerdict:
    return NoApproval() if requirement is None else Require(requirement)
