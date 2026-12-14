"""The rules-file policy: the configured rules, first match wins."""

from typing import Final

from tool_approvals.config.views import RulesView, RuleView
from tool_approvals.gate.core.ports import NoApproval, Policy, PolicyInput, PolicyVerdict, Require
from tool_approvals.gate.policy.arguments import fits
from tool_approvals.kernel.names import RequirementName


class RulesFilePolicy(Policy):
    def __init__(self, rules: RulesView) -> None:
        self._rules: Final = rules

    async def decide(self, call: PolicyInput) -> PolicyVerdict:
        """The first matching rule decides; none matching, the default does. A rule matches when its server and tool
        matchers both match (`NameMatcher`: a glob by fnmatchcase, exact names, or a full RE2 match): rules target
        tools, never agents. A rule's `require: none` is NoApproval; a requiring rule is NoApproval when the call
        carries no other params, which a whitelist has no way to name, and its arguments fit any of the rule's
        exemptions (`gate.policy.arguments.fits`), else Require carrying its whitelists, so the agent can be told the
        exempt forms."""
        for rule in self._rules.rules:
            if _route_matches(rule, call):
                return _rule_verdict(rule, call)
        return _verdict(self._rules.default)


def _route_matches(rule: RuleView, call: PolicyInput) -> bool:
    return rule.server.matches(call.server) and rule.tool.matches(call.tool)


def _rule_verdict(rule: RuleView, call: PolicyInput) -> PolicyVerdict:
    exempt = not call.other_params and any(fits(exemption, call.arguments) for exemption in rule.exemptions)
    if rule.require is None or exempt:
        return NoApproval()
    return Require(rule.require, tuple(exemption.whitelist for exemption in rule.exemptions))


def _verdict(requirement: RequirementName | None) -> PolicyVerdict:
    return NoApproval() if requirement is None else Require(requirement)
