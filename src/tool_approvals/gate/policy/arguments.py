"""Whether a call's arguments fit an exempting rule's whitelist: the one home of the matching rule.

A call fits a whitelist if, and only if, every key of its `arguments` is named in it (exact code points), every
named argument not marked optional is present, and every present value is accepted by its argument: a listed value
of the same JSON type and value (`kernel.whitelists.Value`), or a string its pattern matches in full. `null`,
floats, arrays and objects are never accepted. A missing `arguments` reaches here as an empty mapping.
"""

from collections.abc import Mapping

from tool_approvals.config.views import ExemptionView
from tool_approvals.kernel.whitelists import value_of


def fits(exemption: ExemptionView, arguments: Mapping[str, object]) -> bool:
    """Whether `arguments` (the call's parsed arguments) fit the exemption's whitelist exactly."""
    specs = exemption.whitelist.arguments
    if any(name not in specs for name in arguments):
        return False
    for name, spec in specs.items():
        if name not in arguments:
            if not spec.optional:
                return False
            continue
        value = arguments[name]
        pattern = exemption.patterns.get(name)
        if pattern is not None:
            if not (isinstance(value, str) and pattern.matches(value)):
                return False
        elif value_of(value) not in spec.values:
            return False
    return True
