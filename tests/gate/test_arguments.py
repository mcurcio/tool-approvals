"""`fits`: a call's arguments fit a whitelist only when every key is named, every required one is present, and
every value is accepted exactly."""

import pytest

from tests.gate.harness import DEPLOY_EXEMPTIONS
from tool_approvals.config.sections import Exemption
from tool_approvals.config.views import exemption_view
from tool_approvals.gate.policy.arguments import fits

LISTED, EMPTY = DEPLOY_EXEMPTIONS


@pytest.mark.parametrize(
    "arguments",
    [
        {"mode": "dry-run"},
        {"mode": "plan"},
        {"mode": "plan", "target": "web-1"},
        {"mode": "plan", "verbose": False},
        {"mode": "dry-run", "target": "a", "verbose": True},
    ],
)
def test_arguments_that_fit(arguments: dict[str, object]) -> None:
    assert fits(LISTED, arguments)


@pytest.mark.parametrize(
    "arguments",
    [
        {},  # mode is required
        {"target": "web"},
        {"mode": "Dry-Run"},  # no case folding
        {"mode": "dry-run "},  # no trimming
        {"mode": "dry-*"},  # no glob
        {"mode": ["dry-run"]},
        {"mode": None},
        {"mode": "dry-run", "force": True},  # an argument the whitelist does not name
        {"mode": "dry-run", "MODE": "x"},
        {"mode": "dry-run", "\u017fode": "x"},
        {"mode": "plan", "target": "Web 1"},
        {"mode": "plan", "target": "web\n"},
        {"mode": "plan", "target": 7},  # a regex accepts only a string
        {"mode": "plan", "target": ["web"]},
        {"mode": "plan", "verbose": 1},  # 1 is not true
        {"mode": "plan", "verbose": "true"},
        {"mode": "plan", "verbose": 1.0},
    ],
)
def test_arguments_that_do_not_fit(arguments: dict[str, object]) -> None:
    assert not fits(LISTED, arguments)


@pytest.mark.parametrize(
    ("pattern", "value", "text"),
    [("[0-9]+", 7, "7"), ("true|false", True, "true"), ("null", None, "null"), ("1[.]5", 1.5, "1.5")],
    ids=["a number", "a boolean", "null", "a float"],
)
def test_a_regex_refuses_a_value_that_is_not_a_string_even_where_its_text_would_match(
    pattern: str, value: object, text: str
) -> None:
    exemption = exemption_view(Exemption.model_validate({"arguments": {"n": {"regex": pattern}}}))
    assert fits(exemption, {"n": text})
    assert not fits(exemption, {"n": value})


def test_the_empty_whitelist_fits_only_no_arguments() -> None:
    assert fits(EMPTY, {})
    assert not fits(EMPTY, {"mode": "plan"})


def test_integers_compare_by_kind_and_value() -> None:
    exemption = exemption_view(Exemption.model_validate({"arguments": {"n": {"values": [1, "2"]}}}))
    assert fits(exemption, {"n": 1})
    assert not fits(exemption, {"n": True})
    assert not fits(exemption, {"n": 1.0})
    assert not fits(exemption, {"n": 2})
    assert fits(exemption, {"n": "2"})
