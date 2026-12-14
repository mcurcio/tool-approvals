"""Operator patterns: RE2 only, matched in full, no case folding, and the match-anything floor on exempting rules."""

import pytest
import re2

from tool_approvals.config.patterns import (
    MATCH_ANYTHING_PROBES,
    PatternError,
    PatternProblem,
    compile_pattern,
    refuse_match_anything,
)


def test_the_binding_is_re2_itself_never_a_fallback_to_pythons_re() -> None:
    # A backreference is Python `re` syntax RE2 refuses: a binding that silently fell back to `re` would compile it.
    with pytest.raises(re2.error):
        re2.compile(r"(a)\1")


@pytest.mark.parametrize("source", [r"(a)\1", "(?=a)", "(?<=a)b", "a{1001}", "(", "[z-a]"])
def test_a_pattern_re2_cannot_compile_is_refused(source: str) -> None:
    with pytest.raises(PatternError) as refused:
        compile_pattern(source)
    assert refused.value.problem is PatternProblem.NOT_RE2
    assert str(refused.value) == "does not compile under RE2"


@pytest.mark.parametrize(
    "source",
    [
        "(?i)k",
        "(?i:k)",
        "a(?si)b",
        "(?im-s)x",
        "(?:a|(?i)b)",
        # A `-` takes the next character as a range's end, even a `[`: `0-[` is a range, `:alpha:` literal text,
        # and the first `]` closes the class, so the `(?i)` after it is a flag group.
        "[0-[:alpha:]-(?i)staging",
        "[:-[:alpha:](?i)k",
        "[--[:alpha:](?i)k",
        r"[\x30-[:alpha:](?i)k",
        r"[\x{30}-[:alpha:](?i)k",
        r"[\060-[:alpha:](?i)k",
    ],
)
def test_a_pattern_setting_the_i_flag_is_refused(source: str) -> None:
    with pytest.raises(PatternError) as refused:
        compile_pattern(source)
    assert refused.value.problem is PatternProblem.CASE_FOLD


@pytest.mark.parametrize(
    "source",
    [
        "(?-i)k",
        "(?s-i:k)",
        r"\(?i\)",
        "[(?i)]+",
        r"\Q(?i)\E",
        "[[:alpha:](?i)]",
        "(?P<i>x)",
        "[](?i)]",  # a leading `]` is a literal: the class runs on to the second one
        "[^](?i)]",
        r"[\](?i)]",  # an escaped `]` does not end the class
        r"\Q(?i)",  # an unterminated \Q quotes to the end
        "[[:alpha:]-[:digit:](?i)]",  # a POSIX class where an item starts, then `-` and another one
        "[a-z[:alpha:](?i)]",
        "[[:alpha:]-(?i)]",
    ],
)
def test_i_as_literal_text_or_cleared_is_not_case_folding(source: str) -> None:
    compile_pattern(source)


def test_a_pattern_matches_the_whole_value_as_utf8_text() -> None:
    pattern = compile_pattern("[a-z][a-z0-9-]{0,62}")
    assert pattern.matches("web-1")
    assert not pattern.matches("web-1 ")
    assert not pattern.matches("Web-1")
    assert not pattern.matches("web\n")
    assert not compile_pattern("a|b").matches("ab")  # anchored as a whole, not `^a|b$`
    assert compile_pattern("é").matches("é")
    assert not compile_pattern(".").matches("\n")  # `.` excludes newline unless (?s)
    assert compile_pattern("(?s).").matches("\n")


@pytest.mark.parametrize(
    "source",
    [".*", ".+", "(?s).+", r"[\s\S]+", r"[^\n]+", "[ -~]+", r"\S*|\s*", "[a-z]*", ".{1,95}", "x?"],
)
def test_the_floor_refuses_a_pattern_that_matches_anything(source: str) -> None:
    with pytest.raises(PatternError) as refused:
        refuse_match_anything(compile_pattern(source))
    assert refused.value.problem is PatternProblem.MATCH_ANYTHING
    assert str(refused.value) == "matches anything"


@pytest.mark.parametrize("source", ["[a-z][a-z0-9-]{0,62}", ".{1,94}", "[a-z0-9]{1,1000}", "dry-run|plan"])
def test_the_floor_is_a_floor_not_a_judge(source: str) -> None:
    refuse_match_anything(compile_pattern(source))


def test_the_probes_are_the_designed_set() -> None:
    printable = "".join(chr(code) for code in range(0x20, 0x7F))
    assert len(printable) == 95
    assert (
        "a",
        "Z",
        "0",
        "-",
        " ",
        "prod; rm -rf /",
        "../../etc/passwd",
        "$(id)",
        "`id`",
        "a|b&c>d<e",
        "'\"\\",
        printable,
    ) == MATCH_ANYTHING_PROBES
    assert all("\n" not in probe and probe.isprintable() for probe in MATCH_ANYTHING_PROBES)
