"""Operator patterns: RE2 regular expressions matched in full, and the checks one must pass to load.

The one module that imports RE2 (the `google-re2` binding, module `re2`). RE2 runs in time linear in its input with
no backtracking, so a pattern an operator writes cannot be made to run for ever by the strings an agent chooses;
Python's `re` backtracks. Patterns are `str`, so RE2 reads them and every value as UTF-8 (never Latin-1). Every
pattern matches the whole value (`fullmatch`, RE2's ANCHOR_BOTH), never a pattern wrapped as `^...$`, and `.` excludes
a newline unless the pattern says `(?s)`.

A pattern that sets the `i` flag is refused: RE2's `(?i)` uses Unicode simple case folding (`(?i)k` matches U+212A,
the Kelvin sign), where an exemption promises no case folding. On an exempting rule a pattern must also clear the
match-anything floor (`refuse_match_anything`).
"""

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

import re2

_PRINTABLE_ASCII: Final = "".join(chr(code) for code in range(0x20, 0x7F))

# The fixed probes of the match-anything floor: newline-free printable ASCII. `.` already excludes a newline, so a
# newline probe is what would let `.+` through.
MATCH_ANYTHING_PROBES: Final[tuple[str, ...]] = (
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
    _PRINTABLE_ASCII,
)

# A flag group, `(?flags)` or `(?flags:...)`: the flags it sets, then after `-` the ones it clears.
_FLAG_GROUP: Final = re.compile(r"\(\?([imsU]*)(?:-[imsU]*)?[:)]")


class PatternProblem(StrEnum):
    NOT_RE2 = "does not compile under RE2"
    CASE_FOLD = "sets the i flag"
    MATCH_ANYTHING = "matches anything"


class PatternError(ValueError):
    """A pattern is refused; its text is the problem's."""

    problem: PatternProblem

    def __init__(self, problem: PatternProblem) -> None:
        self.problem = problem
        super().__init__(problem.value)


def _options() -> re2.Options:
    options = re2.Options()
    options.log_errors = False  # a refused pattern is reported as a configuration problem, not logged by RE2
    return options


@dataclass(frozen=True, slots=True)
class FullMatch:
    """A compiled RE2 pattern matched against a whole value. Constructing one compiles `source` and refuses one
    RE2 cannot compile or that sets the `i` flag (PatternError), so no FullMatch holds such a pattern."""

    source: str
    _regex: re2._Regexp = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        try:
            regex = re2.compile(self.source, _options())
        except re2.error:
            raise PatternError(PatternProblem.NOT_RE2) from None
        if _sets_case_fold(self.source):
            raise PatternError(PatternProblem.CASE_FOLD)
        object.__setattr__(self, "_regex", regex)

    def matches(self, value: str) -> bool:
        """Whether the pattern matches the whole of `value`."""
        return self._regex.fullmatch(value) is not None


def compile_pattern(source: str) -> FullMatch:
    """The compiled pattern; raises PatternError(NOT_RE2 | CASE_FOLD)."""
    return FullMatch(source)


def refuse_match_anything(pattern: FullMatch) -> None:
    """Raises PatternError(MATCH_ANYTHING) when the pattern matches the empty string, or every probe in
    MATCH_ANYTHING_PROBES. A floor, not a judge: a broad pattern such as `[a-z0-9]{1,1000}` clears it."""
    if pattern.matches("") or all(pattern.matches(probe) for probe in MATCH_ANYTHING_PROBES):
        raise PatternError(PatternProblem.MATCH_ANYTHING)


def _sets_case_fold(source: str) -> bool:
    """Whether a pattern RE2 compiled has a flag group setting `i`, outside escapes, `\\Q...\\E` literals and
    character classes, where `(?i)` is literal text."""
    index, length = 0, len(source)
    while index < length:
        char = source[index]
        if char == "\\":
            if source.startswith("\\Q", index):
                end = source.find("\\E", index + 2)
                index = length if end < 0 else end + 2
            else:
                index += 2
        elif char == "[":
            index = _class_end(source, index)
        elif (flags := _FLAG_GROUP.match(source, index)) is not None:
            if "i" in flags[1]:
                return True
            index = flags.end()
        else:
            index += 1
    return False


def _class_end(source: str, start: int) -> int:
    """The index after the character class opening at `start`, read item by item as RE2's parser reads it: a `]`
    first (or after `^`) is literal; a POSIX class `[:name:]` is an item only where an item starts; any other item is
    one character (an escape whole), or a range `lo-hi` where a `-` not followed by `]` takes the next character as
    `hi`, even a `[` (so `[0-[:alpha:]` is the range `0-[`, then literal text, then the closing `]`)."""
    index, length = start + 1, len(source)
    if source.startswith("^", index):
        index += 1
    first = True
    while index < length and (source[index] != "]" or first):
        first = False
        if source.startswith("[:", index) and (close := source.find(":]", index + 2)) >= 0:
            index = close + 2
            continue
        index = _class_character_end(source, index)
        if index + 1 < length and source[index] == "-" and source[index + 1] != "]":
            index = _class_character_end(source, index + 1)
    return index + 1 if index < length else index


def _class_character_end(source: str, index: int) -> int:
    """The index after the one class character at `index`: a plain character, or an escape whole (`\\x41`,
    `\\x{...}`, `\\p{...}`, `\\pN`, an octal `\\0..` of up to three digits)."""
    if source[index] != "\\" or index + 1 >= len(source):
        return index + 1
    kind = source[index + 1]
    if kind in "xpP" and source.startswith("{", index + 2):
        close = source.find("}", index + 3)
        return len(source) if close < 0 else close + 1
    if kind == "x":
        return index + 4
    if kind in "pP":
        return index + 3
    if kind in "01234567":
        end = index + 2
        while end < min(index + 4, len(source)) and source[end] in "01234567":
            end += 1
        return end
    return index + 2
