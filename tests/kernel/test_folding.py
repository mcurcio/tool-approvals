"""kernel.folding: the key fold (NFKC, casefold, NFKC again, format characters removed) and the lookalike fold
(the key fold, whitespace removed, confusable slashes read as `/`)."""

import pytest

from tool_approvals.kernel.folding import key_fold, lookalike_fold


@pytest.mark.parametrize(
    ("text", "folded"),
    [
        pytest.param("extensions", "extensions", id="already folded"),
        pytest.param("Extensions", "extensions", id="case"),
        pytest.param("EXTENSIONS", "extensions", id="upper case"),
        pytest.param("\uff25xtensions", "extensions", id="fullwidth letter (NFKC)"),
        pytest.param("ext\u200bensions", "extensions", id="zero-width space (Cf)"),
        pytest.param("\ufeffextensions", "extensions", id="byte order mark (Cf)"),
        pytest.param("ext\u00adensions", "extensions", id="soft hyphen (Cf)"),
        pytest.param("\u017fode", "sode", id="long s folds to s"),
        pytest.param("\u212a", "k", id="Kelvin sign"),
        pytest.param("Stra\u00dfe", "strasse", id="sharp s casefolds to ss"),
        pytest.param("a b", "a b", id="whitespace is kept"),
        pytest.param("a\u2215b", "a\u2215b", id="a confusable slash is kept"),
    ],
)
def test_key_fold(text: str, folded: str) -> None:
    assert key_fold(text) == folded


def test_the_fold_is_idempotent() -> None:
    for text in ("\u1e9b\u0323", "\u2160", "\ufb01", "\u0130"):  # characters whose fold needs the second NFKC
        assert key_fold(key_fold(text)) == key_fold(text)


@pytest.mark.parametrize(
    ("text", "folded"),
    [
        pytest.param("tools/call", "tools/call", id="already folded"),
        pytest.param("Tools/Call", "tools/call", id="case, as the key fold"),
        pytest.param("ext\u200bensions", "extensions", id="format character, as the key fold"),
        pytest.param(" tools / call\t", "tools/call", id="whitespace removed"),
        pytest.param("tools\u3000/call", "tools/call", id="ideographic space removed"),
        pytest.param("tools\uff0fcall", "tools/call", id="fullwidth solidus (NFKC)"),
        pytest.param("tools\u2044call", "tools/call", id="fraction slash"),
        pytest.param("tools\u2215call", "tools/call", id="division slash"),
        pytest.param("tools\u29f8call", "tools/call", id="big solidus"),
        pytest.param("tools\u2571call", "tools/call", id="box-drawing diagonal"),
        pytest.param("tools\\call", "tools\\call", id="a backslash is no slash"),
    ],
)
def test_lookalike_fold(text: str, folded: str) -> None:
    assert lookalike_fold(text) == folded
