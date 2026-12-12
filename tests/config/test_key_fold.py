"""config.sections.key_fold: NFKC, casefold, NFKC again, format characters removed. Its one reader is the check
that an exemption's argument names are distinct under it."""

import pytest

from tool_approvals.config.sections import key_fold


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
