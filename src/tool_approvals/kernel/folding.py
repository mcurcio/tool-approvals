"""The key fold and the lookalike fold: when two names read as one to a reader that folds them.

Some readers match names loosely: Go's `encoding/json` binds an object key to a struct field case-insensitively
with Unicode folding, so a server written that way reads `Extensions` as `extensions`; a server or gateway that
normalises method names reads `TOOLS/CALL` as `tools/call`. The gate compares the keys it acts on under the key
fold, so a name such a reader would take for another is caught. A method name and the Tasks extension id are
compared under the lookalike fold, which also drops whitespace and reads confusable slashes as `/`: a reader that
trims or normalises an identifier could take `tools / call` or `tools\u2215call` for the real one.
"""

import unicodedata
from typing import Final

_FORMAT: Final = "Cf"  # invisible format characters (zero-width space and joiners, the byte-order mark, soft hyphen)


def key_fold(text: str) -> str:
    """NFKC, casefold, NFKC again, then every character of Unicode category Cf removed."""
    folded = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())
    return "".join(char for char in folded if unicodedata.category(char) != _FORMAT)


# Slashes NFKC leaves alone (it maps the fullwidth U+FF0F itself): fraction, division and big solidus, and the
# box-drawing diagonal.
_CONFUSABLE_SLASHES: Final = str.maketrans(dict.fromkeys("\u2044\u2215\u29f8\u2571", "/"))


def lookalike_fold(text: str) -> str:
    """key_fold(text), then whitespace removed and U+2044, U+2215, U+29F8 and U+2571 read as `/`."""
    kept = "".join(char for char in key_fold(text) if not char.isspace())
    return kept.translate(_CONFUSABLE_SLASHES)
