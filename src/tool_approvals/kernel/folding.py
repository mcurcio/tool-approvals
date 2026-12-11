"""The key fold: when two names read as one to a reader that folds them.

Some readers match names loosely: Go's `encoding/json` binds an object key to a struct field case-insensitively
with Unicode folding, so a server written that way reads `Extensions` as `extensions`; a server or gateway that
normalises method names reads `TOOLS/CALL` as `tools/call`. The gate compares the names it acts on under this one
fold, so a name such a reader would take for another is caught.
"""

import unicodedata
from typing import Final

_FORMAT: Final = "Cf"  # invisible format characters (zero-width space and joiners, the byte-order mark, soft hyphen)


def key_fold(text: str) -> str:
    """NFKC, casefold, NFKC again, then every character of Unicode category Cf removed."""
    folded = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())
    return "".join(char for char in folded if unicodedata.category(char) != _FORMAT)
