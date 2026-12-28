"""Reading field names, and counting words in any language."""
from __future__ import annotations

import re
from typing import Any

_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def key_words(key: Any) -> list[str]:
    """Split a field name: ``RemoteIPAddress``, ``remote_ip_address`` and ``remote.ip.address`` read the same."""
    return [w.lower() for w in _WORD_RE.findall(str(key or ""))]


# Chinese, Japanese, Thai, Lao, Khmer and Burmese are written without spaces between words.
_NO_SPACES = re.compile(r"[\u0E00-\u0EFF\u1000-\u109F\u1780-\u17FF\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF\uFF66-\uFF9F\U00020000-\U0003FFFF]")


def word_count(text: str) -> int:
    """About how many words a text has. Two characters count as one word where a language has no spaces."""
    dense = len(_NO_SPACES.findall(text))
    return (dense + 1) // 2 + len([w for w in _NO_SPACES.sub(" ", text).split() if any(ch.isalnum() for ch in w)])
