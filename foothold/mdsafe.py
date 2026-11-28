"""Make untrusted strings safe to drop into Markdown.

Target-derived text (banners, hostnames, paths, script output) may contain
pipes, backticks, newlines or raw HTML. These helpers keep a table row a table
row and keep inline code inline.
"""

from __future__ import annotations

import re

_WS = re.compile(r"[\r\n\t]+")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def cell(s) -> str:
    """Plain text for a table cell: one line; pipes, angle brackets, brackets
    and backticks escaped so a value cannot become a link, an image (which
    a Markdown viewer would fetch) or a code span."""
    s = _CTRL.sub("", _WS.sub(" ", str(s or ""))).strip()
    s = s.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    return s.replace("[", "\\[").replace("]", "\\]").replace("`", "\\`")


def code(s) -> str:
    """Inline code span that cannot be broken out of (backticks and newlines removed)."""
    s = _CTRL.sub("", _WS.sub(" ", str(s or ""))).replace("`", "'").strip()
    s = s.replace("|", "\\|")  # still safe inside tables
    return f"`{s}`" if s else "``"
