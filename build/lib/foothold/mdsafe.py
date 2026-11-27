"""Make untrusted strings safe to drop into Markdown.

Target-derived text (banners, hostnames, paths, script output) may contain
pipes, backticks, newlines or raw HTML. These helpers keep a table row a table
row and keep inline code inline.
"""

from __future__ import annotations

import re

_WS = re.compile(r"[\r\n\t]+")


def cell(s) -> str:
    """Plain text for a table cell: one line, pipes and angle brackets escaped."""
    s = _WS.sub(" ", str(s or "")).strip()
    return s.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def code(s) -> str:
    """Inline code span that cannot be broken out of (backticks and newlines removed)."""
    s = _WS.sub(" ", str(s or "")).replace("`", "'").strip()
    s = s.replace("|", "\\|")  # still safe inside tables
    return f"`{s}`" if s else "``"
