"""Read-only cross-credential analytics. No secrets are returned in clear:
callers mask the sample before display. These help spot lateral-movement
openings (one secret shared by many accounts, one account valid on many hosts).
"""

from __future__ import annotations

from .store import Engagement


def shared_secrets(eng: Engagement) -> list[dict]:
    """Secrets used by two or more distinct accounts.

    [{kind, secret, users:[display names], count}] sorted by count desc.
    `secret` is the raw value; the caller masks it. Empty secrets are ignored.
    Accounts are compared case-insensitively on domain\\user so the same
    account seen twice does not count as reuse.
    """
    groups: dict[tuple[str, str], dict] = {}
    for c in eng.creds:
        if not c.secret:
            continue
        key = (c.kind, c.secret)
        who = f"{c.domain}\\{c.user}" if c.domain else c.user
        g = groups.setdefault(key, {"kind": c.kind, "secret": c.secret, "accounts": {}})
        # INLANEFREIGHT\bob and inlanefreight.local\bob are one account
        acct = (eng.canonical_domain(c.domain).lower(), c.user.lower())
        g["accounts"].setdefault(acct, who)
    out = []
    for g in groups.values():
        if len(g["accounts"]) >= 2:
            out.append({"kind": g["kind"], "secret": g["secret"],
                        "users": sorted(g["accounts"].values(), key=str.lower),
                        "count": len(g["accounts"])})
    out.sort(key=lambda x: (-x["count"], x["kind"]))
    return out


def multi_host_creds(eng: Engagement) -> list[dict]:
    """Credentials proven valid on two or more distinct hosts.

    [{id, who, kind, hosts:[ip], where:[ip:service]}] sorted by host count desc.
    """
    out = []
    for c in eng.creds:
        hosts = sorted({v.rsplit(":", 1)[0] for v in c.valid_on})
        if len(hosts) >= 2:
            who = f"{c.domain}\\{c.user}" if c.domain else c.user
            out.append({"id": c.id, "who": who, "kind": c.kind,
                        "hosts": hosts, "where": list(c.valid_on)})
    out.sort(key=lambda x: -len(x["hosts"]))
    return out
