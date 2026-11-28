"""Read-only, strictly masked JSON snapshot for the Foothold modern web dashboard.

Always redacts known secrets, hashes, and flags before serialization so
plaintext credentials never leave the local backend.
"""

from __future__ import annotations

from . import timer
from .advisor import gaps, suggest
from .analysis import multi_host_creds, shared_secrets
from .board import access_matrix, progress
from .nxc import shares
from .report import SEV_ORDER, mask, redacted, user_tag_line
from .store import Engagement, short_time
from .summary import domain_owned, executive, headline
from .topology import segments
from .whatweb import tech_lines

SEV_KEYS = ("critical", "high", "medium", "low", "info")


def snapshot(eng: Engagement, refresh: int = 0) -> dict:
    """Build a JSON-serializable, strictly masked read-only board payload."""
    eng = redacted(eng, omit_free_text=False)

    sorted_hosts = sorted(eng.hosts, key=lambda h: h.ip)
    owned = {v.rsplit(":", 1)[0] for c in eng.creds for v in c.valid_on}
    sorted_findings = sorted(eng.findings, key=lambda f: (SEV_ORDER.get(f.severity, 9), f.id))
    sev_counts = {s: sum(1 for f in sorted_findings if f.severity == s) for s in SEV_KEYS}

    checks_done = 0
    checks_total = 0
    host_rows: list[dict] = []

    for h in sorted_hosts:
        h_done = 0
        h_total = 0
        svc_rows: list[dict] = []
        live_paths: list[dict] = []
        tech_rows: list[dict] = []
        share_rows: list[dict] = []

        for s in sorted(h.services, key=lambda x: (x.proto, x.port)):
            d, t = progress(eng, h.ip, s)
            h_done += d
            h_total += t
            pct = int(100 * d / t) if t else 0
            ver = " ".join(x for x in (s.product, s.version, s.extra) if x)
            svc_rows.append({
                "key": s.key,
                "port": s.port,
                "proto": s.proto,
                "name": s.name or "?",
                "version": ver,
                "done": d,
                "total": t,
                "pct": pct,
            })
            for p in s.paths:
                if p.get("status") != 404:
                    live_paths.append({
                        "service": s.key,
                        "status": int(p.get("status", 0)),
                        "path": str(p.get("path", "")),
                        "vhost": str(p.get("vhost", "")),
                    })
            for ln in tech_lines(s):
                tech_rows.append({"service": s.key, "label": ln})
            for sh_name, perm, who in shares(s):
                share_rows.append({"name": sh_name, "perm": perm, "user": who})

        local_rows: list[dict] = []
        for x in h.local:
            is_done = f"{h.ip}|local|{x['key']}" in eng.done
            h_total += 1
            if is_done:
                h_done += 1
            local_rows.append({
                "key": x.get("key", ""),
                "text": x.get("text", ""),
                "note": x.get("note", ""),
                "done": is_done,
            })

        checks_done += h_done
        checks_total += h_total
        h_pct = int(100 * h_done / h_total) if h_total else 0
        h_findings = sum(1 for f in sorted_findings if f.host == h.ip)

        host_rows.append({
            "ip": h.ip,
            "hostnames": list(h.hostnames),
            "os": h.os,
            "tags": list(h.tags),
            "owned": h.ip in owned,
            "checksDone": h_done,
            "checksTotal": h_total,
            "checksPct": h_pct,
            "findingCount": h_findings,
            "services": svc_rows,
            "paths": live_paths[:24],
            "tech": tech_rows,
            "shares": share_rows,
            "local": local_rows,
        })

    segs = segments(eng)
    ex = executive(eng)
    total_services = sum(len(h["services"]) for h in host_rows)
    checks_pct = int(100 * checks_done / checks_total) if checks_total else 0
    owned_pct = int(100 * len(owned) / len(sorted_hosts)) if sorted_hosts else 0
    q_total = len(eng.questions)
    q_done = ex["answered"]
    q_pct = int(100 * q_done / q_total) if q_total else (100 if eng.flags else 0)

    finding_rows = [
        {
            "id": f.id,
            "severity": f.severity if f.severity in SEV_ORDER else "info",
            "title": f.title,
            "host": f.host or "",
            "detail": f.detail or "",
            "evidence": f.evidence or "",
            "added": short_time(f.added),
        }
        for f in sorted_findings
    ]

    cred_rows = [
        {
            "id": c.id,
            "who": f"{c.domain}\\{c.user}" if c.domain else c.user,
            "user": c.user,
            "domain": c.domain,
            "kind": c.kind,
            "secret": mask(c.secret),
            "source": c.source or "",
            "validOn": sorted(c.valid_on),
            "invalidOn": sorted(c.invalid_on),
        }
        for c in eng.creds
    ]

    shared_rows = [
        {
            "count": grp["count"],
            "kind": grp["kind"],
            "maskedSecret": mask(grp["secret"]),
            "users": list(grp["users"][:10]),
        }
        for grp in shared_secrets(eng)
    ]

    multi_rows = [
        {"id": m["id"], "who": m["who"], "hosts": list(m["hosts"])}
        for m in multi_host_creds(eng)
    ]

    matrix_rows = [{"who": who, "targets": list(where)} for who, where in access_matrix(eng)]

    answer_rows = [
        {"label": label, "answered": bool(val), "value": mask(val) if val else None}
        for label, val in eng.answers()
    ]

    sug_rows = [
        {
            "host": s.host,
            "service": s.service,
            "topicId": s.topic_id,
            "text": s.text,
            "note": s.note or "",
        }
        for s in suggest(eng)[:20]
    ]

    timeline_rows = [
        {
            "at": ev.at,
            "timeLabel": short_time(ev.at),
            "kind": ev.kind,
            "host": ev.host or "",
            "text": ev.text,
        }
        for ev in reversed(eng.timeline[-60:])
    ]

    return {
        "engagement": {
            "name": eng.name,
            "platform": eng.platform,
            "domain": eng.domain,
            "scope": list(eng.scope),
            "headline": headline(eng),
            "domainOwned": domain_owned(eng),
            "userCount": len(eng.users),
            "userTagLine": user_tag_line(eng),
            "timer": timer.line(eng) or "",
            "refreshSeconds": max(0, int(refresh)),
            "masked": True,
            "created": short_time(eng.created),
        },
        "progress": {
            "checksDone": checks_done,
            "checksTotal": checks_total,
            "checksPct": checks_pct,
            "ownedHosts": len(owned),
            "totalHosts": len(sorted_hosts),
            "ownedPct": owned_pct,
            "questionsDone": q_done,
            "questionsTotal": q_total,
            "questionsPct": q_pct,
            "flagCount": len(eng.flags),
            "totalServices": total_services,
            "credCount": len(eng.creds),
            "findingCount": len(sorted_findings),
            "segmentCount": len(segs) or len(eng.scope),
        },
        "summary": {
            "counts": sev_counts,
            "top": finding_rows[:3],
            "owned": list(ex["owned"]),
            "path": list(ex["path"][:10]),
            "answered": q_done,
            "questions": q_total,
        },
        "findings": finding_rows,
        "hosts": host_rows,
        "topology": [
            {
                "network": sg.network,
                "hostCount": len(sg.hosts),
                "hosts": list(sg.hosts),
                "reach": sg.reach,
            }
            for sg in segs
        ],
        "pivots": list(eng.pivots),
        "access": {
            "creds": cred_rows,
            "sharedSecrets": shared_rows,
            "multiHost": multi_rows,
            "matrix": matrix_rows,
        },
        "answers": answer_rows,
        "nextSteps": {
            "gaps": list(gaps(eng)),
            "suggestions": sug_rows,
        },
        "timeline": timeline_rows,
    }
