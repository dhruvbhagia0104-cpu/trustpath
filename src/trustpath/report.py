"""Markdown output (terminal summaries and PR comments)."""

from __future__ import annotations

MARKER = "<!-- trustpath-report -->"
SEV_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜", "defended": "🛡️"}


def _esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def chain(p: dict) -> str:
    return (f"{p['tier_label']} → `{p['repo']}`: {p['entry']['how']} → token `{p['entry']['subject']}` → "
            f"Azure identity **{p['identity']['name']}** → {p['target']}")


def render_report(r: dict, limit: int = 15) -> str:
    s = r["summary"]
    lines = [MARKER, f"## 🧭 trustpath: GitHub → Azure attack paths ({r['snapshot_name']})", ""]
    if not s["open_paths"]:
        lines.append(f"✅ No open paths from GitHub into Azure. {s['defended_paths']} path(s) blocked by existing controls.")
        return "\n".join(lines)
    sev = s["by_severity"]
    lines.append(f"**{s['open_paths']} open path(s)**: {sev['critical']} critical, {sev['high']} high, "
                 f"{sev['medium']} medium, {sev['low']} low. {s['defended_paths']} blocked by existing controls.")
    lines += ["", "| | Who | Repo | Reaches | Via identity |", "|---|---|---|---|---|"]
    for p in [p for p in r["paths"] if p["severity"] != "defended"][:limit]:
        lines.append(f"| {SEV_ICON[p['severity']]} | {p['tier_label']} | `{p['repo']}` | {_esc(p['target'])} | "
                     f"`{p['identity']['name']}` |")
    fixes = [f for f in r["findings"] if f["open_paths"]][:8]
    if fixes:
        lines += ["", "### Fix first", ""]
        for f in fixes:
            lines.append(f"- {SEV_ICON[f['severity']]} **{f['title']}** ({_esc(f['where'])}): closes "
                         f"{f['open_paths']} path(s). {f['fix']}")
    return "\n".join(lines)


def render_diff(d: dict, repo: str) -> str:
    lines = [MARKER, f"## 🧭 trustpath: does this PR open a way into Azure? (`{repo}`)", ""]
    if not d["new"] and not d["closed"]:
        lines.append("✅ No change to the attack paths from GitHub into Azure.")
        return "\n".join(lines)
    if d["new"]:
        lines += [f"### ⚠️ {len(d['new'])} new path(s) introduced", ""]
        for p in d["new"]:
            lines.append(f"- {SEV_ICON[p['severity']]} **{p['severity'].upper()}**: {chain(p)}")
            for c in p.get("_cause_text", []):
                lines.append(f"  - Fix: {c}")
    if d["closed"]:
        lines += ["", f"### ✅ {len(d['closed'])} path(s) closed", ""]
        for p in d["closed"]:
            lines.append(f"- ~~{chain(p)}~~")
    return "\n".join(lines)
