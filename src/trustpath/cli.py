"""trustpath command line.

    trustpath demo                                   # analyse the bundled demo company
    trustpath collect github --org ORG -o github.json
    trustpath collect azure -o azure.json
    trustpath analyze --github github.json --azure azure.json
    trustpath pr --base origin/main --azure azure.json --repo-name NAME
    trustpath serve                                  # interactive dashboard
    trustpath export-site _site                      # static dashboard for GitHub Pages
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from .analyze import analyze, diff_reports
from .report import SEV_ICON, render_diff, render_report

REPORTS_DIR = Path(os.environ.get("TRUSTPATH_REPORTS", Path.home() / ".local" / "share" / "trustpath" / "reports"))
FAIL_RANK = {"never": -1, "critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def save_report(report: dict, reports_dir: Path) -> Path:
    report["id"] = hashlib.sha1(f"{report['snapshot_name']}|{report['generated_at']}".encode()).hexdigest()[:12]
    reports_dir.mkdir(parents=True, exist_ok=True)
    out = reports_dir / f"{report['id']}.json"
    out.write_text(json.dumps(report, indent=1))
    return out


def _summary(r: dict) -> str:
    s = r["summary"]
    lines = [f"{r['snapshot_name']}: {s['open_paths']} open attack path(s), {s['defended_paths']} defended "
             f"({s['repos']} repos, {s['identities']} Azure identities)"]
    for p in [p for p in r["paths"] if p["severity"] != "defended"][:12]:
        lines.append(f"  {SEV_ICON[p['severity']]} {p['severity']:<8} {p['tier_label']:<36} {p['repo']:<16} → "
                     f"{p['identity']['name']} → {p['target']}")
    return "\n".join(lines)


def _exit_code(r: dict, fail_on: str) -> int:
    worst = r["summary"]["worst"]
    return 1 if worst and SEV_RANK[worst] <= FAIL_RANK[fail_on] else 0


def _load(path: str) -> dict:
    return json.loads(Path(path).read_text())


def _snapshot(a) -> dict:
    if a.snapshot:
        return _load(a.snapshot)
    if not (a.github and a.azure):
        raise SystemExit("give a snapshot file, or both --github and --azure")
    gh, az = _load(a.github), _load(a.azure)
    return {"name": a.name or gh.get("org", "snapshot"), "github": gh, "azure": az}


def _write_outputs(r: dict, a) -> None:
    if getattr(a, "json", None):
        Path(a.json).write_text(json.dumps(r, indent=1))
    if getattr(a, "markdown", None):
        Path(a.markdown).write_text(render_report(r))


def cmd_demo(a) -> int:
    from .demo import demo_snapshot
    r = analyze(demo_snapshot())
    path = save_report(r, Path(a.reports))
    _write_outputs(r, a)
    print(_summary(r))
    _err(f"\nsaved {path}. Run `trustpath serve` to explore it.")
    return 0


def cmd_analyze(a) -> int:
    r = analyze(_snapshot(a))
    if not a.no_save:
        save_report(r, Path(a.reports))
    _write_outputs(r, a)
    print(_summary(r))
    return _exit_code(r, a.fail_on)


def cmd_collect(a) -> int:
    if a.source == "github":
        from .collect_github import collect_org
        token = os.environ.get(a.token_env)
        if not token:
            _err(f"warning: ${a.token_env} not set; only public data will be visible")
        data = collect_org(a.org, token, only=a.repo, log=_err)
    elif a.source == "azure":
        from .collect_azure import collect_azure
        data = collect_azure(subscriptions=a.subscription, log=_err)
    else:
        from .collect_github import collect_local
        meta = _load(a.meta) if a.meta else None
        data = collect_local(a.repo_dir, a.org, a.repo_name, a.ref, meta)
    Path(a.out).write_text(json.dumps(data, indent=1))
    for n in data.get("notes", [])[:20]:
        _err(f"note: {n}")
    _err(f"wrote {a.out}")
    return 0


def cmd_pr(a) -> int:
    """Compare the attack paths before and after a change to workflow files."""
    from .collect_github import collect_local
    az = _load(a.azure)
    meta = _load(a.meta) if a.meta else None
    reports = []
    for ref in (a.base, a.head):
        gh = collect_local(".", a.org, a.repo_name, ref, meta)
        reports.append(analyze({"name": a.repo_name, "github": gh, "azure": az}))
    d = diff_reports(*reports)
    fids = {f["id"]: f for f in reports[1]["findings"]}
    for p in d["new"]:
        p["_cause_text"] = [fids[c]["fix"] for c in p["causes"] if c in fids][:2]
    md = render_diff(d, a.repo_name)
    if a.markdown:
        Path(a.markdown).write_text(md)
    if a.json:
        Path(a.json).write_text(json.dumps({"diff": d, "head": reports[1]}, indent=1))
    print(md)
    worst = min((SEV_RANK[p["severity"]] for p in d["new"]), default=99)
    return 1 if worst <= FAIL_RANK[a.fail_on] else 0


def cmd_serve(a) -> int:
    import uvicorn
    from .server import create_app
    _err(f"trustpath dashboard → http://{a.host}:{a.port}")
    uvicorn.run(create_app(Path(a.reports)), host=a.host, port=a.port, log_level="warning")
    return 0


def cmd_export_site(a) -> int:
    import shutil
    from .server import WEB_DIST, list_reports
    if not WEB_DIST.exists():
        _err("dashboard not built: cd web && npm ci && npm run build")
        return 2
    out = Path(a.out)
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(WEB_DIST, out)
    api = out / "api" / "reports"
    api.mkdir(parents=True)
    items = list_reports(Path(a.reports))
    (out / "api" / "reports.json").write_text(json.dumps({"reports": items}))
    for it in items:
        shutil.copy(Path(a.reports) / f"{it['id']}.json", api / f"{it['id']}.json")
    (out / "api" / "meta.json").write_text(json.dumps({"mode": "static"}))
    (out / ".nojekyll").write_text("")
    _err(f"exported {len(items)} report(s) to {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="trustpath", description="Attack paths from GitHub Actions into Azure")
    p.add_argument("--reports", default=str(REPORTS_DIR), help="directory where reports are kept")
    sub = p.add_subparsers(dest="cmd", required=True)

    def outputs(sp):
        sp.add_argument("--json", help="write the full report as JSON")
        sp.add_argument("--markdown", help="write a markdown summary")

    d = sub.add_parser("demo", help="analyse the bundled fictional company")
    outputs(d)
    d.set_defaults(func=cmd_demo)

    an = sub.add_parser("analyze", help="analyse a snapshot")
    an.add_argument("snapshot", nargs="?")
    an.add_argument("--github")
    an.add_argument("--azure")
    an.add_argument("--name")
    an.add_argument("--fail-on", choices=list(FAIL_RANK), default="never")
    an.add_argument("--no-save", action="store_true")
    outputs(an)
    an.set_defaults(func=cmd_analyze)

    c = sub.add_parser("collect", help="collect GitHub or Azure data")
    csub = c.add_subparsers(dest="source", required=True)
    g = csub.add_parser("github", help="from the GitHub API")
    g.add_argument("--org", required=True)
    g.add_argument("--repo", action="append", help="limit to these repos")
    g.add_argument("--token-env", default="GH_TOKEN")
    g.add_argument("-o", "--out", default="github.json")
    z = csub.add_parser("azure", help="from the Azure CLI (read-only)")
    z.add_argument("--subscription", action="append")
    z.add_argument("-o", "--out", default="azure.json")
    lo = csub.add_parser("local", help="workflow files from a local checkout")
    lo.add_argument("--repo-dir", default=".")
    lo.add_argument("--org", required=True)
    lo.add_argument("--repo-name")
    lo.add_argument("--ref", help="read workflows at this git ref")
    lo.add_argument("--meta", help="JSON with visibility, branch_protection, environments …")
    lo.add_argument("-o", "--out", default="github.json")
    c.set_defaults(func=cmd_collect)

    pr = sub.add_parser("pr", help="new attack paths introduced between two git refs")
    pr.add_argument("--base", required=True)
    pr.add_argument("--head", default="HEAD")
    pr.add_argument("--azure", required=True, help="Azure snapshot JSON (from `collect azure`)")
    pr.add_argument("--org", required=True)
    pr.add_argument("--repo-name", required=True)
    pr.add_argument("--meta")
    pr.add_argument("--fail-on", choices=list(FAIL_RANK), default="critical")
    outputs(pr)
    pr.set_defaults(func=cmd_pr)

    sv = sub.add_parser("serve", help="interactive dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8766)
    sv.set_defaults(func=cmd_serve)

    ex = sub.add_parser("export-site", help="static dashboard for GitHub Pages")
    ex.add_argument("out")
    ex.set_defaults(func=cmd_export_site)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
