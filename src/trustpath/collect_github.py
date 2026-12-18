"""Collect the GitHub side of a snapshot.

* `collect_org`   - GitHub REST API (needs a token with read access to the org's repos,
                    Actions, environments and administration metadata).
* `collect_local` - just the workflow files of a checked-out repository, for CI and for
                    environments without API access. Protections are unknown, so they are
                    assumed absent (worst case) unless given in a metadata file.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")


class GitHub:
    def __init__(self, token: str | None):
        self.token = token
        self.notes: list[str] = []

    def get(self, path: str, params: dict | None = None):
        url = f"{API}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            **({"Authorization": f"Bearer {self.token}"} if self.token else {}),
        })
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 404):
                self.notes.append(f"{e.code} on {path} (no access or not configured)")
                return None
            raise

    def paged(self, path: str, key: str | None = None):
        page = 1
        while True:
            data = self.get(path, {"per_page": 100, "page": page})
            items = (data or {}).get(key, []) if key else (data or [])
            if not items:
                return
            yield from items
            if len(items) < 100:
                return
            page += 1


def _template(gh: GitHub, owner: str, repo: str | None, org_tpl: list[str]) -> list[str]:
    if repo is None:
        d = gh.get(f"/orgs/{owner}/actions/oidc/customization/sub")
        return (d or {}).get("include_claim_keys") or ["repo", "context"]
    d = gh.get(f"/repos/{owner}/{repo}/actions/oidc/customization/sub")
    if not d or d.get("use_default", True):
        return org_tpl
    return d.get("include_claim_keys") or org_tpl


def _protection(gh: GitHub, owner: str, repo: str, branch: str) -> dict:
    out: dict = {}
    p = gh.get(f"/repos/{owner}/{repo}/branches/{urllib.parse.quote(branch, safe='')}/protection")
    reviews = 0
    if p:
        reviews = ((p.get("required_pull_request_reviews") or {}).get("required_approving_review_count") or 0)
        if p.get("required_pull_request_reviews") and reviews == 0:
            reviews = 0  # PR required but 0 approvals: writers can still self-merge
    rules = gh.get(f"/repos/{owner}/{repo}/rules/branches/{urllib.parse.quote(branch, safe='')}") or []
    for rule in rules:
        if rule.get("type") == "pull_request":
            reviews = max(reviews, (rule.get("parameters") or {}).get("required_approving_review_count", 0))
    if reviews or (p and p.get("restrictions")):
        out[branch] = {"required_reviews": reviews, "restrict_pushes": bool(p and p.get("restrictions"))}
    return out


def _environments(gh: GitHub, owner: str, repo: str, default_branch: str) -> dict:
    envs = {}
    for e in gh.paged(f"/repos/{owner}/{repo}/environments", key="environments"):
        name = e["name"]
        reviewers = []
        for rule in e.get("protection_rules") or []:
            if rule.get("type") == "required_reviewers":
                for r in rule.get("reviewers") or []:
                    who = r.get("reviewer") or {}
                    reviewers.append(who.get("login") or who.get("slug") or who.get("name") or "reviewer")
        policy = e.get("deployment_branch_policy")
        branches = None
        if policy:
            if policy.get("protected_branches"):
                branches = [default_branch]
            elif policy.get("custom_branch_policies"):
                branches = [b["name"] for b in gh.paged(
                    f"/repos/{owner}/{repo}/environments/{urllib.parse.quote(name, safe='')}/deployment-branch-policies",
                    key="branch_policies")]
        envs[name] = {"required_reviewers": reviewers, "deployment_branches": branches}
    return envs


def _workflows(gh: GitHub, owner: str, repo: str) -> dict[str, str]:
    files = gh.get(f"/repos/{owner}/{repo}/contents/.github/workflows") or []
    out = {}
    for f in files if isinstance(files, list) else []:
        if f.get("type") == "file" and f["name"].endswith((".yml", ".yaml")):
            d = gh.get(f"/repos/{owner}/{repo}/contents/{f['path']}")
            if d and d.get("content"):
                out[f["path"]] = base64.b64decode(d["content"]).decode("utf-8", "replace")
    return out


def collect_org(org: str, token: str | None, only: list[str] | None = None, log=print) -> dict:
    gh = GitHub(token)
    org_tpl = _template(gh, org, None, ["repo", "context"])
    repos = []
    for r in gh.paged(f"/orgs/{org}/repos"):
        if r.get("archived") or (only and r["name"] not in only):
            continue
        log(f"  {r['full_name']}")
        name, default = r["name"], r.get("default_branch", "main")
        rulesets = gh.get(f"/repos/{org}/{name}/rulesets") or []
        repos.append({
            "name": name,
            "visibility": r.get("visibility", "private"),
            "default_branch": default,
            "oidc_sub_template": _template(gh, org, name, org_tpl),
            "branch_protection": _protection(gh, org, name, default),
            "tag_protection": any(rs.get("target") == "tag" for rs in rulesets),
            "environments": _environments(gh, org, name, default),
            "workflows": _workflows(gh, org, name),
        })
    return {"org": org, "oidc_sub_template": org_tpl, "repos": repos, "notes": gh.notes}


def collect_local(repo_dir: str, org: str, name: str | None = None, ref: str | None = None,
                  meta: dict | None = None) -> dict:
    """Workflows from a local checkout (optionally at a git ref) + optional metadata."""
    root = Path(repo_dir)
    name = name or root.resolve().name
    workflows: dict[str, str] = {}
    if ref:
        listing = subprocess.run(["git", "-C", str(root), "ls-tree", "--name-only", ref, ".github/workflows/"],
                                 capture_output=True, text=True).stdout.split()
        for path in listing:
            if path.endswith((".yml", ".yaml")):
                workflows[path] = subprocess.run(["git", "-C", str(root), "show", f"{ref}:{path}"],
                                                 capture_output=True, text=True).stdout
    else:
        for f in sorted((root / ".github" / "workflows").glob("*.y*ml")):
            workflows[str(f.relative_to(root))] = f.read_text(errors="replace")
    repo = {"name": name, "visibility": "public", "default_branch": "main", "workflows": workflows,
            **(meta or {})}
    notes = [] if meta else ["no repository metadata given: assumed public with no branch protection (worst case)"]
    return {"org": org, "oidc_sub_template": (meta or {}).get("org_oidc_sub_template", ["repo", "context"]),
            "repos": [repo], "notes": notes}
