"""Who can obtain a GitHub OIDC token with which `sub` claim, and does Entra accept it?

GitHub's default subject looks like:
    repo:ORG/REPO:ref:refs/heads/main
    repo:ORG/REPO:environment:production
    repo:ORG/REPO:pull_request
    repo:ORG/REPO:ref:refs/tags/v1.2.0
Orgs and repos can customise the claim keys (e.g. only `repo_owner`), which
changes the subject and can make one Entra credential trust a whole org.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from .workflows import EXTERNAL_EVENTS, Job

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"

TIERS = {
    "external": "Anyone on the internet",
    "org_member": "Any member of the GitHub org",
    "writer": "Anyone with write access to the repo",
    "supply_chain": "A compromised third-party action",
}


# ---------------------------------------------------------------------------
# Entra federated credentials
# ---------------------------------------------------------------------------

@dataclass
class FedCred:
    identity_id: str
    name: str
    issuer: str
    pattern: str                 # glob over the subject; exact subjects have no wildcard
    flexible: bool = False
    audiences: list[str] = field(default_factory=lambda: ["api://AzureADTokenExchange"])

    def accepts(self, subject: str) -> bool:
        if self.flexible:
            return fnmatch.fnmatchcase(subject, self.pattern)
        return subject == self.pattern

    @property
    def is_github(self) -> bool:
        return self.issuer.rstrip("/").startswith(GITHUB_ISSUER)


FLEX_RE = re.compile(r"claims\[['\"]sub['\"]\]\s+(matches|eq)\s+'([^']+)'", re.I)


def parse_fedcred(identity_id: str, raw: dict) -> FedCred:
    """Accepts Azure CLI / Graph shapes for both classic and flexible credentials."""
    expr = raw.get("claimsMatchingExpression") or {}
    if isinstance(expr, dict):
        expr = expr.get("value", "")
    if expr:
        m = FLEX_RE.search(expr)
        pattern = m.group(2) if m else expr
        flexible = bool(m and m.group(1).lower() == "matches")
    else:
        pattern = raw.get("subject", "")
        flexible = False
    return FedCred(identity_id=identity_id, name=raw.get("name", ""), issuer=raw.get("issuer", ""),
                   pattern=pattern, flexible=flexible, audiences=raw.get("audiences") or [])


# ---------------------------------------------------------------------------
# Subjects
# ---------------------------------------------------------------------------

def render_subject(template: list[str], org: str, repo: str, context: str, workflow_ref: str = "") -> str:
    parts = []
    for key in template:
        if key == "repo":
            parts.append(f"repo:{org}/{repo}")
        elif key == "repo_owner":
            parts.append(f"repo_owner:{org}")
        elif key == "context":
            parts.append(context)
        elif key == "job_workflow_ref":
            parts.append(f"job_workflow_ref:{workflow_ref or org + '/' + repo + '/.github/workflows/*.yml@*'}")
        else:
            parts.append(f"{key}:*")
    return ":".join(parts)


def _branch_protected(repo: dict, branch: str) -> dict | None:
    for pattern, rule in (repo.get("branch_protection") or {}).items():
        if fnmatch.fnmatchcase(branch, pattern):
            return rule
    return None


def branch_push_barrier(repo: dict, branch: str) -> str | None:
    """Why a writer cannot simply push to `branch` (None = they can)."""
    rule = _branch_protected(repo, branch)
    if not rule:
        return None
    if rule.get("required_reviews", 0) > 0:
        return f"branch `{branch}` requires {rule['required_reviews']} approving review(s)"
    if rule.get("restrict_pushes"):
        return f"pushes to `{branch}` are restricted"
    return None


def environment_barrier(repo: dict, env: str, for_writer: bool = True) -> str | None:
    envs = repo.get("environments") or {}
    if env not in envs:
        return None  # referencing a missing environment silently creates it
    e = envs[env] or {}
    if e.get("required_reviewers"):
        return f"environment `{env}` needs approval from {', '.join(e['required_reviewers'])}"
    policy = e.get("deployment_branches")
    if for_writer and policy:
        allowed = [b for b in policy if not branch_push_barrier(repo, b.replace("*", "x"))]
        if not allowed:
            return f"environment `{env}` only deploys from protected branches ({', '.join(policy)})"
    return None


@dataclass
class Entry:
    """A concrete way for an attacker tier to get a token with `subject`."""
    tier: str
    repo: str
    subject: str
    context: str
    how: str                           # human explanation of the entry step
    job: str | None = None             # workflow#job if a specific job is abused
    reasons: list[str] = field(default_factory=list)   # finding rule ids that enable this
    barrier: str | None = None         # set when a control blocks it (path is "defended")


def candidate_contexts(repo: dict, creds: list[FedCred], org: str) -> dict[str, set[str]]:
    """Branch / env / tag names worth trying: those the repo defines plus any
    literal values the federated credentials mention."""
    branches = {repo.get("default_branch", "main"), "attacker-branch"}
    branches |= {b for b in (repo.get("branch_protection") or {}) if "*" not in b}
    envs = set(repo.get("environments") or {})
    tags = {"v0.0.0-attacker"}
    for c in creds:
        for m in re.finditer(r"ref:refs/heads/([^:]+)", c.pattern):
            branches.add(m.group(1).replace("*", "x"))
        for m in re.finditer(r"environment:([^:]+)", c.pattern):
            envs.add(m.group(1).replace("*", "x"))
        for m in re.finditer(r"ref:refs/tags/([^:]+)", c.pattern):
            tags.add(m.group(1).replace("*", "x"))
    return {"branch": branches, "env": envs, "tag": tags}


def writer_entries(org: str, repo: dict, template: list[str], cands: dict[str, set[str]]) -> list[Entry]:
    """Someone with write access controls the workflow file on any branch they push,
    so they can request a token for any context the repo's protections allow."""
    name = repo["name"]
    out: list[Entry] = []
    for b in sorted(cands["branch"]):
        ctx = f"ref:refs/heads/{b}"
        bar = branch_push_barrier(repo, b)
        out.append(Entry("writer", name, render_subject(template, org, name, ctx), ctx,
                         f"pushes a workflow to branch `{b}`", reasons=["writer-branch"], barrier=bar))
    ctx = "pull_request"
    out.append(Entry("writer", name, render_subject(template, org, name, ctx), ctx,
                     "opens a pull request from their own branch", reasons=["writer-pr"]))
    for e in sorted(cands["env"]):
        ctx = f"environment:{e}"
        exists = e in (repo.get("environments") or {})
        out.append(Entry("writer", name, render_subject(template, org, name, ctx), ctx,
                         f"deploys to environment `{e}`" + ("" if exists else " (it doesn't exist, so referencing it creates it)"),
                         reasons=["writer-env" if exists else "missing-environment"],
                         barrier=environment_barrier(repo, e)))
    for t in sorted(cands["tag"]):
        ctx = f"ref:refs/tags/{t}"
        bar = "tags are protected" if repo.get("tag_protection") else None
        out.append(Entry("writer", name, render_subject(template, org, name, ctx), ctx,
                         f"pushes tag `{t}`", reasons=["writer-tag"], barrier=bar))
    return out


def _job_contexts(job: Job, repo: dict) -> list[str]:
    """OIDC contexts a job legitimately runs under."""
    if job.environment:
        return [f"environment:{job.environment}"]
    default = repo.get("default_branch", "main")
    ctxs: set[str] = set()
    for ev, cfg in job.triggers.items():
        if ev == "push":
            branches = (cfg or {}).get("branches") or [default]
            ctxs |= {f"ref:refs/heads/{b}" for b in branches}
            for t in (cfg or {}).get("tags") or []:
                ctxs.add(f"ref:refs/tags/{t}")
        elif ev == "pull_request":
            ctxs.add("pull_request")
        else:
            # pull_request_target, issue_comment, schedule, workflow_dispatch, workflow_run...
            ctxs.add(f"ref:refs/heads/{default}")
    return sorted(ctxs)


def external_entries(org: str, repo: dict, template: list[str], jobs: list[Job]) -> list[Entry]:
    if repo.get("visibility", "private") != "public":
        return []
    out = []
    for job in jobs:
        if not job.id_token or not (EXTERNAL_EVENTS & set(job.triggers)):
            continue
        reasons = job.external_exec_reasons
        if not reasons:
            continue
        if reasons[0] == "pwn-request":
            how = "opens a pull request; the workflow checks out and runs the PR's code with base-repo privileges"
        elif reasons[0] == "script-injection":
            how = f"writes a shell command into a field used unescaped in `run:` ({job.injections[0]})"
        else:
            how = "comments on a pull request; the workflow checks out and runs the PR's code"
        default = repo.get("default_branch", "main")
        if job.environment:
            ctx = f"environment:{job.environment}"
            bar = environment_barrier(repo, job.environment, for_writer=False)
        else:
            ctx, bar = f"ref:refs/heads/{default}", None
        out.append(Entry("external", repo["name"], render_subject(template, org, repo["name"], ctx), ctx,
                         how, job=job.key, reasons=reasons, barrier=bar))
    return out


def supply_chain_entries(org: str, repo: dict, template: list[str], jobs: list[Job]) -> list[Entry]:
    out = []
    for job in jobs:
        if not job.id_token or not job.unpinned_third_party:
            continue
        for ctx in _job_contexts(job, repo):
            # Environment reviewers approve the *legit* run, and the hijacked action runs inside it.
            out.append(Entry("supply_chain", repo["name"], render_subject(template, org, repo["name"], ctx), ctx,
                             f"the maintainer (or attacker) of `{job.unpinned_third_party[0]}` moves its tag; "
                             f"the job runs the new code with an OIDC token",
                             job=job.key, reasons=["unpinned-action"]))
    return out


def org_member_entries(org: str, org_template: list[str], cands_union: dict[str, set[str]]) -> list[Entry]:
    """If the org's default subject template has no `repo` claim, any member who can
    create a repository gets the same subject as every other repo."""
    if "repo" in org_template:
        return []
    out = []
    for b in sorted(cands_union["branch"] | {"main"}):
        ctx = f"ref:refs/heads/{b}"
        out.append(Entry("org_member", "(a new repo)", render_subject(org_template, org, "new-repo", ctx), ctx,
                         f"creates a new repository and pushes a workflow to `{b}`",
                         reasons=["org-template-no-repo"]))
    for e in sorted(cands_union["env"]):
        ctx = f"environment:{e}"
        out.append(Entry("org_member", "(a new repo)", render_subject(org_template, org, "new-repo", ctx), ctx,
                         f"creates a new repository with environment `{e}`", reasons=["org-template-no-repo"]))
    ctx = "pull_request"
    out.append(Entry("org_member", "(a new repo)", render_subject(org_template, org, "new-repo", ctx), ctx,
                     "creates a new repository and opens a pull request", reasons=["org-template-no-repo"]))
    return out
