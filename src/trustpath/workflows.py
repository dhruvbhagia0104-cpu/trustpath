"""Parse GitHub Actions workflow files into the facts that matter for OIDC abuse.

For every job we want to know:
  * which events can start it (and with which branch filters)
  * whether it may request an OIDC token (id-token: write)
  * which environment it deploys to (changes the OIDC subject)
  * whether untrusted people can get *code execution* inside it
      - "pwn request": pull_request_target / workflow_run that checks out PR code and runs it
      - script injection: ${{ github.event.comment.body }} etc. inside `run:`
      - comment-triggered checkout of a PR
  * third-party actions that are not pinned to a commit SHA
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml

# Publishers treated as first-party (GitHub, and Microsoft for azure/*). Others should be SHA-pinned.
FIRST_PARTY_OWNERS = {"actions", "github", "azure"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

# Attacker-controlled expression contexts (from GitHub Security Lab's list).
UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*("
    r"github\.event\.(issue\.(title|body)|comment\.body|review\.body|review_comment\.body|"
    r"pull_request\.(title|body|head\.ref|head\.label|head\.repo\.default_branch)|"
    r"discussion\.(title|body)|pages\.[^}]*page_name|head_commit\.(message|author\.(email|name))|"
    r"commits[^}]*\.(message|author\.(email|name))|workflow_run\.(head_branch|head_commit\.message|display_title))"
    r"|github\.head_ref"
    r")\s*\}\}"
)
PR_HEAD_REF = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/|"
    r"github\.event\.workflow_run\.head_(sha|branch)|github\.event\.issue\.number|gh pr checkout"
)

# Events whose runs use the *base* repository context (secrets, id-token) and
# can be started by people without write access on a public repository.
EXTERNAL_EVENTS = {"pull_request_target", "issue_comment", "issues", "workflow_run",
                   "discussion", "discussion_comment", "pull_request_review_comment",
                   "pull_request_review", "fork", "watch"}


@dataclass
class Step:
    uses: str | None
    run: str | None
    with_: dict
    name: str = ""


@dataclass
class Job:
    workflow: str
    job_id: str
    name: str
    triggers: dict[str, dict]
    id_token: bool
    environment: str | None
    steps: list[Step]
    calls: str | None = None          # reusable workflow call
    runs_on: str = ""
    # derived
    azure_login: bool = False
    pwn_request: bool = False
    injections: list[str] = field(default_factory=list)
    comment_checkout: bool = False
    unpinned_third_party: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.workflow}#{self.job_id}"

    @property
    def external_exec_reasons(self) -> list[str]:
        """Ways a stranger can run their own code inside this job."""
        reasons = []
        if self.pwn_request:
            reasons.append("pwn-request")
        if self.injections:
            reasons.append("script-injection")
        if self.comment_checkout:
            reasons.append("comment-checkout")
        return reasons


def _norm_triggers(on) -> dict[str, dict]:
    if on is None:
        return {}
    if isinstance(on, str):
        return {on: {}}
    if isinstance(on, list):
        return {t: {} for t in on}
    if isinstance(on, dict):
        return {k: (v or {}) for k, v in on.items()}
    return {}


def _id_token(perms) -> bool | None:
    """True/False if decided at this level, None if not specified."""
    if perms is None:
        return None
    if isinstance(perms, str):
        return perms == "write-all"
    if isinstance(perms, dict):
        return perms.get("id-token") == "write"
    return None


def _env_name(env) -> str | None:
    if isinstance(env, str):
        return env
    if isinstance(env, dict):
        return env.get("name")
    return None


def parse_workflow(path: str, text: str) -> list[Job]:
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict):
        return []
    # YAML 1.1 turns the bare key `on` into boolean True.
    on = doc.get("on", doc.get(True))
    triggers = _norm_triggers(on)
    wf_id_token = _id_token(doc.get("permissions"))
    jobs: list[Job] = []
    for job_id, j in (doc.get("jobs") or {}).items():
        if not isinstance(j, dict):
            continue
        jt = _id_token(j.get("permissions"))
        id_token = jt if jt is not None else bool(wf_id_token)
        steps = []
        for s in j.get("steps") or []:
            if isinstance(s, dict):
                steps.append(Step(uses=s.get("uses"), run=s.get("run"), with_=s.get("with") or {},
                                  name=s.get("name", "")))
        runs_on = j.get("runs-on", "")
        job = Job(workflow=path, job_id=str(job_id), name=str(j.get("name") or job_id), triggers=triggers,
                  id_token=id_token, environment=_env_name(j.get("environment")), steps=steps,
                  calls=j.get("uses"), runs_on=" ".join(runs_on) if isinstance(runs_on, list) else str(runs_on))
        _analyse(job)
        jobs.append(job)
    return jobs


def _analyse(job: Job) -> None:
    checked_out_untrusted = False
    for s in job.steps:
        uses = s.uses or ""
        if uses.startswith("azure/login"):
            job.azure_login = True
        if uses and not uses.startswith(("./", "docker://")):
            owner = uses.split("/", 1)[0].lower()
            ref = uses.split("@", 1)[1] if "@" in uses else ""
            if owner not in FIRST_PARTY_OWNERS and not SHA_RE.match(ref):
                job.unpinned_third_party.append(uses)
        if uses.startswith("actions/checkout"):
            ref = str(s.with_.get("ref", "")) + str(s.with_.get("repository", ""))
            if PR_HEAD_REF.search(ref):
                checked_out_untrusted = True
        if s.run and PR_HEAD_REF.search(s.run) and re.search(r"git (fetch|checkout)|gh pr checkout", s.run):
            checked_out_untrusted = True
        texts = [s.run or ""] + [str(v) for v in s.with_.values() if uses.startswith("actions/github-script")]
        for t in texts:
            for m in UNTRUSTED_EXPR.finditer(t):
                job.injections.append(m.group(0))
        # Code from the untrusted checkout gets executed by any later run/build step.
        if checked_out_untrusted and (s.run or (uses and not uses.startswith("actions/checkout"))):
            if "pull_request_target" in job.triggers or "workflow_run" in job.triggers:
                job.pwn_request = True
            if {"issue_comment", "pull_request_review_comment"} & set(job.triggers):
                job.comment_checkout = True
    job.injections = sorted(set(job.injections))
