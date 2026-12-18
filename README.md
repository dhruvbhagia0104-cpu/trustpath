# trustpath

**Find every way from GitHub Actions into your Azure, before an attacker does.**

Teams let GitHub workflows log into Azure without secrets, using OpenID Connect: Azure holds a *federated credential* that says "trust tokens from this repository/branch/environment". It's a big improvement over stored passwords. But the danger moves into the gap between two teams:

- the **GitHub side** decides *who can get a token*: which events start a workflow, whether it runs pull-request code, which branches anyone can push to, which environments need approval;
- the **Azure side** decides *what that token unlocks*: which subjects each credential trusts, and what roles the identity holds.

Neither side alone looks wrong. Together they can mean **"anyone on the internet can become Contributor on production"**.

trustpath reads both sides and maps every attack path, ranks them, and tells you the one change that closes each.

![Attack map](docs/map.png)

```
$ trustpath demo
Lumen Labs (demo): 12 open attack path(s), 6 defended (7 repos, 8 Azure identities)
  🟥 critical Anyone on the internet        docs-site      → gh-docs-publisher → Application.ReadWrite.All on Microsoft Graph
  🟥 critical Any member of the GitHub org  (a new repo)   → gh-platform-bootstrap → User Access Administrator on management group mg-lumen
  🟥 critical A compromised third-party action infra-live  → gh-infra-apply → Owner on subscription lumen-prod
  🟥 critical Anyone on the internet        web-portal     → gh-web-deploy → Contributor on resource group rg-web-prod
  🟧 high     Anyone with write access      infra-live     → gh-infra-plan → Owner on subscription lumen-prod
  …
```

## What it detects

**Ways in (GitHub side)**, grouped by who the attacker is:

| Attacker | How they get a token |
|---|---|
| Anyone on the internet | "Pwn requests": `pull_request_target` / `workflow_run` jobs that check out and run PR code. Script injection: `${{ github.event.comment.body }}` and friends inside `run:`. Comment-triggered checkouts of PRs. Only counted when the job has `id-token: write`. |
| Any org member | The org's OIDC subject template leaves out `repo`, so a brand-new repo produces the same subject as a trusted one. |
| Anyone with write access | They control the workflow file on any branch they push, so they can request a token for `pull_request`, any unprotected branch or tag, and any environment without reviewers. That includes environments that **don't exist yet**, because GitHub creates them on first use. |
| A compromised third-party action | Actions pinned to a tag instead of a SHA, running in jobs that can mint tokens. Environment reviewers don't help here: the hijacked action runs inside the approved deployment. |

**Trust (the seam)**: classic federated credentials (exact subject) and flexible ones (`claims['sub'] matches '…*'` wildcards).

**Impact (Azure side)**: Azure RBAC roles weighted by role and scope (Owner / User Access Administrator, Contributor, Key Vault, Storage data, AcrPush, AKS…, with production tags raising impact), plus Microsoft Graph application permissions that amount to **tenant takeover** (`Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`).

**Controls that hold**: branch protection with required reviews, environment reviewers, deployment-branch policies and tag rulesets are modelled. Blocked paths are shown as *defended*, so you can see which controls are doing real work.

Every path comes with its root causes, and the **Fix first** list ranks fixes by how many open paths each one closes.

## Use it

```bash
pip install -e .

trustpath demo                       # the bundled fictional company, Lumen Labs
trustpath serve                      # interactive dashboard at http://127.0.0.1:8766
```

### On your own org (read-only)

```bash
# GitHub: a token that can read repos, Actions settings, environments and branch protection
export GH_TOKEN=github_pat_…
trustpath collect github --org YOUR_ORG -o github.json

# Azure: `az login` as an account with Reader on the subscriptions + Directory Readers in Entra ID
trustpath collect azure -o azure.json

trustpath analyze --github github.json --azure azure.json --markdown report.md
trustpath serve
```

Both collectors only read. The Azure collector runs `az … list/show` commands and one Graph `GET`.

### As a pull-request guard

Catch a teammate adding a risky workflow *before* it merges:

```yaml
# .github/workflows/trustpath.yml
on:
  pull_request:
    paths: [".github/workflows/**"]
permissions:
  contents: read
  pull-requests: write
jobs:
  paths:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: dhruvbhagia0104-cpu/trustpath@main
        with:
          azure-snapshot: .github/trustpath/azure.json   # from `trustpath collect azure`
          repo-meta: .github/trustpath/repo.json         # visibility, protections, environments
          fail-on: critical
```

It analyses the workflows at the base and head of the PR against the same Azure snapshot and comments only the **new** paths:

> ### ⚠️ 1 new path(s) introduced
> 🟥 **CRITICAL**: Anyone on the internet → `web`: opens a pull request; the workflow checks out and runs the PR's code with base-repo privileges → token `repo:acme/web:ref:refs/heads/main` → Azure identity **gh-web-deploy** → Contributor on resource group rg-prod

An Azure snapshot describes your infrastructure, so keep it in a private repository or regenerate it in CI with a read-only identity rather than committing it to a public one.

## The dashboard

- **Attack map**: the GitHub world on the left, Azure on the right, and the federated credentials sitting on the seam where trust is granted. Point at any box to trace everything that flows through it, and filter by attacker type.
- **Step-by-step walkthrough** of any path: who, how they get in, the exact token subject, which credential accepts it, and what they can reach, with production resources marked.
- **Fix first**: root causes ranked by how many paths each fix closes. Point at a fix to light up its paths.
- `trustpath export-site _site` builds a static version. The included workflow publishes the demo to GitHub Pages.

## How it works

```
workflows.py    parse workflow YAML: triggers, id-token, environments, PR checkouts, injections, unpinned actions
oidc.py         for each attacker tier, which token subjects they can obtain (and which controls block them);
                parse classic + flexible federated credentials
azure.py        role / Graph-permission impact, scope breadth, production resources in reach
analyze.py      join: entry → subject → credential → identity → grant; score; root-cause findings; PR diff
collect_*.py    GitHub REST API, local checkouts, Azure CLI
```

Severity = impact of what's reached × how easy the attacker is to find (anyone on the internet > org member > compromised action > repo writer).

## Limitations

- The analysis models GitHub's documented OIDC behaviour. Reusable workflows, `job_workflow_ref` subjects and GitHub Enterprise issuers are only partly modelled.
- Script-injection and PR-checkout detection is pattern-based and can miss creative variants.
- Azure custom roles are scored as medium. Review their actions by hand.
- The Azure collector is exercised in tests against a simulated CLI. Run it with a read-only account first.

## Hardening this repo's own CI

Workflows reference actions by tag. Pin them to commit SHAs with [`pinact`](https://github.com/suzuki-shunsuke/pinact) (`pinact run`), and Dependabot keeps them current.

## License

MIT
