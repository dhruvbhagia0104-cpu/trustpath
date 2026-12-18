"""A realistic, fictional company used for demos and tests: Lumen Labs.

Every misconfiguration here mirrors something seen in real incidents and
public research; billing-api is the "done right" example.
"""

from __future__ import annotations

ORG = "lumen-labs"
SUB_PROD = "/subscriptions/6f1c2a54-9e3b-4d7a-8c21-0b5e9f4d3a17"
SUB_DEV = "/subscriptions/a93e7b10-4c5d-4f2e-9a18-7d6c5b4a3f29"
MG = "mg-lumen"


def _wf(text: str) -> str:
    return text.strip() + "\n"


WEB_DEPLOY = _wf("""
name: deploy
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - run: az webapp deploy --name app-web-prod --src-path dist.zip
""")

WEB_PREVIEW = _wf("""
name: pr-preview
on:
  pull_request_target:
    types: [opened, synchronize]
permissions:
  id-token: write
  contents: read
  pull-requests: write
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm run build
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - run: az webapp deployment slot create --name app-web-prod --slot pr-${{ github.event.number }}
""")

DOCS_TRIAGE = _wf("""
name: docs-bot
on:
  issue_comment:
    types: [created]
permissions:
  id-token: write
  issues: write
jobs:
  publish:
    if: startsWith(github.event.comment.body, '/publish')
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          echo "Publishing requested: ${{ github.event.comment.body }}"
          ./scripts/build-docs.sh
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.DOCS_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          allow-no-subscriptions: true
      - run: az storage blob upload-batch -d '$web' -s site --account-name stdocsdev
""")

INFRA_PLAN = _wf("""
name: terraform-plan
on:
  pull_request:
    paths: ["terraform/**"]
permissions:
  id-token: write
  contents: read
  pull-requests: write
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.PLAN_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - run: terraform -chdir=terraform init && terraform -chdir=terraform plan
""")

INFRA_APPLY = _wf("""
name: terraform-apply
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  apply:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.APPLY_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - run: terraform -chdir=terraform init && terraform -chdir=terraform apply -auto-approve
""")

DATA_RUN = _wf("""
name: run-pipeline
on:
  workflow_dispatch:
    inputs:
      dataset:
        required: true
permissions:
  id-token: write
  contents: read
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.DATA_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - run: python pipeline.py --dataset "${{ inputs.dataset }}"
""")

MOBILE_RELEASE = _wf("""
name: release
on:
  push:
    tags: ["v*"]
permissions:
  id-token: write
  contents: write
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.MOBILE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - uses: acme-devtools/sign-and-push@v2
        with:
          registry: acrlumenprod.azurecr.io
""")

PLATFORM_BOOTSTRAP = _wf("""
name: bootstrap-landing-zone
on:
  workflow_dispatch:
permissions:
  id-token: write
  contents: read
jobs:
  bootstrap:
    runs-on: ubuntu-latest
    environment: platform
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.PLATFORM_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          allow-no-subscriptions: true
      - run: ./bootstrap.sh
""")

BILLING_DEPLOY = _wf("""
name: deploy
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: azure/login@a457da9ea143d694b1b9c7c869ebb04ebe844ef5 # v2.3.0
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - run: az acr build -r acrlumenprod -t billing-api:${{ github.sha }} .
""")

BILLING_TEST = _wf("""
name: test
on: [pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - run: make test
""")


def _res(sub: str, rg: str, provider: str, name: str, prod: bool) -> dict:
    return {
        "id": f"{sub}/resourceGroups/{rg}/providers/{provider}/{name}",
        "name": name,
        "type": provider,
        "tags": {"env": "prod" if prod else "dev"},
    }


def demo_snapshot() -> dict:
    default_tpl = ["repo", "context"]
    repos = [
        {"name": "web-portal", "visibility": "public", "default_branch": "main",
         "oidc_sub_template": default_tpl,
         "branch_protection": {"main": {"required_reviews": 1}},
         "workflows": {".github/workflows/deploy.yml": WEB_DEPLOY,
                       ".github/workflows/pr-preview.yml": WEB_PREVIEW}},
        {"name": "docs-site", "visibility": "public", "default_branch": "main",
         "oidc_sub_template": default_tpl,
         "branch_protection": {"main": {"required_reviews": 1}},
         "workflows": {".github/workflows/docs-bot.yml": DOCS_TRIAGE}},
        {"name": "infra-live", "visibility": "private", "default_branch": "main",
         "oidc_sub_template": default_tpl,
         "branch_protection": {"main": {"required_reviews": 2}},
         "environments": {"production": {"required_reviewers": ["platform-leads"], "deployment_branches": ["main"]}},
         "workflows": {".github/workflows/terraform-plan.yml": INFRA_PLAN,
                       ".github/workflows/terraform-apply.yml": INFRA_APPLY}},
        {"name": "data-pipeline", "visibility": "private", "default_branch": "main",
         "oidc_sub_template": default_tpl,
         "workflows": {".github/workflows/run-pipeline.yml": DATA_RUN}},
        {"name": "mobile-app", "visibility": "private", "default_branch": "main",
         "oidc_sub_template": default_tpl,
         "branch_protection": {"main": {"required_reviews": 1}},
         "workflows": {".github/workflows/release.yml": MOBILE_RELEASE}},
        {"name": "platform-tools", "visibility": "private", "default_branch": "main",
         "branch_protection": {"main": {"required_reviews": 2}},
         "workflows": {".github/workflows/bootstrap.yml": PLATFORM_BOOTSTRAP}},
        {"name": "billing-api", "visibility": "private", "default_branch": "main",
         "oidc_sub_template": default_tpl,
         "branch_protection": {"main": {"required_reviews": 2}},
         "tag_protection": True,
         "environments": {"production": {"required_reviewers": ["billing-oncall"], "deployment_branches": ["main"]}},
         "workflows": {".github/workflows/deploy.yml": BILLING_DEPLOY,
                       ".github/workflows/test.yml": BILLING_TEST}},
    ]

    gh_issuer = "https://token.actions.githubusercontent.com"

    def fic(name, subject=None, expr=None):
        d = {"name": name, "issuer": gh_issuer, "audiences": ["api://AzureADTokenExchange"]}
        if expr:
            d["claimsMatchingExpression"] = {"value": expr, "languageVersion": 1}
        else:
            d["subject"] = subject
        return d

    identities = [
        {"id": "3f2a9c1e-0d4b-4e8a-9b6f-1c2d3e4f5a61", "name": "gh-web-deploy", "kind": "managed_identity",
         "federated_credentials": [fic("web-portal-main", f"repo:{ORG}/web-portal:ref:refs/heads/main")]},
        {"id": "8b7c6d5e-4f3a-4b2c-9d1e-0f9e8d7c6b52", "name": "gh-docs-publisher", "kind": "app",
         "federated_credentials": [fic("docs-site-main", f"repo:{ORG}/docs-site:ref:refs/heads/main")],
         "graph_permissions": ["Application.ReadWrite.All"]},
        {"id": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e83", "name": "gh-infra-plan", "kind": "app",
         "federated_credentials": [fic("infra-live-pr", f"repo:{ORG}/infra-live:pull_request")]},
        {"id": "d4e5f6a7-b8c9-4d0e-9f1a-2b3c4d5e6f94", "name": "gh-infra-apply", "kind": "app",
         "federated_credentials": [fic("infra-live-production", f"repo:{ORG}/infra-live:environment:production")]},
        {"id": "e7f8a9b0-c1d2-4e3f-8a4b-5c6d7e8f9a05", "name": "gh-data-runner", "kind": "managed_identity",
         "federated_credentials": [fic("data-pipeline-any-branch",
                                       expr=f"claims['sub'] matches 'repo:{ORG}/data-pipeline:ref:refs/heads/*'")]},
        {"id": "f0a1b2c3-d4e5-4f6a-9b7c-8d9e0f1a2b16", "name": "gh-mobile-release", "kind": "managed_identity",
         "federated_credentials": [fic("mobile-app-tags",
                                       expr=f"claims['sub'] matches 'repo:{ORG}/mobile-app:ref:refs/tags/v*'")]},
        {"id": "0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c27", "name": "gh-platform-bootstrap", "kind": "app",
         "federated_credentials": [fic("platform-env", f"repo_owner:{ORG}:environment:platform")]},
        {"id": "1b2c3d4e-5f6a-4b7c-9d8e-0f1a2b3c4d38", "name": "gh-billing-deploy", "kind": "managed_identity",
         "federated_credentials": [fic("billing-production", f"repo:{ORG}/billing-api:environment:production")]},
    ]

    resources = [
        _res(SUB_PROD, "rg-web-prod", "Microsoft.Web/sites", "app-web-prod", True),
        _res(SUB_PROD, "rg-web-prod", "Microsoft.KeyVault/vaults", "kv-web-prod", True),
        _res(SUB_PROD, "rg-web-prod", "Microsoft.Storage/storageAccounts", "stwebprod", True),
        _res(SUB_PROD, "rg-data-prod", "Microsoft.Storage/storageAccounts", "stdatalakeprod", True),
        _res(SUB_PROD, "rg-data-prod", "Microsoft.KeyVault/vaults", "kv-data-prod", True),
        _res(SUB_PROD, "rg-platform-prod", "Microsoft.ContainerRegistry/registries", "acrlumenprod", True),
        _res(SUB_PROD, "rg-platform-prod", "Microsoft.ContainerService/managedClusters", "aks-lumen-prod", True),
        _res(SUB_PROD, "rg-billing-prod", "Microsoft.Web/sites", "app-billing-prod", True),
        _res(SUB_PROD, "rg-billing-prod", "Microsoft.Sql/servers", "sql-billing-prod", True),
        _res(SUB_DEV, "rg-docs-dev", "Microsoft.Storage/storageAccounts", "stdocsdev", False),
    ]
    rg = lambda sub, name: f"{sub}/resourceGroups/{name}"  # noqa: E731
    role_assignments = [
        {"principal_id": "3f2a9c1e-0d4b-4e8a-9b6f-1c2d3e4f5a61", "role": "Contributor", "scope": rg(SUB_PROD, "rg-web-prod")},
        {"principal_id": "8b7c6d5e-4f3a-4b2c-9d1e-0f9e8d7c6b52", "role": "Storage Blob Data Contributor",
         "scope": f"{rg(SUB_DEV, 'rg-docs-dev')}/providers/Microsoft.Storage/storageAccounts/stdocsdev"},
        {"principal_id": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e83", "role": "Owner", "scope": SUB_PROD},
        {"principal_id": "d4e5f6a7-b8c9-4d0e-9f1a-2b3c4d5e6f94", "role": "Owner", "scope": SUB_PROD},
        {"principal_id": "e7f8a9b0-c1d2-4e3f-8a4b-5c6d7e8f9a05", "role": "Storage Blob Data Owner",
         "scope": f"{rg(SUB_PROD, 'rg-data-prod')}/providers/Microsoft.Storage/storageAccounts/stdatalakeprod"},
        {"principal_id": "e7f8a9b0-c1d2-4e3f-8a4b-5c6d7e8f9a05", "role": "Key Vault Secrets User",
         "scope": f"{rg(SUB_PROD, 'rg-data-prod')}/providers/Microsoft.KeyVault/vaults/kv-data-prod"},
        {"principal_id": "f0a1b2c3-d4e5-4f6a-9b7c-8d9e0f1a2b16", "role": "AcrPush",
         "scope": f"{rg(SUB_PROD, 'rg-platform-prod')}/providers/Microsoft.ContainerRegistry/registries/acrlumenprod"},
        {"principal_id": "0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c27", "role": "User Access Administrator",
         "scope": f"/providers/Microsoft.Management/managementGroups/{MG}"},
        {"principal_id": "1b2c3d4e-5f6a-4b7c-9d8e-0f1a2b3c4d38", "role": "AcrPush",
         "scope": f"{rg(SUB_PROD, 'rg-platform-prod')}/providers/Microsoft.ContainerRegistry/registries/acrlumenprod"},
        {"principal_id": "1b2c3d4e-5f6a-4b7c-9d8e-0f1a2b3c4d38", "role": "Website Contributor",
         "scope": f"{rg(SUB_PROD, 'rg-billing-prod')}/providers/Microsoft.Web/sites/app-billing-prod"},
    ]

    return {
        "name": "Lumen Labs (demo)",
        "github": {"org": ORG, "oidc_sub_template": ["repo_owner", "context"], "repos": repos},
        "azure": {
            "tenant": {"id": "7c1e2d3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f", "domain": "lumenlabs.onmicrosoft.com"},
            "subscriptions": [{"id": SUB_PROD.split("/")[-1], "name": "lumen-prod", "management_group": MG},
                              {"id": SUB_DEV.split("/")[-1], "name": "lumen-dev", "management_group": MG}],
            "identities": identities,
            "role_assignments": role_assignments,
            "resources": resources,
        },
    }
