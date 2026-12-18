"""What an Azure identity can do once an attacker becomes it."""

from __future__ import annotations

from dataclasses import dataclass

IMPACT_POINTS = {"critical": 10, "high": 7, "medium": 4, "low": 1}

# role name -> (impact at resource-group scope, what it means in plain words)
ROLE_IMPACT: dict[str, tuple[str, str]] = {
    "Owner": ("critical", "full control, including granting itself or others any access"),
    "User Access Administrator": ("critical", "can grant any role to anyone, including itself"),
    "Role Based Access Control Administrator": ("critical", "can grant roles to anyone"),
    "Contributor": ("high", "can create, change or delete resources and read storage account keys"),
    "Key Vault Administrator": ("high", "can read and change every secret, key and certificate"),
    "Key Vault Secrets Officer": ("high", "can read and change every secret"),
    "Key Vault Secrets User": ("high", "can read every secret"),
    "Storage Blob Data Owner": ("high", "can read, change and delete all blob data"),
    "Storage Blob Data Contributor": ("high", "can read, change and delete all blob data"),
    "Storage Blob Data Reader": ("medium", "can read all blob data"),
    "AcrPush": ("high", "can push container images that production will pull and run"),
    "Azure Kubernetes Service Cluster Admin Role": ("high", "gets cluster-admin credentials for AKS"),
    "Azure Kubernetes Service RBAC Cluster Admin": ("high", "is cluster-admin inside AKS"),
    "Virtual Machine Contributor": ("high", "can run commands on virtual machines"),
    "Website Contributor": ("medium", "can change and redeploy web apps"),
    "SQL DB Contributor": ("medium", "can manage databases (not their data plane)"),
    "AcrPull": ("low", "can pull container images"),
    "Reader": ("low", "can read resource configuration"),
}

GRAPH_IMPACT: dict[str, tuple[str, str]] = {
    "RoleManagement.ReadWrite.Directory": ("critical", "can make itself Global Administrator: full tenant takeover"),
    "AppRoleAssignment.ReadWrite.All": ("critical", "can grant itself any Graph permission: tenant takeover"),
    "Application.ReadWrite.All": ("critical", "can add credentials to any app, then act as it: tenant takeover"),
    "Directory.ReadWrite.All": ("high", "can change users, groups and directory data"),
    "User.ReadWrite.All": ("high", "can change any user, including resetting profile data"),
    "Mail.Send": ("high", "can send email as anyone in the organisation"),
    "Group.ReadWrite.All": ("high", "can add members to any group, including privileged ones"),
    "User.Read.All": ("low", "can read every user's profile"),
}

SEV_ORDER = ["critical", "high", "medium", "low"]


def bump(sev: str, steps: int) -> str:
    i = max(0, min(len(SEV_ORDER) - 1, SEV_ORDER.index(sev) - steps))
    return SEV_ORDER[i]


def scope_kind(scope: str) -> str:
    s = scope.rstrip("/").lower()
    if s.startswith("/providers/microsoft.management/managementgroups/"):
        return "management_group"
    parts = s.split("/")
    if len(parts) == 3 and parts[1] == "subscriptions":
        return "subscription"
    if len(parts) == 5 and parts[3] == "resourcegroups":
        return "resource_group"
    return "resource"


SUB_NAMES: dict[str, str] = {}


def scope_label(scope: str) -> str:
    kind = scope_kind(scope)
    tail = scope.rstrip("/").split("/")[-1]
    if kind == "subscription":
        tail = SUB_NAMES.get(tail.lower(), tail)
    return {"management_group": f"management group {tail}", "subscription": f"subscription {tail}",
            "resource_group": f"resource group {tail}"}.get(kind, tail)


@dataclass
class Grant:
    identity_id: str
    role: str
    scope: str
    impact: str
    meaning: str
    resources: list[dict]
    kind: str = "rbac"   # rbac | graph

    @property
    def label(self) -> str:
        if self.kind == "graph":
            return f"{self.role} on Microsoft Graph"
        return f"{self.role} on {scope_label(self.scope)}"


def resources_under(scope: str, resources: list[dict], subscriptions: dict[str, str]) -> list[dict]:
    s = scope.rstrip("/").lower()
    if scope_kind(scope) == "management_group":
        mg = s.split("/")[-1]
        subs = {sid.lower() for sid, m in subscriptions.items() if (m or "").lower() == mg}
        return [r for r in resources if r["id"].lower().split("/")[2] in subs]
    return [r for r in resources if r["id"].lower() == s or r["id"].lower().startswith(s + "/")]


def grant_for(identity_id: str, role: str, scope: str, resources: list[dict],
              subscriptions: dict[str, str]) -> Grant:
    impact, meaning = ROLE_IMPACT.get(role, ("medium", "custom role: review its permissions"))
    under = resources_under(scope, resources, subscriptions)
    kind = scope_kind(scope)
    if kind in ("subscription", "management_group") and impact in ("high", "medium"):
        impact = bump(impact, 1)  # broad scope makes it worse
    if kind == "resource" and impact in ("critical",):
        impact = "high"
    prod = [r for r in under if (r.get("tags") or {}).get("env") == "prod"]
    if prod and impact == "medium":
        impact = "high"
    elif under and not prod and kind in ("resource", "resource_group") and impact != "critical":
        impact = bump(impact, -1)  # only non-production resources in reach
    return Grant(identity_id, role, scope, impact, meaning, under)


def graph_grant(identity_id: str, perm: str) -> Grant:
    impact, meaning = GRAPH_IMPACT.get(perm, ("medium", "Microsoft Graph application permission"))
    return Grant(identity_id, perm, "graph", impact, meaning, [], kind="graph")
