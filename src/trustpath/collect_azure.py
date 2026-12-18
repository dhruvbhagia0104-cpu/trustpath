"""Collect the Azure side of a snapshot with the Azure CLI (`az login` first).

Read-only: it only runs `list`/`show` commands. Needs Reader on the subscriptions
and permission to read applications / service principals in Entra ID
(e.g. the Directory Readers role).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Callable

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"

Runner = Callable[[list[str]], object]


def az_runner(args: list[str]):
    if not shutil.which("az"):
        raise RuntimeError("Azure CLI (`az`) not found. Install it and run `az login`.")
    p = subprocess.run(["az", *args, "-o", "json"], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"az {' '.join(args)} failed: {p.stderr.strip()[-400:]}")
    return json.loads(p.stdout or "null")


def _try(run: Runner, args: list[str], notes: list[str], default=None):
    try:
        return run(args)
    except Exception as e:  # keep going with partial data
        notes.append(str(e)[:300])
        return default


def collect_azure(run: Runner = az_runner, subscriptions: list[str] | None = None, log=print) -> dict:
    notes: list[str] = []
    account = run(["account", "show"])
    tenant = {"id": account.get("tenantId"), "domain": (account.get("user") or {}).get("name", "")}

    subs = [s for s in run(["account", "list", "--all"]) if s.get("tenantId") == tenant["id"]]
    if subscriptions:
        subs = [s for s in subs if s["id"] in subscriptions or s["name"] in subscriptions]
    mg_of: dict[str, str | None] = {s["id"]: None for s in subs}
    for ent in _try(run, ["account", "management-group", "entities", "list"], notes, []) or []:
        if ent.get("type", "").endswith("/subscriptions") and ent.get("name") in mg_of:
            parent = (ent.get("parent") or {}).get("id", "")
            mg_of[ent["name"]] = parent.rstrip("/").split("/")[-1] or None

    identities: list[dict] = []

    # Graph app-role id -> permission name
    graph_sp = _try(run, ["ad", "sp", "show", "--id", GRAPH_APP_ID], notes, {}) or {}
    graph_roles = {r["id"]: r["value"] for r in graph_sp.get("appRoles", [])}

    # 1) App registrations with federated credentials
    log("  app registrations")
    for app in _try(run, ["ad", "app", "list", "--all", "--query",
                          "[].{id:id, appId:appId, name:displayName}"], notes, []) or []:
        fics = _try(run, ["ad", "app", "federated-credential", "list", "--id", app["id"]], notes, []) or []
        if not fics:
            continue
        sp = _try(run, ["ad", "sp", "show", "--id", app["appId"]], notes, None)
        if not sp:
            notes.append(f"app {app['name']} has federated credentials but no service principal")
            continue
        perms = []
        assignments = _try(run, ["rest", "--method", "GET", "--url",
                                 f"https://graph.microsoft.com/v1.0/servicePrincipals/{sp['id']}/appRoleAssignments"],
                           notes, {}) or {}
        for a in assignments.get("value", []):
            if a.get("resourceId") == graph_sp.get("id") and a.get("appRoleId") in graph_roles:
                perms.append(graph_roles[a["appRoleId"]])
        identities.append({"id": sp["id"], "name": app["name"], "kind": "app", "app_id": app["appId"],
                           "federated_credentials": fics, "graph_permissions": perms})

    # 2) User-assigned managed identities with federated credentials
    resources: list[dict] = []
    for s in subs:
        log(f"  subscription {s['name']}")
        for mi in _try(run, ["identity", "list", "--subscription", s["id"]], notes, []) or []:
            fics = _try(run, ["identity", "federated-credential", "list", "--identity-name", mi["name"],
                              "--resource-group", mi["resourceGroup"], "--subscription", s["id"]], notes, []) or []
            if fics:
                identities.append({"id": mi["principalId"], "name": mi["name"], "kind": "managed_identity",
                                   "resource_id": mi["id"], "federated_credentials": fics, "graph_permissions": []})
        for r in _try(run, ["resource", "list", "--subscription", s["id"]], notes, []) or []:
            resources.append({"id": r["id"], "name": r["name"], "type": r["type"], "tags": r.get("tags") or {}})

    # 3) Role assignments of those identities (all scopes, including inherited)
    role_assignments = []
    for ident in identities:
        for ra in _try(run, ["role", "assignment", "list", "--assignee", ident["id"], "--all"], notes, []) or []:
            role_assignments.append({"principal_id": ident["id"], "role": ra.get("roleDefinitionName"),
                                     "scope": ra.get("scope")})

    return {
        "tenant": tenant,
        "subscriptions": [{"id": s["id"], "name": s["name"], "management_group": mg_of.get(s["id"])} for s in subs],
        "identities": identities,
        "role_assignments": role_assignments,
        "resources": resources,
        "notes": notes,
    }
