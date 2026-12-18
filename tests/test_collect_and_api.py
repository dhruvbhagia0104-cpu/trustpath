import json

from fastapi.testclient import TestClient

from trustpath.cli import main, save_report
from trustpath.collect_azure import collect_azure
from trustpath.analyze import analyze
from trustpath.demo import demo_snapshot
from trustpath.server import create_app

GH = "https://token.actions.githubusercontent.com"
SUB = "11111111-1111-1111-1111-111111111111"


def fake_az(args):
    cmd = " ".join(args)
    table = {
        "account show": {"tenantId": "t1", "user": {"name": "me@contoso.com"}},
        "account list --all": [{"id": SUB, "name": "prod", "tenantId": "t1"}],
        "account management-group entities list": [],
        f"ad sp show --id 00000003-0000-0000-c000-000000000000": {"id": "graph-sp", "appRoles": [
            {"id": "role-app-rw", "value": "Application.ReadWrite.All"}]},
        "ad app list --all --query [].{id:id, appId:appId, name:displayName}": [
            {"id": "app-obj", "appId": "app-id", "name": "gh-deployer"}],
        "ad app federated-credential list --id app-obj": [
            {"name": "main", "issuer": GH, "subject": "repo:o/r:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"]}],
        "ad sp show --id app-id": {"id": "sp-obj"},
        "rest --method GET --url https://graph.microsoft.com/v1.0/servicePrincipals/sp-obj/appRoleAssignments":
            {"value": [{"resourceId": "graph-sp", "appRoleId": "role-app-rw"}]},
        f"identity list --subscription {SUB}": [],
        f"resource list --subscription {SUB}": [{"id": f"/subscriptions/{SUB}/resourceGroups/rg/providers/x/kv",
                                                 "name": "kv", "type": "Microsoft.KeyVault/vaults", "tags": {"env": "prod"}}],
        "role assignment list --assignee sp-obj --all": [{"roleDefinitionName": "Owner", "scope": f"/subscriptions/{SUB}"}],
    }
    if cmd not in table:
        raise RuntimeError(f"unexpected az {cmd}")
    return table[cmd]


def test_azure_collector_with_fake_cli():
    az = collect_azure(run=fake_az, log=lambda *_: None)
    assert az["notes"] == []
    [ident] = az["identities"]
    assert ident["id"] == "sp-obj" and ident["graph_permissions"] == ["Application.ReadWrite.All"]
    assert az["role_assignments"] == [{"principal_id": "sp-obj", "role": "Owner", "scope": f"/subscriptions/{SUB}"}]
    gh = {"org": "o", "repos": [{"name": "r", "visibility": "private", "workflows": {}}]}
    r = analyze({"name": "t", "github": gh, "azure": az})
    # main is unprotected -> any writer becomes subscription Owner
    assert any(p["tier"] == "writer" and p["grant"]["role"] == "Owner" for p in r["paths"])


def test_api_and_static_export(tmp_path):
    reports = tmp_path / "reports"
    r = analyze(demo_snapshot())
    save_report(r, reports)
    c = TestClient(create_app(reports))
    items = c.get("/api/reports.json").json()["reports"]
    assert items[0]["open_paths"] == r["summary"]["open_paths"]
    assert c.get(f"/api/reports/{items[0]['id']}.json").json()["org"] == "lumen-labs"
    assert c.get("/api/reports/..%2Fsecrets.json").status_code in (400, 404)
    out = tmp_path / "site"
    assert main(["--reports", str(reports), "export-site", str(out)]) == 0
    assert json.loads((out / "api" / "reports.json").read_text())["reports"]


def test_cli_fail_on(tmp_path):
    snap = tmp_path / "s.json"
    snap.write_text(json.dumps(demo_snapshot()))
    assert main(["--reports", str(tmp_path / "r"), "analyze", str(snap), "--fail-on", "critical"]) == 1
    assert main(["--reports", str(tmp_path / "r"), "analyze", str(snap), "--fail-on", "never"]) == 0
