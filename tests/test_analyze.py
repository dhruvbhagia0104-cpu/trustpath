import copy

from trustpath.analyze import analyze, diff_reports
from trustpath.demo import demo_snapshot


def _open(r):
    return [p for p in r["paths"] if p["severity"] != "defended"]


def test_demo_finds_the_classic_paths():
    r = analyze(demo_snapshot())
    keys = {(p["tier"], p["repo"], p["identity"]["name"]) for p in _open(r)}
    assert ("external", "web-portal", "gh-web-deploy") in keys          # pwn request
    assert ("external", "docs-site", "gh-docs-publisher") in keys       # script injection
    assert ("writer", "infra-live", "gh-infra-plan") in keys            # FIC trusts pull_request
    assert ("org_member", "(a new repo)", "gh-platform-bootstrap") in keys  # org template w/o repo
    assert ("supply_chain", "mobile-app", "gh-mobile-release") in keys  # unpinned action
    assert r["summary"]["worst"] == "critical"


def test_secure_repo_only_has_defended_paths():
    r = analyze(demo_snapshot())
    billing = [p for p in r["paths"] if p["repo"] == "billing-api"]
    assert billing and all(p["severity"] == "defended" for p in billing)
    assert all("billing-oncall" in p["blocked_by"] for p in billing)


def test_tenant_takeover_is_critical_and_explained():
    r = analyze(demo_snapshot())
    p = next(p for p in r["paths"] if p["grant"] and p["grant"]["kind"] == "graph" and p["tier"] == "external")
    assert p["severity"] == "critical"
    rules = {f["rule"] for f in r["findings"] if f["id"] in p["causes"]}
    assert {"script-injection", "graph-permission"} <= rules


def test_fixing_the_workflow_closes_the_path():
    snap = demo_snapshot()
    fixed = copy.deepcopy(snap)
    web = next(r for r in fixed["github"]["repos"] if r["name"] == "web-portal")
    web["workflows"][".github/workflows/pr-preview.yml"] = web["workflows"][".github/workflows/pr-preview.yml"] \
        .replace("pull_request_target", "pull_request")
    d = diff_reports(analyze(snap), analyze(fixed))
    assert any(p["repo"] == "web-portal" and p["tier"] == "external" for p in d["closed"])
    assert not d["new"]


def test_no_creds_means_no_paths():
    snap = demo_snapshot()
    for i in snap["azure"]["identities"]:
        i["federated_credentials"] = []
    assert analyze(snap)["paths"] == []
