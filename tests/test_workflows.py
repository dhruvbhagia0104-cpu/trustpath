from trustpath.workflows import parse_workflow

PWN = """
on: pull_request_target
permissions:
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm test
"""

INJECT = """
on:
  issues:
    types: [opened]
jobs:
  triage:
    permissions:
      id-token: write
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
"""

SAFE = """
on:
  pull_request_target:
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/labeler@8558fd74291d67161a8a78ce36a881fa63b766a9
      - uses: some-org/thing@0123456789abcdef0123456789abcdef01234567
"""


def test_on_key_and_pwn_request():
    [job] = parse_workflow("pwn.yml", PWN)
    assert "pull_request_target" in job.triggers  # YAML `on:` parsed as True is handled
    assert job.id_token and job.pwn_request
    assert job.external_exec_reasons == ["pwn-request"]


def test_script_injection_and_job_level_permissions():
    [job] = parse_workflow("i.yml", INJECT)
    assert job.id_token
    assert job.injections == ["${{ github.event.issue.title }}"]


def test_safe_workflow_no_token_pinned_actions():
    [job] = parse_workflow("s.yml", SAFE)
    assert not job.id_token and not job.pwn_request and not job.unpinned_third_party


def test_unpinned_third_party_detected_first_party_ignored():
    wf = "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n" \
         "      - uses: actions/checkout@v4\n      - uses: azure/login@v2\n      - uses: evil/tool@v1\n"
    [job] = parse_workflow("u.yml", wf)
    assert job.id_token and job.azure_login
    assert job.unpinned_third_party == ["evil/tool@v1"]


def test_garbage_yaml_is_ignored():
    assert parse_workflow("bad.yml", "on: [push\n  jobs:") == []
