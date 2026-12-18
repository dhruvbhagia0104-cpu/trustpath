from trustpath.oidc import (branch_push_barrier, environment_barrier, parse_fedcred, render_subject)


def test_subject_templates():
    assert render_subject(["repo", "context"], "o", "r", "pull_request") == "repo:o/r:pull_request"
    assert render_subject(["repo_owner", "context"], "o", "r", "environment:prod") == "repo_owner:o:environment:prod"


def test_exact_and_flexible_credentials():
    exact = parse_fedcred("id", {"name": "a", "issuer": "https://token.actions.githubusercontent.com",
                                 "subject": "repo:o/r:ref:refs/heads/main"})
    assert exact.accepts("repo:o/r:ref:refs/heads/main")
    assert not exact.accepts("repo:o/r:ref:refs/heads/dev")
    flex = parse_fedcred("id", {"name": "b", "issuer": "https://token.actions.githubusercontent.com",
                                "claimsMatchingExpression": {"value": "claims['sub'] matches 'repo:o/*:ref:refs/heads/*'"}})
    assert flex.flexible and flex.accepts("repo:o/anything:ref:refs/heads/x")
    assert not flex.accepts("repo:other/r:ref:refs/heads/x")


def test_branch_and_environment_barriers():
    repo = {"branch_protection": {"main": {"required_reviews": 2}, "release/*": {"required_reviews": 1}},
            "environments": {"prod": {"required_reviewers": ["leads"]},
                             "staging": {"required_reviewers": [], "deployment_branches": ["main"]},
                             "dev": {}}}
    assert branch_push_barrier(repo, "main")
    assert branch_push_barrier(repo, "release/1.0")
    assert branch_push_barrier(repo, "feature") is None
    assert "approval" in environment_barrier(repo, "prod")
    assert "protected branches" in environment_barrier(repo, "staging")
    assert environment_barrier(repo, "dev") is None
    assert environment_barrier(repo, "does-not-exist") is None  # auto-created on first use
