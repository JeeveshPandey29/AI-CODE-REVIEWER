import pytest

from ai_code_reviewer.core.github_clone import parse_github_url


def test_parse_github_url_valid_variants() -> None:
    t1 = parse_github_url("https://github.com/octocat/hello-world")
    assert t1.owner == "octocat"
    assert t1.repo == "hello-world"
    assert t1.clone_url == "https://github.com/octocat/hello-world.git"
    assert t1.ref is None and t1.pull_number is None

    t2 = parse_github_url("https://github.com/octocat/hello-world/tree/feature/auth")
    assert t2.ref == "feature/auth"

    t3 = parse_github_url("https://github.com/octocat/hello-world/pull/42")
    assert t3.pull_number == 42

    t4 = parse_github_url("octocat/hello-world")
    assert t4.clone_url == "https://github.com/octocat/hello-world.git"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://github.com/a/b",
        "ssh://git@github.com/a/b.git",
        "file:///etc/passwd",
        "https://evil.com/a/b",
        "https://user:pass@github.com/a/b",
        "https://github.com/a/b/tree/--upload-pack=evil",
        "https://github.com/a/b/tree/../main",
        "https://github.com/a/b/pull/notanumber",
        "https://github.com/only-owner",
    ],
)
def test_parse_github_url_rejects_unsafe(bad_url: str) -> None:
    with pytest.raises(ValueError):
        parse_github_url(bad_url)
