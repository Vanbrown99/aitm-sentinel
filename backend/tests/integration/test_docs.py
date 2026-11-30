import re

from app.core.config import PROJECT_ROOT

DOCS = PROJECT_ROOT / "docs"
FENCE = re.compile(r"```.*?```", re.S)
LINK = re.compile(r"\]\(([^)\s]+)\)")


def test_every_api_path_is_documented(client):
    documented = (DOCS / "API.md").read_text(encoding="utf-8")
    paths = client.get("/openapi.json").json()["paths"]
    # Another test registers a throwaway "/api/_boom" route on the shared app; underscore paths are never real endpoints.
    missing = [p for p in paths if not p.startswith("/api/_") and f"`{p}`" not in documented]
    assert not missing, f"Add these endpoints to docs/API.md: {missing}"


def test_relative_links_in_documentation_resolve():
    files = [PROJECT_ROOT / "README.md", PROJECT_ROOT / "CHANGELOG.md", PROJECT_ROOT / "extension" / "README.md",
             *DOCS.rglob("*.md")]
    broken = []
    for file in files:
        text = FENCE.sub("", file.read_text(encoding="utf-8"))
        for target in LINK.findall(text):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            if not (file.parent / target.split("#")[0]).resolve().exists():
                broken.append(f"{file.relative_to(PROJECT_ROOT)} -> {target}")
    assert not broken, broken
