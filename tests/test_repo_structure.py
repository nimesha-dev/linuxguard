"""Phase 1 sanity test: the documents and skeleton files promised by the roadmap exist."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_FILES = [
    "README.md",
    "ROADMAP.md",
    "SECURITY.md",
    "LICENSE",
    ".gitignore",
    ".env.example",
    "docs/README.md",
    "docs/threat-model.md",
    "docs/scope.md",
    "docs/event-schema.md",
    "docs/architecture.md",
    "docs/test-plan.md",
    "docs/research-notes.md",
    "results/README.md",
]


def test_required_files_exist():
    missing = [name for name in REQUIRED_FILES if not (ROOT / name).is_file()]
    assert not missing, f"Missing files: {missing}"


def test_env_example_exists():
    # Only the example file belongs in the repository (the real .env is git-ignored).
    assert (ROOT / ".env.example").is_file()
