#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec python3 - "$@" <<'PY'
import re
import subprocess
import sys
from pathlib import Path


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def version(value):
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", value):
        sys.exit("Expected X.Y.Z")
    return tuple(map(int, value.split(".")))


if len(sys.argv) != 2:
    sys.exit("Usage: tool/release.sh X.Y.Z")
new = sys.argv[1]
number = version(new)
tag = "v" + new
if git("branch", "--show-current") != "main":
    sys.exit("Run on main in the release checkout or an isolated clone")
if git("status", "--porcelain", "--untracked-files=all"):
    sys.exit("Expected a clean checkout")
if git("tag", "--list", tag, tag + "+*"):
    sys.exit("Version already tagged")

log = Path("CHANGELOG.md").read_text()
sections = re.split(r"^## (.*)$", log, flags=re.M)
if (sections[1:2] != ["Unreleased"] or sections[1::2].count("Unreleased") != 1
        or not sections[2].strip() or new in sections[1::2]):
    sys.exit("Expected unique, nonempty Unreleased and no section for " + new)
if any(number <= version(old) for old in sections[3::2]):
    sys.exit("Version must increase")
log = re.sub(r"^## Unreleased$", f"## Unreleased\n\n## {new}", log, count=1, flags=re.M)
Path("CHANGELOG.md").write_text(log)
print(git("commit", "--only", "-m", "chore(release): " + tag, "--", "CHANGELOG.md"))
git("tag", "-a", tag, "-m", tag, "HEAD")
print(f"git push --atomic origin refs/heads/main refs/tags/{tag}")
PY
