import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import tempfile
import textwrap
import tomllib
import unittest
from contextlib import chdir
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/release.yaml").read_text()


class Release(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
            "GITHUB_REF_NAME": "v1.2.3", "GITHUB_SHA": "abc", "GITHUB_REPOSITORY": "example/core",
            "GITHUB_EVENT_NAME": "push", "GITHUB_REF_TYPE": "tag",
        }, clear=False))
        for key in list(os.environ):
            if key.startswith("GIT_") and not key.startswith("GIT_CONFIG_"):
                del os.environ[key]

    def test_prepare(self):
        def git(*args):
            return subprocess.check_output(["git", *args], text=True).strip()

        def prepare(version, success=False):
            result = subprocess.run(["tool/release.sh", version], text=True, capture_output=True)
            self.assertEqual(result.returncode == 0, success, result.stderr)
            return result.stdout

        git("init", "-q", "-b", "main")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.com")
        Path("tool").mkdir()
        shutil.copy(ROOT / "tool/release.sh", "tool")
        for name in ("Cargo.toml", "Cargo.lock", "fuzz/Cargo.lock", "plugins/easytier/Cargo.lock"):
            Path(name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, name)
        for member in tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["members"]:
            Path(member).mkdir(parents=True)
            shutil.copy(ROOT / member / "Cargo.toml", member)
        history = "\n\n### Features\n\n- Feature\n\n## 0.1.0\n\nOld  \n\n"
        log = Path("CHANGELOG.md")
        log.write_text("# Changelog\n\n## Unreleased" + history)
        git("add", ".")
        git("commit", "-qm", "init")
        new = "99.0.0"
        prepare("01.0.0")
        prepare("0.0.9")
        git("switch", "-qc", "dev")
        prepare(new)
        git("switch", "-q", "main")
        log.write_text("dirty")
        prepare(new)
        self.assertEqual(log.read_text(), "dirty")
        git("restore", "CHANGELOG.md")
        git("tag", "v98.0.0")
        prepare("98.0.0")
        git("tag", "v97.0.0+2")
        prepare("97.0.0")
        self.assertIn("git push --atomic", prepare(new, True))
        self.assertEqual(git("status", "--porcelain"), "")
        self.assertEqual(git("cat-file", "-t", "v" + new), "tag")
        self.assertEqual(git("rev-parse", "v" + new + "^{}"), git("rev-parse", "HEAD"))
        self.assertEqual(log.read_text(), "# Changelog\n\n## Unreleased\n\n## " + new + history)
        self.assertEqual(git("diff", "--name-only", "HEAD^", "HEAD"), "CHANGELOG.md")

    def test_historical_tag(self):
        self.fixtures()
        Path("CHANGELOG.md").write_text("## Unreleased\n## 2.0.0\nNew\n## 1.2.3\nOld")
        for tag in ("v1.2.3", "v1.2.3+2"):
            with patch.dict(os.environ, GITHUB_REF_NAME=tag):
                self.assertNotEqual(self.resolve().returncode, 0)
                with self.assertRaisesRegex(SystemExit, "current release"):
                    self.publish()
        self.assertFalse(self.writes)

    def resolve(self, **env):
        with patch.dict(os.environ, env):
            return subprocess.run(["python3", "-I", ROOT / "tool/publish.py", "--build-version"],
                                  capture_output=True, text=True)

    def test_tag_version(self):
        self.fixtures()
        self.assertNotEqual(self.resolve(GITHUB_REF_TYPE="branch").returncode, 0)
        self.assertEqual(self.resolve().returncode, 0)
        for tag in ("1.2.3", "v1.2.3+", "v1.2.3+2+3", "v1.2.3+３", "v01.2.3", "v1.2.4", "v1.2.3\n"):
            self.assertNotEqual(self.resolve(GITHUB_REF_NAME=tag).returncode, 0)
        for body in ("## 1.2.3\n", "## 1.2.3\na\n## 1.2.3\nb"):
            Path("CHANGELOG.md").write_text(body)
            self.assertNotEqual(self.resolve().returncode, 0)
            self.assertRaises(SystemExit, self.publish)

    def test_release_and_rebuild(self):
        shutil.copy(ROOT / "CHANGELOG.md", ".")
        for build in ("", "+2"):
            result = self.resolve(GITHUB_REF_NAME="v0.1.1" + build)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [
                "CONCORD_VERSION=0.1.1", "ASSET_VERSION=0.1.1" + build.replace("+", "."),
                "CONCORD_BUILD_ID=abc-0.1.1" + build.replace("+", ".")])

    def test_dispatch(self):
        os.environ["GITHUB_EVENT_NAME"] = "workflow_dispatch"
        self.assertEqual(self.resolve(INPUT_VERSION="2.3.4").stdout,
                         "CONCORD_VERSION=2.3.4\nASSET_VERSION=2.3.4\nCONCORD_BUILD_ID=abc-2.3.4\n")
        for value in ("", "2.3", "v2.3.4", "2.3.4+1", "1.02.3", "2.3.4\nX=bad", "$(false)", "２.3.4"):
            result = self.resolve(INPUT_VERSION=value)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")

    def test_package_version(self):
        body = WORKFLOW.split("      - name: Package\n")[1].split("run: |\n")[1].split("\n\n")[0]
        script = ["bash", "-eo", "pipefail", "-c", textwrap.dedent(body)]
        target = "x86_64-unknown-linux-gnu"
        dist = Path("dist")
        dist.mkdir()
        for file in ("LICENSE", "THIRD_PARTY_NOTICES.md", "dist/concord", "dist/lib.so"):
            Path(file).touch()
        manifest = dist / "dist.json"
        Path("CHANGELOG.md").write_text("## 2.3.4\nNew")
        result = self.resolve(GITHUB_REF_NAME="v2.3.4+2")
        self.assertEqual(result.returncode, 0, result.stderr)
        versions = dict(line.split("=") for line in result.stdout.splitlines())
        with patch.dict(os.environ, versions, TARGET=target, RUNNER_OS="Linux", EASYTIER="false"):
            for version in ("0.1.1", "2.3.4"):
                manifest.write_text(json.dumps(dict(version=version, core=dict(file="concord"),
                                                    tsnet=dict(file="lib.so"))))
                result = subprocess.run(script, capture_output=True)
                self.assertEqual(result.returncode == 0, version == "2.3.4", result.stderr)
        for suffix in ("", ".tar.gz"):
            self.assertTrue(Path(f"archives/concord-v{versions['CONCORD_VERSION']}.2-{target}{suffix}").is_file())

    def fixtures(self, build=""):
        os.environ["GITHUB_REF_NAME"] += build
        shutil.copy(ROOT / "Cargo.toml", ".")
        Path("CHANGELOG.md").write_text("## Unreleased\nFuture\n## 1.2.3\n$(false)\n## 1.2.30\nOld")
        shutil.copytree(ROOT / "assets", "assets")
        publish = WORKFLOW.split("\n  publish:", 1)[1]
        self.downloads = Path(re.search(r"^ +path: (\S+)$", publish, re.M)[1])
        self.downloads.mkdir(exist_ok=True)
        targets = re.findall(r"^ +target: (.*)$", WORKFLOW, re.M)
        self.assertEqual(len(set(targets)), 8)
        sums = []
        for target in targets:
            for suffix in ((".exe", ".zip") if "windows" in target else ("", ".tar.gz")):
                name = "concord-v1.2.3" + build.replace("+", ".") + "-" + target + suffix
                (self.downloads / name).write_bytes(name.encode())
                sums.append(hashlib.sha256(name.encode()).hexdigest() + "  " + name)
        (self.downloads / "SHA256SUMS").write_text("\n".join(sums) + "\n")
        self.releases = []
        self.writes = []
        self.partial = False

    def fake(self, cmd):
        self.assertEqual(cmd[0], "gh")
        if "/git/ref/" in cmd[2]:
            return b'{"object":{"type":"tag","sha":"def"}}'
        if "/git/tags/" in cmd[2]:
            return b'{"object":{"type":"commit","sha":"abc"}}'
        if "--paginate" in cmd:
            return json.dumps([self.releases])
        if len(cmd) == 3:
            return json.dumps(self.releases[0])
        self.writes.append(cmd)
        if "POST" in cmd:
            file = Path(cmd[-1])
            self.assertEqual(cmd[4], "https://uploads.github.com/repos/example/core/releases/1/assets?name=" + file.name)
            assets = self.releases[0]["assets"]
            if self.partial and assets:
                return
            assets.append(dict(name=file.name, state="uploaded", id=len(self.writes),
                               digest="sha256:" + hashlib.sha256(file.read_bytes()).hexdigest()))
        elif "DELETE" in cmd:
            assets = self.releases[0]["assets"]
            assets.remove(next(a for a in assets if cmd[4] == f"repos/example/core/releases/assets/{a['id']}"))
        elif "PATCH" in cmd:
            self.assertIn("make_latest=true", cmd)
            self.assertIn("draft=false", cmd)
            self.releases[0]["draft"] = False
        else:
            self.assertIn("draft=true", cmd)
            fields = dict(arg.split("=", 1) for arg in cmd if "=" in arg)
            fields.update(id=1, assets=[], draft=True)
            self.releases.append(fields)
            return json.dumps(fields)

    def publish(self):
        with patch("subprocess.check_output", self.fake):
            runpy.run_path(str(ROOT / "tool/publish.py"))

    def test_manual_workflow_guard(self):
        self.assertIn("if: github.event_name == 'push' && github.ref_type == 'tag'\n    needs: checksums", WORKFLOW)

    def test_manual_publish_guard(self):
        self.fixtures()
        with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch"):
            with self.assertRaisesRegex(SystemExit, "version tag push"):
                self.publish()
        self.assertFalse(self.writes)

    def test_guards(self):
        self.fixtures()
        extra = self.downloads / "unexpected"
        extra.touch()
        with self.assertRaisesRegex(SystemExit, "Unexpected release files"):
            self.publish()
        extra.unlink()
        file = next(self.downloads.glob("*.zip"))
        file.write_bytes(b"broken")
        self.assertRaises(SystemExit, self.publish)
        file.unlink()
        sums = self.downloads / "SHA256SUMS"
        sums.write_text("".join(line for line in sums.read_text().splitlines(True) if file.name not in line))
        self.assertRaises(SystemExit, self.publish)
        self.assertFalse(self.writes)

    def test_publish(self):
        self.fixtures()
        self.publish()
        release, = self.releases
        self.assertFalse(release["draft"])
        self.assertEqual(len(release["assets"]), 17)
        self.assertTrue(release["body"].startswith("$(false)\n"))
        self.assertNotIn("Old", release["body"])
        self.writes.clear()
        with self.assertRaises(SystemExit) as exit_info:
            self.publish()
        self.assertEqual(exit_info.exception.code, 0)
        self.assertFalse(self.writes)

    def test_repair(self):
        self.fixtures()
        self.publish()
        release, = self.releases
        assets = release["assets"]
        assets[0]["state"] = "starter"
        del assets[1]["digest"]
        assets[2]["digest"] = "sha256:bad"
        self.writes.clear()
        with self.assertRaises(SystemExit):
            self.publish()
        self.assertFalse(self.writes)
        release["draft"] = True
        broken = assets[:3]
        good = assets[3:]
        self.publish()
        self.assertEqual({c[4].split("/")[-1] for c in self.writes if "DELETE" in c},
                         {str(a["id"]) for a in broken})
        self.assertCountEqual([Path(c[-1]).name for c in self.writes if "POST" in c],
                              [a["name"] for a in broken])
        self.assertEqual(assets[:14], good)
        self.assertFalse(release["draft"])

    def test_changed_draft(self):
        self.fixtures()
        for sequence in (1, 2):
            self.releases.clear()
            self.writes.clear()
            reads = 0

            def changed(cmd):
                nonlocal reads
                result = self.fake(cmd)
                if cmd[-1].endswith("/releases/1"):
                    reads += 1
                    if reads == sequence:
                        return json.dumps(dict(self.releases[0], target_commitish="other"))
                return result

            with patch("subprocess.check_output", changed):
                self.assertRaises(SystemExit, runpy.run_path, str(ROOT / "tool/publish.py"))
            self.assertTrue(self.releases[0]["draft"])
            self.assertEqual(len(self.releases[0]["assets"]), 0 if sequence == 1 else 17)

    def test_resume(self):
        self.fixtures("+2")
        self.partial = True
        self.assertRaises(SystemExit, self.publish)
        release, = self.releases
        self.assertTrue(release["draft"])
        self.partial = False
        self.publish()
        self.assertFalse(release["draft"])
        self.assertEqual(release["name"], "v1.2.3")
        self.assertEqual(release["tag_name"], "v1.2.3+2")
        self.assertIn("Build 2.", release["body"])
        self.assertEqual(len(release["assets"]), 17)


if __name__ == "__main__":
    unittest.main()
