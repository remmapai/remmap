"""Tests for incremental, verified standalone binary releases."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_binaries", ROOT / "scripts" / "release_binaries.py")
rb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rb)

ARM = "remmap-darwin-arm64"
COMMIT = "a" * 40
TAG = "v1.2.3"


class Crash(BaseException):
    pass


class FakeGitHub:
    def __init__(self):
        self.data = {}
        self.counter = 0
        self.commit = COMMIT
        self.job_list = []
        self.mutations = 0
        self.fail_at = None
        self.crash = False
        self.signed_subjects = set()

    def tag_commit(self, tag):
        return self.commit

    def open_release(self, tag):
        return {"tag_name": tag, "draft": False}

    def assets(self):
        return {
            name: {
                "id": item[0], "name": name, "size": len(item[1]), "state": "uploaded",
                "digest": "sha256:" + hashlib.sha256(item[1]).hexdigest(),
            }
            for name, item in self.data.items()
        }

    def download(self, asset, path):
        path.write_bytes(self.data[asset["name"]][1])

    def mutation(self):
        self.mutations += 1
        if self.fail_at == self.mutations:
            self.fail_at = None
            if self.crash:
                raise Crash()
            raise rb.ReleaseError("Simulated publication failure")

    def upload(self, path, name):
        self.mutation()
        assert name not in self.data
        assert name not in (rb.SUM, rb.SIG) or name not in self.data
        self.counter += 1
        self.data[name] = (self.counter, path.read_bytes())

    def rename(self, old, new):
        self.mutation()
        assert new not in self.data
        self.data[new] = self.data.pop(old)

    def delete(self, name):
        if name in self.data:
            self.mutation()
            del self.data[name]

    def jobs(self):
        return copy.deepcopy(self.job_list)


def binary(name, generation=1):
    kind, machine, _ = rb.SPECS[name]
    data = bytearray(128)
    if kind == "mach":
        data[:4] = bytes.fromhex("cffaedfe")
        struct.pack_into("<I", data, 4, machine)
    elif kind == "elf":
        data[:6] = bytes.fromhex("7f454c460201")
        struct.pack_into("<H", data, 18, machine)
    else:
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 60, 64)
        data[64:68] = b"PE\0\0"
        struct.pack_into("<H", data, 68, machine)
    data[100] = generation
    return bytes(data)


class Env:
    def __init__(self, root, monkeypatch):
        self.root = root
        self.gh = FakeGitHub()
        self.gh.data["remmap-1.2.3.cdx.json"] = (999, b"sbom")
        self.count = 0
        self.generation = 0
        for k, v in {
            "GITHUB_REPOSITORY": "remmapai/remmap",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_SHA": "b" * 40,
            "TAG": TAG,
        }.items():
            monkeypatch.setenv(k, v)
        monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
        monkeypatch.delenv("GITHUB_OUTPUT", raising=False)

        env = self

        class TestPublisher(rb.Publisher):
            def signature(self, sums, sig):
                return sig.read_bytes() == b"signed:" + rb.digest(sums).encode()

            def attestations(self, path, name, predicate, retry=False):
                key = (Path(path).name, rb.digest(path))
                # Downloaded metadata may use pending or previous asset names.
                key = ("checksum" if name == rb.SUM else name, rb.digest(path))
                rb.require(
                    (*key, predicate, self.tag, self.commit) in env.gh.signed_subjects,
                    f"Unverified asset: {name}",
                )

        self.cls = TestPublisher

    def new_run(self, missing=(), failed=()):
        self.count += 1
        self.generation += 1
        root = self.root / f"run-{self.count}"
        root.mkdir()
        self.current = root
        jobs = {}
        for name in rb.SPECS:
            for index, (job_name, artifact, kind, label) in enumerate(rb.candidates(name)):
                if kind == "primary":
                    success = name not in missing
                    if name in failed:
                        success = False
                    smoke = "Smoke-test binary (Windows)" if name.endswith(".exe") else "Smoke-test binary (Unix)"
                    steps = [
                        "Checkout repository", "Verify source matches the target release tag",
                        "Build single-file executable", smoke, "Record verified source",
                        "Upload binary artifact",
                    ]
                    job = {
                        "name": job_name, "labels": [label], "status": "completed",
                        "conclusion": "success" if success else ("failure" if name in failed else "cancelled"),
                        "runner_id": 1 if success or name in failed else 0,
                        "runner_name": "GitHub Actions" if success or name in failed else "",
                        "steps": [{"name": s, "conclusion": "success"} for s in steps]
                        if success or name in failed else [],
                    }
                    jobs[job_name] = job
                    if success:
                        d = root / "downloaded-binaries" / artifact
                        d.mkdir(parents=True)
                        (d / name).write_bytes(binary(name, self.generation))
                        (d / (name + ".source.json")).write_text(json.dumps({
                            "binary": name, "sha256": rb.digest(d / name),
                            "commit": COMMIT, "tag": TAG,
                        }))
                else:
                    jobs[job_name] = {
                        "name": job_name, "labels": [label], "status": "completed",
                        "conclusion": "skipped", "runner_id": None, "runner_name": None, "steps": [],
                    }
        self.gh.job_list = list(jobs.values())
        return self.cls(root, self.gh)

    def sign(self, p):
        state = json.loads((p.work / "state.json").read_text())
        if not state["changed"]:
            return
        sums = p.target / rb.SUM
        (p.target / rb.SIG).write_bytes(b"signed:" + rb.digest(sums).encode())
        for line in (p.work / "attestation-subjects.txt").read_text().splitlines():
            digest, name = line.split()
            key = "checksum" if name == rb.SUM else name
            for predicate in (rb.SLSA, rb.ASSOCIATION):
                self.gh.signed_subjects.add((key, digest, predicate, p.tag, p.commit))

    def execute(self, **kwargs):
        p = self.new_run(**kwargs)
        p.prepare()
        self.sign(p)
        p.finish()
        return p

    def assert_consistent(self, expected=None):
        data = self.gh.data
        assert data["remmap-1.2.3.cdx.json"] == (999, b"sbom")
        assert not (set(data) & rb.TEMP)
        binaries = set(data) & set(rb.SPECS)
        if expected is not None:
            assert binaries == set(expected)
        if not binaries:
            assert rb.SUM not in data and rb.SIG not in data
            return
        checks = self.lines()
        assert set(checks) == binaries
        for name in binaries:
            assert checks[name] == hashlib.sha256(data[name][1]).hexdigest()
        sums_hash = hashlib.sha256(data[rb.SUM][1]).hexdigest()
        assert data[rb.SIG][1] == b"signed:" + sums_hash.encode()

    def lines(self):
        return {
            line.split()[1]: line.split()[0]
            for line in self.gh.data[rb.SUM][1].decode().splitlines()
        }


@pytest.fixture
def env(tmp_path, monkeypatch):
    return Env(tmp_path, monkeypatch)


PARTIAL = set(rb.SPECS) - {ARM}


def test_partial_retry_and_incremental_completion(env):
    env.execute(missing=[ARM])
    env.assert_consistent(PARTIAL)
    before = copy.deepcopy(env.gh.data)

    env.execute(missing=[ARM])
    assert env.gh.data == before

    env.execute()
    env.assert_consistent(set(rb.SPECS))
    for name in PARTIAL:
        assert env.gh.data[name] == before[name]

    complete = copy.deepcopy(env.gh.data)
    env.execute()
    assert env.gh.data == complete


def test_full_release(env):
    env.execute()
    env.assert_consistent(set(rb.SPECS))


def test_actual_build_failure_publishes_nothing(env):
    with pytest.raises(rb.ReleaseError, match="build failure"):
        env.execute(failed=["remmap-linux-x86_64"])
    env.assert_consistent(set())


@pytest.mark.parametrize("corruption", ["architecture", "source", "artifact", "smoke"])
def test_unverified_new_binary_is_rejected(env, corruption):
    p = env.new_run()
    d = p.root / "downloaded-binaries" / "binary-remmap-linux-x86_64"
    path = d / "remmap-linux-x86_64"
    if corruption == "architecture":
        path.write_bytes(binary("remmap-linux-arm64"))
        meta = json.loads((d / (path.name + ".source.json")).read_text())
        meta["sha256"] = rb.digest(path)
        (d / (path.name + ".source.json")).write_text(json.dumps(meta))
    elif corruption == "source":
        meta = json.loads((d / (path.name + ".source.json")).read_text())
        meta["commit"] = "c" * 40
        (d / (path.name + ".source.json")).write_text(json.dumps(meta))
    elif corruption == "artifact":
        path.unlink()
    else:
        job = next(j for j in env.gh.job_list if j["name"] == "Build (remmap-linux-x86_64)")
        next(s for s in job["steps"] if s["name"] == "Smoke-test binary (Unix)")["conclusion"] = "failure"
    with pytest.raises(rb.ReleaseError):
        p.prepare()
    env.assert_consistent(set())


@pytest.mark.parametrize("asset", ["remmap-linux-x86_64", rb.SUM, rb.SIG])
def test_tampered_existing_release_is_not_changed(env, asset):
    env.execute(missing=[ARM])
    ident, data = env.gh.data[asset]
    if asset == rb.SUM:
        data = data.replace(data[:1], b"f" if data[:1] != b"f" else b"e", 1)
    else:
        data = data + b"tampered"
    env.gh.data[asset] = (ident, data)
    before = copy.deepcopy(env.gh.data)
    with pytest.raises(rb.ReleaseError):
        env.execute()
    assert env.gh.data == before


def test_missing_attestation_prevents_publication(env):
    p = env.new_run()
    p.prepare()
    env.sign(p)
    env.gh.signed_subjects.clear()
    with pytest.raises(rb.ReleaseError):
        p.finish()
    env.assert_consistent(set())


def test_moved_tag_prevents_publication(env):
    p = env.new_run()
    p.prepare()
    env.sign(p)
    env.gh.commit = "c" * 40
    moved = env.cls(p.root, env.gh)
    with pytest.raises(rb.ReleaseError, match="tag moved"):
        moved.finish()
    env.assert_consistent(set())


@pytest.mark.parametrize("incremental", [False, True])
@pytest.mark.parametrize("crash", [False, True])
def test_interrupted_publication_recovers(tmp_path, monkeypatch, incremental, crash):
    # Initial: two pending metadata files, five binaries, two renames.
    # Incremental: two pending metadata files, one binary, four renames, two cleanup deletions.
    operations = 9
    for fail_at in range(1, operations + 1):
        root = tmp_path / str(fail_at)
        root.mkdir()
        e = Env(root, monkeypatch)
        if incremental:
            e.execute(missing=[ARM])
        before = copy.deepcopy(e.gh.data)
        p = e.new_run()
        p.prepare()
        e.sign(p)
        e.gh.fail_at = e.gh.mutations + fail_at
        e.gh.crash = crash
        try:
            p.finish()
        except (Crash, rb.ReleaseError):
            pass
        else:
            pytest.fail("Expected simulated interruption")
        for name in set(before) & set(rb.SPECS):
            assert e.gh.data[name] == before[name]

        recovery = e.new_run(missing=[ARM])
        recovery.work.mkdir()
        recovery.recover()
        e.assert_consistent()
        for name in set(before) & set(rb.SPECS):
            assert e.gh.data[name] == before[name]

        e.execute()
        e.assert_consistent(set(rb.SPECS))


def test_publishing_from_another_branch_is_rejected(env, monkeypatch):
    monkeypatch.setenv("GITHUB_REF", "refs/heads/untrusted")
    with pytest.raises(rb.ReleaseError, match="only run from main"):
        env.new_run()


def test_workflow_preserves_retry_inputs_and_verification(env):
    yaml = pytest.importorskip("yaml")
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "binaries.yml").read_text())
    triggers = workflow.get("on", workflow.get(True))
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert set(inputs) == {"release_tag", "macos_fallback"}
    matrix = workflow["jobs"]["build"]["strategy"]["matrix"]["include"]
    assert [m for m in matrix if m["asset"] == ARM] == [
        {"os": "macos-26", "asset": ARM, "ext": ""}
    ]
    # Every platform has one primary build, matching the publisher's selection rules.
    assert all(not m.get("alternate") for m in matrix)
    expected = sorted((name.removesuffix(".exe"), spec[2]) for name, spec in rb.SPECS.items())
    assert sorted((m["asset"], m["os"]) for m in matrix) == expected
    for job in workflow["jobs"].values():
        assert "self-hosted" not in str(job["runs-on"])
        for step in job["steps"]:
            if "run" in step and step.get("shell") != "pwsh":
                subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)
            if "uses" in step:
                assert len(step["uses"].split("@")[1]) == 40
    names = [s["name"] for s in workflow["jobs"]["build"]["steps"]]
    assert "Verify source matches the target release tag" in names
    assert "Smoke-test binary (Unix)" in names
    assert "Smoke-test binary (Windows)" in names
