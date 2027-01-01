#!/usr/bin/env python3
"""Publish verified standalone binaries and add missing platforms incrementally."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

SUM = "SHA256SUMS.txt"
SIG = "SHA256SUMS.txt.sigstore.json"
PSUM = "SHA256SUMS.pending.txt"
PSIG = "SHA256SUMS.pending.txt.sigstore.json"
OSUM = "SHA256SUMS.previous.txt"
OSIG = "SHA256SUMS.previous.txt.sigstore.json"
TEMP = {PSUM, PSIG, OSUM, OSIG}
META = TEMP | {SUM, SIG}
ISSUER = "https://token.actions.githubusercontent.com"
SLSA = "https://slsa.dev/provenance/v1"
ASSOCIATION = "https://github.com/remmapai/remmap/attestations/binary-release/v1"

SPECS = {
    "remmap-darwin-arm64": ("mach", 0x0100000C, "macos-26-intel"),
    "remmap-darwin-x86_64": ("mach", 0x01000007, "macos-26-intel"),
    "remmap-linux-arm64": ("elf", 183, "ubuntu-24.04-arm"),
    "remmap-linux-x86_64": ("elf", 62, "ubuntu-24.04"),
    "remmap-windows-x86_64.exe": ("pe", 0x8664, "windows-latest"),
}
MANAGED = set(SPECS) | META


class ReleaseError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ReleaseError(message)


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(args, input_data=None, check=True, binary=False):
    p = subprocess.run(args, input=input_data, capture_output=True)
    if check and p.returncode:
        raise ReleaseError(
            "Command failed: " + " ".join(str(a) for a in args[:5]) + "\n"
            + p.stderr.decode("utf-8", "replace")[-2000:]
            + p.stdout.decode("utf-8", "replace")[-1000:]
        )
    if not check:
        return p
    return p.stdout if binary else p.stdout.decode("utf-8")


def verify_binary(path, name):
    require(path.is_file() and not path.is_symlink(), f"Missing or invalid binary: {name}")
    with open(path, "rb") as f:
        data = f.read(4096)
    require(len(data) > 64, f"Binary is too short: {name}")
    kind, machine, _ = SPECS[name]
    try:
        if kind == "mach":
            require(data[:4].hex() == "cffaedfe", f"Invalid Mach-O binary: {name}")
            actual = struct.unpack_from("<I", data, 4)[0]
        elif kind == "elf":
            require(data[:6].hex() == "7f454c460201", f"Invalid ELF binary: {name}")
            actual = struct.unpack_from("<H", data, 18)[0]
        else:
            require(data[:2] == b"MZ", f"Invalid PE binary: {name}")
            offset = struct.unpack_from("<I", data, 60)[0]
            require(data[offset:offset + 4] == b"PE" + bytes(2), f"Invalid PE binary: {name}")
            actual = struct.unpack_from("<H", data, offset + 4)[0]
    except struct.error as exc:
        raise ReleaseError(f"Invalid binary header: {name}") from exc
    require(actual == machine, f"Wrong architecture: {name}")
    print(f"{name}: verified {kind} architecture")


def checksum_text(directory):
    return "".join(
        f"{digest(directory / name)}  {name}\n"
        for name in sorted(SPECS)
        if (directory / name).is_file()
    )


def parse_checksums(path):
    result = {}
    try:
        text = path.read_text(encoding="ascii")
    except UnicodeError as exc:
        raise ReleaseError("Invalid checksum file encoding") from exc
    for line in text.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        require(m is not None, "Invalid checksum entry")
        value, name = m.groups()
        require(name in SPECS and name not in result, f"Unexpected checksum entry: {name}")
        result[name] = value
    require(bool(result), "Empty checksum file")
    return result


def step_results(job):
    return {s["name"]: s.get("conclusion") for s in job.get("steps", [])}


def unavailable(job):
    return (
        job.get("conclusion") == "cancelled"
        and not job.get("runner_id")
        and not job.get("runner_name")
        and not job.get("steps")
    )


def candidates(name):
    asset = name.removesuffix(".exe")
    if name == "remmap-darwin-arm64":
        result = [("Build (remmap-darwin-x86_64)", "binary-" + asset, "shared-arm", SPECS[name][2])]
    else:
        result = [(f"Build ({asset})", "binary-" + asset, "primary", SPECS[name][2])]
    if name.startswith("remmap-darwin-"):
        result.append((
            "Fallback macOS builds (macos-15-intel)",
            "intel-fallback-binary-" + asset,
            "shared-arm" if name.endswith("arm64") else "primary",
            "macos-15-intel",
        ))
        result.append((
            "Fallback macOS builds (xcode-27)",
            "fallback-binary-" + asset,
            "arm" if name.endswith("arm64") else "intel",
            "xcode-27",
        ))
    return result


def candidate_status(job, kind, name):
    if job is None:
        raise ReleaseError(f"Missing build job record for {name}")
    steps = step_results(job)
    conclusion = job.get("conclusion")
    if conclusion == "skipped":
        return "skipped"
    if unavailable(job):
        return "unavailable"
    if kind == "shared-arm":
        required = [
            "Checkout repository",
            "Build arm64 binary",
            "Smoke-test arm64 binary (universal build)",
            "Extract and verify arm64 binary",
            "Record verified source (arm64)",
            "Upload arm64 binary artifact",
        ]
        if conclusion == "success":
            require(all(steps.get(s) == "success" for s in required),
                    f"Build job lacks required verification steps: {job['name']}")
            return "success"
        return "failed"
    if kind == "primary":
        smoke = "Smoke-test binary (Windows)" if name.endswith(".exe") else "Smoke-test binary (Unix)"
        required = [
            "Checkout repository",
            "Build single-file executable",
            smoke,
            "Record verified source",
            "Upload binary artifact",
        ]
        if conclusion == "success":
            require(all(steps.get(s) == "success" for s in required),
                    f"Build job lacks required verification steps: {job['name']}")
            return "success"
        return "failed"
    arch = "arm64" if kind == "arm" else "Intel"
    upload = "Upload arm64 binary artifact" if kind == "arm" else "Upload Intel binary artifact"
    if (
        job.get("status", "completed") == "completed"
        and steps.get("Checkout repository") == "success"
        and steps.get(f"Build and smoke-test {arch} binary") == "success"
        and steps.get(f"Record verified source ({arch})") == "success"
        and steps.get(upload) == "success"
    ):
        return "success"
    return "failed"


class GitHub:
    def __init__(self, repo):
        self.repo = repo
        self.release_id = None

    def api(self, path, method="GET", data=None, binary=False, file=None):
        root = path if path.startswith("https://") else (
            f"https://api.github.com/repos/{self.repo}/{path}"
        )
        args = ["gh", "api", "--method", method, root]
        if binary:
            args += ["-H", "Accept: application/octet-stream"]
        payload = None
        if file is not None:
            args += ["-H", "Content-Type: application/octet-stream", "--input", str(file)]
        elif data is not None:
            args += ["-H", "Content-Type: application/json", "--input", "-"]
            payload = json.dumps(data).encode()
        out = run(args, input_data=payload, binary=True)
        if binary:
            return out
        return json.loads(out) if out.strip() else None

    def tag_commit(self, tag):
        require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", tag) is not None,
                "Invalid release tag")
        obj = self.api("git/ref/tags/" + quote(tag, safe=""))["object"]
        for _ in range(5):
            if obj["type"] == "commit":
                return obj["sha"]
            require(obj["type"] == "tag", "Release tag does not point to a commit")
            obj = self.api("git/tags/" + obj["sha"])["object"]
        raise ReleaseError("Too many nested release tags")

    def open_release(self, tag):
        release = self.api("releases/tags/" + quote(tag, safe=""))
        require(not release.get("draft"), "Target release is a draft")
        require(release.get("tag_name") == tag, "Target release tag mismatch")
        self.release_id = release["id"]
        return release

    def assets(self):
        result = {}
        page = 1
        while True:
            items = self.api(f"releases/{self.release_id}/assets?per_page=100&page={page}")
            for a in items:
                require(a["name"] not in result, "Duplicate release asset name")
                result[a["name"]] = a
            if len(items) < 100:
                return result
            page += 1

    def download(self, asset, path):
        require(asset.get("state") == "uploaded", f"Incomplete release asset: {asset['name']}")
        data = self.api(f"releases/assets/{asset['id']}", binary=True)
        path.write_bytes(data)
        require(len(data) == asset["size"], f"Release asset size mismatch: {asset['name']}")
        if asset.get("digest"):
            require(asset["digest"] == "sha256:" + digest(path),
                    f"Release asset digest mismatch: {asset['name']}")

    def upload(self, path, name):
        url = (f"https://uploads.github.com/repos/{self.repo}/releases/{self.release_id}"
               f"/assets?name={quote(name, safe='')}")
        return self.api(url, method="POST", file=path)

    def rename(self, old, new):
        assets = self.assets()
        require(old in assets and new not in assets, f"Cannot rename release asset {old} to {new}")
        self.api(f"releases/assets/{assets[old]['id']}", method="PATCH", data={"name": new})

    def delete(self, name):
        assets = self.assets()
        if name in assets:
            self.api(f"releases/assets/{assets[name]['id']}", method="DELETE")

    def jobs(self):
        run_id = os.environ["GITHUB_RUN_ID"]
        result = []
        page = 1
        while True:
            items = self.api(
                f"actions/runs/{run_id}/jobs?filter=latest&per_page=100&page={page}"
            )["jobs"]
            result.extend(items)
            if len(items) < 100:
                return result
            page += 1


def snapshot(assets):
    return {
        name: [a["id"], a.get("digest"), a.get("size"), a.get("state")]
        for name, a in sorted(assets.items()) if name in MANAGED
    }


class Publisher:
    def __init__(self, root=Path("."), gh=None):
        self.root = Path(root)
        self.repo = os.environ["GITHUB_REPOSITORY"]
        self.tag = os.environ.get("TAG", "")
        self.gh = gh or GitHub(self.repo)
        self.target = self.root / "release-assets"
        self.work = self.root / "release-state"
        self.cache = set()
        self.workflow = f"https://github.com/{self.repo}/.github/workflows/binaries.yml@"
        event = os.environ.get("GITHUB_EVENT_NAME")
        ref = os.environ.get("GITHUB_REF", "")
        if self.tag:
            require(
                (event == "workflow_dispatch" and ref == "refs/heads/main")
                or (event == "release" and ref == "refs/tags/" + self.tag),
                "Binary releases may only run from main or the matching release tag",
            )
            self.commit = self.gh.tag_commit(self.tag)
            release = self.gh.open_release(self.tag)
            self.immutable = bool(release.get("immutable"))
            refs = ["refs/heads/main", "refs/tags/" + self.tag]
        else:
            self.commit = os.environ["GITHUB_SHA"]
            self.immutable = False
            refs = [ref]
        self.identities = [self.workflow + r for r in refs]

    def identity_regex(self):
        return "^(?:" + "|".join(re.escape(i) for i in self.identities) + ")$"

    def signature(self, sums, sig):
        p = run([
            "cosign", "verify-blob", str(sums), "--bundle", str(sig),
            "--certificate-identity-regexp", self.identity_regex(),
            "--certificate-oidc-issuer", ISSUER,
        ], check=False)
        return p.returncode == 0

    def attestations(self, path, name, predicate, retry=False):
        key = (digest(path), name, predicate)
        if key in self.cache:
            return
        attempts = 4 if retry else 1
        last = ""
        for attempt in range(attempts):
            p = run([
                "gh", "attestation", "verify", str(path),
                "--repo", self.repo,
                "--signer-workflow", self.repo + "/.github/workflows/binaries.yml",
                "--deny-self-hosted-runners",
                "--predicate-type", predicate,
                "--format", "json",
            ], check=False)
            if p.returncode == 0:
                for item in json.loads(p.stdout):
                    vr = item.get("verificationResult", {})
                    cert = vr.get("signature", {}).get("certificate", {})
                    statement = vr.get("statement", {})
                    identity = cert.get("subjectAlternativeName") or cert.get("buildSignerURI")
                    if identity not in self.identities:
                        continue
                    if cert.get("runnerEnvironment") != "github-hosted":
                        continue
                    if statement.get("predicateType") != predicate:
                        continue
                    subjects = statement.get("subject", [])
                    if not any(
                        s.get("name") == name
                        and s.get("digest", {}).get("sha256") == digest(path)
                        for s in subjects
                    ):
                        continue
                    if predicate == ASSOCIATION:
                        expected = {"release_tag": self.tag, "source_commit": self.commit}
                        if statement.get("predicate") != expected:
                            continue
                    self.cache.add(key)
                    return
                last = "No attestation matches this release, source commit, and asset name"
            else:
                last = p.stderr.decode("utf-8", "replace")[-1500:]
            if attempt + 1 < attempts:
                time.sleep(3 * (attempt + 1))
        raise ReleaseError(f"Provenance verification failed for {name} ({predicate}): {last}")

    def verify_file(self, path, name, retry=False):
        if name in SPECS:
            verify_binary(path, name)
        self.attestations(path, name, SLSA, retry=retry)
        self.attestations(path, name, ASSOCIATION, retry=retry)

    def metadata(self, assets):
        directory = Path(tempfile.mkdtemp(prefix="metadata-", dir=self.work))
        files = {}
        for name in sorted(META & assets.keys()):
            path = directory / name
            self.gh.download(assets[name], path)
            files[name] = path
        return files

    def pair(self, files, sums_name, sig_name):
        if sums_name not in files or sig_name not in files:
            return None
        s, sig = files[sums_name], files[sig_name]
        if not self.signature(s, sig):
            return None
        self.verify_file(s, SUM)
        return {
            "checksums": parse_checksums(s),
            "sums": s,
            "sig": sig,
            "sums_digest": digest(s),
            "sig_digest": digest(sig),
        }

    def find_pair(self, files, sums_options, sig_options):
        for s in sums_options:
            for sig in sig_options:
                p = self.pair(files, s, sig)
                if p is not None:
                    return p
        raise ReleaseError("Cannot verify release checksum manifest and signature")

    def read_consistent(self, directory):
        assets = self.gh.assets()
        managed = set(assets) & MANAGED
        require(not managed & TEMP, "Unfinished binary release transaction")
        if not managed:
            return {}, assets
        require(SUM in managed and SIG in managed, "Incomplete release checksum or signature")
        for name in sorted(managed):
            self.gh.download(assets[name], directory / name)
        pair = self.pair({SUM: directory / SUM, SIG: directory / SIG}, SUM, SIG)
        require(pair is not None, "Existing release checksum signature is invalid")
        checks = pair["checksums"]
        require(set(checks) == managed & set(SPECS), "Release binaries and checksum entries differ")
        for name, expected in checks.items():
            require(digest(directory / name) == expected, f"Checksum mismatch: {name}")
            self.verify_file(directory / name, name)
        return checks, assets

    def recover(self):
        """Undo an interrupted publication without changing previously published binaries."""
        assets = self.gh.assets()
        managed = set(assets) & MANAGED
        if not managed & TEMP:
            return
        require(not self.immutable, "Cannot recover an immutable release")
        print("Recovering interrupted binary release transaction")
        files = self.metadata(assets)

        # Once both canonical files contain the new manifest, the transaction is
        # complete. Pending files never coexist with that completed state.
        if SUM in files and SIG in files and not (managed & {PSUM, PSIG}):
            canonical = self.pair(files, SUM, SIG)
            if canonical is not None:
                checks = canonical["checksums"]
                require(set(checks) == managed & set(SPECS), "Completed release has inconsistent binaries")
                self.verify_remote_binaries(assets, checks)
                for name in (OSIG, OSUM):
                    if name in assets:
                        self.gh.delete(name)
                return

        if managed & {OSUM, OSIG}:
            old = self.find_pair(
                files,
                [OSUM] if OSUM in files else [SUM, OSUM],
                [OSIG] if OSIG in files else [SIG, OSIG],
            )
        elif SUM in files:
            old = self.find_pair(files, [SUM], [SIG])
        else:
            old = None

        old_checks = old["checksums"] if old else {}
        binaries = managed & set(SPECS)
        require(set(old_checks) <= binaries, "Previously published binary is missing")
        self.verify_remote_binaries(assets, old_checks)
        extra = binaries - set(old_checks)

        new = None
        for s in (PSUM, SUM):
            for sig in (PSIG, SIG):
                if s not in files or sig not in files:
                    continue
                if old and digest(files[s]) == old["sums_digest"]:
                    continue
                possible = self.pair(files, s, sig)
                if possible:
                    if new:
                        require(new["sums_digest"] == possible["sums_digest"],
                                "Conflicting pending release manifests")
                    new = possible

        if PSUM in files and PSIG in files:
            require(new is not None, "Pending release manifest could not be verified")
        if extra:
            require(new is not None, "Cannot identify binaries from interrupted publication")
            require(extra <= set(new["checksums"]), "Unexpected binary in interrupted publication")
            self.verify_remote_binaries(assets, {n: new["checksums"][n] for n in extra})
        if new and old:
            require(all(new["checksums"].get(n) == h for n, h in old_checks.items()),
                    "Pending manifest changes previously published binaries")

        for name in sorted(extra):
            self.gh.delete(name)

        if old:
            self.restore_metadata(SUM, OSUM, old["sums_digest"], old["sums"], files)
            self.restore_metadata(SIG, OSIG, old["sig_digest"], old["sig"], files)
        else:
            self.gh.delete(SIG)
            self.gh.delete(SUM)
        self.gh.delete(PSUM)
        self.gh.delete(PSIG)

    def restore_metadata(self, canonical, previous, expected, source, files):
        assets = self.gh.assets()
        if canonical in assets:
            with tempfile.TemporaryDirectory(dir=self.work) as tmp:
                path = Path(tmp) / canonical
                self.gh.download(assets[canonical], path)
                if digest(path) == expected:
                    self.gh.delete(previous)
                    return
            self.gh.delete(canonical)
        if previous in self.gh.assets():
            self.gh.rename(previous, canonical)
        else:
            # Recreate the previously verified metadata from the local verified copy.
            self.gh.upload(source, canonical)

    def verify_remote_binaries(self, assets, checks):
        with tempfile.TemporaryDirectory(dir=self.work) as tmp:
            for name, expected in checks.items():
                path = Path(tmp) / name
                self.gh.download(assets[name], path)
                require(digest(path) == expected, f"Checksum mismatch: {name}")
                self.verify_file(path, name)

    def select_new(self, existing):
        jobs_list = self.gh.jobs()
        jobs = {}
        for j in jobs_list:
            if j["name"] in jobs:
                raise ReleaseError("Duplicate workflow job: " + j["name"])
            jobs[j["name"]] = j
        source = self.root / "downloaded-binaries"
        chosen = {}
        known = set()
        for name in SPECS:
            options = candidates(name)
            states = []
            selected = None
            for job_name, artifact, kind, label in options:
                known.add(artifact)
                job = jobs.get(job_name)
                state = candidate_status(job, kind, name)
                if state == "success":
                    require(job.get("labels") == [label], f"Unexpected runner for {job_name}")
                    directory = source / artifact
                    path = directory / name
                    meta_path = directory / (name + ".source.json")
                    verify_binary(path, name)
                    require(meta_path.is_file() and not meta_path.is_symlink(),
                            f"Missing source record: {name}")
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    require(meta == {
                        "binary": name,
                        "sha256": digest(path),
                        "commit": self.commit,
                        "tag": self.tag,
                    }, f"Source record mismatch: {name}")
                    if self.tag:
                        require(step_results(job).get("Verify source matches the target release tag") == "success",
                                f"Release source was not verified: {name}")
                    if selected is None:
                        selected = path
                states.append(state)
            if selected is not None:
                print(f"{name}: selected {selected.parent.name}")
                if name not in existing:
                    chosen[name] = selected
            elif name in existing:
                print(f"{name}: retaining previously published binary")
            else:
                require(
                    "failed" not in states and any(s == "unavailable" for s in states),
                    f"Missing verified binary after build failure: {name}",
                )
                print(f"::warning::{name} is unavailable because its GitHub-hosted runner could not be acquired")
        if source.exists():
            unexpected = {p.name for p in source.iterdir()} - known
            require(not unexpected, f"Unexpected downloaded artifacts: {sorted(unexpected)}")
        return chosen

    def prepare(self):
        self.work.mkdir(exist_ok=True)
        require(not self.target.exists(), "Release asset directory already exists")
        self.target.mkdir()
        existing_dir = self.work / "existing"
        existing_dir.mkdir()
        if self.tag:
            self.recover()
            existing, assets = self.read_consistent(existing_dir)
        else:
            existing, assets = {}, {}
        chosen = self.select_new(existing)
        for name in existing:
            shutil.copy2(existing_dir / name, self.target / name)
        for name, path in chosen.items():
            shutil.copy2(path, self.target / name)
        present = set(existing) | set(chosen)
        require(bool(present), "No verified binaries are available")
        for name in present:
            verify_binary(self.target / name, name)
            if not name.endswith(".exe"):
                (self.target / name).chmod(0o755)
        changed = bool(chosen)
        if changed:
            require(not self.immutable, "Cannot add binaries to an immutable release")
            (self.target / SUM).write_text(checksum_text(self.target), encoding="ascii", newline="\n")
        else:
            shutil.copy2(existing_dir / SUM, self.target / SUM)
            shutil.copy2(existing_dir / SIG, self.target / SIG)
            print("No new verified binaries; leaving existing release assets unchanged")

        checks = parse_checksums(self.target / SUM)
        require(all(checks.get(n) == h for n, h in existing.items()),
                "Previously published checksum would change")
        (self.work / "association.json").write_text(
            json.dumps({"release_tag": self.tag, "source_commit": self.commit}, sort_keys=True),
            encoding="utf-8",
        )
        subjects = list(sorted(chosen)) + [SUM]
        (self.work / "attestation-subjects.txt").write_text(
            "".join(f"{digest(self.target / n)}  {n}\n" for n in subjects), encoding="ascii"
        )
        state = {
            "changed": changed,
            "commit": self.commit,
            "existing": existing,
            "added": sorted(chosen),
            "snapshot": snapshot(assets),
            "prepared": {p.name: digest(p) for p in self.target.iterdir()},
        }
        (self.work / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
        print((self.target / SUM).read_text(encoding="ascii"))
        missing = sorted(set(SPECS) - present)
        summary = (
            "### Standalone binaries\n\n"
            + "Available: " + ", ".join(sorted(present)) + "\n\n"
            + ("Not yet available: " + ", ".join(missing) if missing else "All platforms are available.")
            + "\n"
        )
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
                f.write(summary)
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
                f.write("changed=" + ("true" if changed else "false") + "\n")

    def verify_prepared(self, state):
        require(state["commit"] == self.commit, "Release tag moved during the workflow")
        present = {p.name for p in self.target.iterdir()}
        checks = parse_checksums(self.target / SUM)
        require(present == set(checks) | {SUM, SIG}, "Unexpected prepared release asset set")
        require(set(checks) == set(state["existing"]) | set(state["added"]),
                "Prepared binary set changed")
        for name, expected in state["prepared"].items():
            if name in present and (name != SIG or not state["changed"]):
                require(digest(self.target / name) == expected, f"Prepared file changed: {name}")
        require(self.signature(self.target / SUM, self.target / SIG), "Release checksum signature is invalid")
        self.verify_file(self.target / SUM, SUM, retry=state["changed"])
        for name, expected in checks.items():
            require(digest(self.target / name) == expected, f"Checksum mismatch: {name}")
            self.verify_file(self.target / name, name, retry=name in state["added"])
        return checks

    def finish(self):
        state = json.loads((self.work / "state.json").read_text(encoding="utf-8"))
        checks = self.verify_prepared(state)
        if not self.tag or not state["changed"]:
            return
        require(not self.immutable, "Cannot modify an immutable release")
        require(snapshot(self.gh.assets()) == state["snapshot"], "Release assets changed during the workflow")

        existing = state["existing"]
        try:
            self.gh.upload(self.target / SUM, PSUM)
            self.gh.upload(self.target / SIG, PSIG)
            for name in state["added"]:
                self.gh.upload(self.target / name, name)
            if existing:
                self.gh.rename(SIG, OSIG)
            self.gh.rename(PSIG, SIG)
            if existing:
                self.gh.rename(SUM, OSUM)
            self.gh.rename(PSUM, SUM)

            with tempfile.TemporaryDirectory(dir=self.work) as tmp:
                directory = Path(tmp)
                assets = self.gh.assets()
                require((set(assets) & set(SPECS)) == set(checks), "Published binary set mismatch")
                for name in list(checks) + [SUM, SIG]:
                    require(name in assets, f"Published asset missing: {name}")
                    self.gh.download(assets[name], directory / name)
                    require(digest(directory / name) == digest(self.target / name),
                            f"Published asset differs from verified file: {name}")
                require(self.signature(directory / SUM, directory / SIG),
                        "Published checksum signature is invalid")
                for name in existing:
                    require(assets[name]["id"] == state["snapshot"][name][0],
                            f"Previously published binary was replaced: {name}")
        except BaseException:
            self.recover()
            raise

        # The new set is verified. A later run can finish cleanup if this is interrupted.
        self.gh.delete(OSIG)
        self.gh.delete(OSUM)
        print(f"Published {len(checks)} verified binaries to {self.tag}")


def main():
    require(len(sys.argv) == 2 and sys.argv[1] in ("prepare", "finish"),
            "Usage: release_binaries.py prepare|finish")
    publisher = Publisher()
    getattr(publisher, sys.argv[1])()


if __name__ == "__main__":
    try:
        main()
    except ReleaseError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        sys.exit(1)
