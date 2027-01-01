"""Regression tests for host Docker socket mounts in AI configurations."""

import json

import pytest

from remmap.modules import resolve_modules
from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.mcp import scan_mcp


def write(root, name, data):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return p


def hits(root):
    return [f for f in scan_auto(root, allowed_scanners=resolve_modules(modules=["ai-security"])[1]).findings
            if f.rule_id == "MCP047"]


def pod(name, image, source="/var/run/docker.sock", mounted=True):
    return {
        "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name},
        "spec": {"template": {"metadata": {"labels": {"app": name}}, "spec": {
            "containers": [{"name": name, "image": image,
                            "volumeMounts": [{"name": "runtime", "mountPath": "/run/docker.sock"}] if mounted else []}],
            "volumes": [{"name": "runtime", "hostPath": {"path": source}}],
        }}},
    }


CASES = [
    ("docker-compose.yml", {"services": {"mcp-server": {
        "image": "example/mcp-server:1.0", "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]}}}, "Docker Compose"),
    ("compose.yaml", {"services": {"worker": {
        "image": "example/agent-runtime:1.0", "volumes": [
            {"type": "bind", "source": "/run/docker.sock", "target": "/var/run/docker.sock", "read_only": True}]}}},
     "Docker Compose"),
    (".mcp.json", {"mcpServers": {"tools": {
        "command": "docker", "args": ["run", "-i", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock",
                                      "example/server:1.0"]}}}, "container launch arguments"),
    (".vscode/mcp.json", {"servers": {"tools": {
        "command": "docker run --mount type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock example/server:1.0"}}},
     "container launch arguments"),
    ("k8s/deployment.yaml", pod("code-sandbox", "example/code-sandbox:1.0"), "Kubernetes hostPath"),
    ("sandbox.yaml", {"sandbox": {"name": "execution", "volumes": [
        "/var/run/docker.sock:/var/run/docker.sock"]}}, "sandbox configuration"),
]


@pytest.mark.parametrize("filename,data,method", CASES)
def test_ai_docker_socket_mounts(tmp_path, filename, data, method):
    p = write(tmp_path, filename, data)
    found = hits(tmp_path)
    assert len(found) == 1
    f = found[0]
    assert f.metadata["configuration"] == method
    assert f.severity.value == "high"
    assert "socket proxy" in f.message and "rootless" in f.message and "remote" in f.message
    assert "socket proxy" in RULES["MCP047"].remediation
    assert len([x for x in scan_mcp(p).findings if x.rule_id == "MCP047"]) == 1


NEGATIVE = [
    ("docker-compose.yml", {"services": {
        "website": {"image": "nginx:1.27", "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]},
        "monitoring": {"image": "example/cadvisor:1.0", "volumes": ["/run/docker.sock:/run/docker.sock:ro"]},
        "docker-socket-proxy": {"image": "tecnativa/docker-socket-proxy:0.4",
                                "volumes": ["/var/run/docker.sock:/var/run/docker.sock:ro"]},
        "mcp-server": {"image": "example/mcp:1.0", "volumes": ["./data:/data"],
                       "environment": {"DOCKER_HOST": "tcp://docker-socket-proxy:2375"}},
    }}),
    ("deployment.yaml", pod("website", "nginx:1.27")),
    ("deployment.yaml", pod("mcp-server", "example/mcp:1.0", mounted=False)),
    ("deployment.yaml", pod("mcp-server", "example/mcp:1.0", source="/srv/data")),
    ("services.json", {"servers": {"website": {
        "command": "docker", "args": ["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "nginx:1.27"]}}}),
    (".mcp.json", {"mcpServers": {"tools": {
        "command": "docker", "args": ["run", "example/mcp:1.0", "-v", "/var/run/docker.sock:/var/run/docker.sock"]}}}),
    (".mcp.json", {"mcpServers": {"tools": {
        "command": "docker", "args": ["run", "-v", "./data:/var/run/docker.sock", "example/mcp:1.0"]}}}),
    ("docker-compose.yml", "services:\n  mcp-server:\n    image: example/mcp:1.0\n    # volumes: [/var/run/docker.sock:/var/run/docker.sock]\n"),
]


@pytest.mark.parametrize("filename,data", NEGATIVE)
def test_non_ai_and_safe_mounts_are_ignored(tmp_path, filename, data):
    write(tmp_path, filename, data)
    assert hits(tmp_path) == []


def test_compose_fixture(tmp_path):
    import shutil
    from pathlib import Path

    fixture = Path(__file__).parent / "fixtures" / "ai-docker-socket-compose.yaml"
    shutil.copyfile(fixture, tmp_path / "docker-compose.yml")
    found = hits(tmp_path)
    assert len(found) == 2
    assert sorted(f.line for f in found) == [5, 10]
    assert all("'website'" not in f.message for f in found)
    optimization = resolve_modules(modules=["optimization"])[1]
    assert not [f for f in scan_auto(tmp_path, allowed_scanners=optimization).findings if f.rule_id == "MCP047"]
