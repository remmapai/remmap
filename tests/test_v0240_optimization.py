"""Comprehensive tests for RemMap AI Optimization Pillar (OPT001-OPT019),
Deterministic Workload Offloading + 3-Tier Offload Score, CLI, and Auto-Fixers.
"""

from __future__ import annotations

import json
from pathlib import Path

from remmap.cli import main
from remmap.fixer import FIX_REGISTRY, run_fix
from remmap.rules import RULES
from remmap.scanners.optimization import (
    format_optimization_summary_text,
    scan_optimization,
    summarize_optimization_impact,
)


def _ids(res) -> set[str]:
    return {f.rule_id for f in res.findings}


def _assert_opt_metadata(finding) -> None:
    md = finding.metadata
    assert md.get("pillar") == "optimization"
    assert md.get("optimization_category") in {
        "mcp-bloat",
        "context-bloat",
        "prompt-caching",
        "runtime-caps",
        "model-routing",
        "rag-efficiency",
        "deterministic-offload",
    }
    assert isinstance(md.get("estimated_tokens_saved_per_turn"), int)
    assert md["estimated_tokens_saved_per_turn"] > 0
    assert isinstance(md.get("estimated_monthly_savings_note"), str) and md["estimated_monthly_savings_note"]


def test_all_19_optimization_rules_registered() -> None:
    for n in range(1, 20):
        rid = f"OPT{n:03d}"
        assert rid in RULES, f"{rid} missing from RULES"
        assert RULES[rid].scanner == "optimization"


def test_opt001_oversized_mcp_description_positive_and_negative(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / ".mcp.json").write_text(
        json.dumps({"tools": [{"name": "search_docs", "description": "x" * 620, "inputSchema": {"type": "object"}}]}),
        encoding="utf-8",
    )
    (bad_dir / "server.py").write_text(
        f"@mcp.tool(description={('y' * 550)!r})\ndef fetch_item():\n    return 'ok'\n",
        encoding="utf-8",
    )
    res_bad = scan_optimization(bad_dir)
    opt1 = [f for f in res_bad.findings if f.rule_id == "OPT001"]
    assert len(opt1) == 2
    for f in opt1:
        _assert_opt_metadata(f)

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / ".mcp.json").write_text(
        json.dumps({"tools": [{"name": "search_docs", "description": "Search docs by keyword.", "inputSchema": {"type": "object"}}]}),
        encoding="utf-8",
    )
    assert "OPT001" not in _ids(scan_optimization(clean_dir))


def test_opt002_excessive_mcp_surface_positive_and_negative(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    servers = {f"srv_{i}": {"command": "npx", "args": ["-y", f"pkg-{i}"]} for i in range(10)}
    (bad_dir / ".mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    res_bad = scan_optimization(bad_dir)
    assert "OPT002" in _ids(res_bad)
    _assert_opt_metadata([f for f in res_bad.findings if f.rule_id == "OPT002"][0])

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    scoped = {"mcpServers": servers, "toolFilter": ["search"]}
    (clean_dir / ".mcp.json").write_text(json.dumps(scoped), encoding="utf-8")
    assert "OPT002" not in _ids(scan_optimization(clean_dir))


def test_opt003_duplicate_mcp_server_across_configs(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    (bad_dir / ".cursor").mkdir(parents=True)
    cfg = {"mcpServers": {"github": {"command": "npx", "args": ["@mcp/github"]}}}
    (bad_dir / ".mcp.json").write_text(json.dumps(cfg), encoding="utf-8")
    (bad_dir / ".cursor" / "mcp.json").write_text(json.dumps(cfg), encoding="utf-8")
    res_bad = scan_optimization(bad_dir)
    assert "OPT003" in _ids(res_bad)
    _assert_opt_metadata([f for f in res_bad.findings if f.rule_id == "OPT003"][0])

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / ".mcp.json").write_text(json.dumps(cfg), encoding="utf-8")
    assert "OPT003" not in _ids(scan_optimization(clean_dir))


def test_opt004_oversized_instruction_file_positive_and_negative(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "CLAUDE.md").write_text("Follow strict coding standards. " * 600, encoding="utf-8")
    res_bad = scan_optimization(bad_dir)
    opt4 = [f for f in res_bad.findings if f.rule_id == "OPT004"]
    assert len(opt4) == 1
    _assert_opt_metadata(opt4[0])
    assert opt4[0].metadata["estimated_tokens"] > 3500

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "CLAUDE.md").write_text("# Concise guide\nKeep commits small and tested.\n", encoding="utf-8")
    assert "OPT004" not in _ids(scan_optimization(clean_dir))


def test_opt005_cursor_mdc_always_apply_positive_and_negative(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad" / ".cursor" / "rules"
    bad_dir.mkdir(parents=True)
    (bad_dir / "py.mdc").write_text(
        "---\ndescription: Python style\nglobs: **/*.py\nalwaysApply: true\n---\nUse type hints.\n",
        encoding="utf-8",
    )
    res_bad = scan_optimization(tmp_path / "bad")
    assert "OPT005" in _ids(res_bad)

    clean_dir = tmp_path / "clean" / ".cursor" / "rules"
    clean_dir.mkdir(parents=True)
    (clean_dir / "py.mdc").write_text(
        "---\ndescription: Python style\nglobs: **/*.py\nalwaysApply: false\n---\nUse type hints.\n",
        encoding="utf-8",
    )
    assert "OPT005" not in _ids(scan_optimization(tmp_path / "clean"))


def test_opt006_duplicate_instruction_paragraphs(tmp_path: Path) -> None:
    shared = "Always run unit tests and static type checks before opening a pull request. " * 4
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "CLAUDE.md").write_text(f"# Claude\n\n{shared}\n", encoding="utf-8")
    (bad_dir / "AGENTS.md").write_text(f"# Agents\n\n{shared}\n", encoding="utf-8")
    res_bad = scan_optimization(bad_dir)
    assert "OPT006" in _ids(res_bad)

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "CLAUDE.md").write_text("# Claude\n\nKeep diffs minimal.\n", encoding="utf-8")
    (clean_dir / "AGENTS.md").write_text("# Agents\n\nSee CLAUDE.md for shared conventions.\n", encoding="utf-8")
    assert "OPT006" not in _ids(scan_optimization(clean_dir))


def test_opt007_bloated_inline_data_dump(tmp_path: Path) -> None:
    fence = chr(96) * 3
    rows = "\n".join(f'{{"id": {i}, "value": "recorded_data_row_{i}", "source": "sample"}}' for i in range(45))
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "SKILL.md").write_text(f"# Skill\n{fence}json\n{rows}\n{fence}\n", encoding="utf-8")
    assert "OPT007" in _ids(scan_optimization(bad_dir))

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    small = "\n".join(f'{{"id": {i}}}' for i in range(5))
    (clean_dir / "SKILL.md").write_text(f"# Skill\n{fence}json\n{small}\n{fence}\n", encoding="utf-8")
    assert "OPT007" not in _ids(scan_optimization(clean_dir))


def test_opt008_missing_prompt_caching(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    big_sys = "You are a careful security reviewer. " * 70
    (bad_dir / "app.py").write_text(
        f"SYS = {big_sys!r}\nclient.messages.create(model='claude-sonnet-4', max_tokens=512, system=SYS, messages=[])\n",
        encoding="utf-8",
    )
    assert "OPT008" in _ids(scan_optimization(bad_dir))

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "app.py").write_text(
        f"SYS = {big_sys!r}\n"
        "client.messages.create(model='claude-sonnet-4', max_tokens=512, "
        "system=[{'type': 'text', 'text': SYS, 'cache_control': {'type': 'ephemeral'}}], messages=[])\n",
        encoding="utf-8",
    )
    assert "OPT008" not in _ids(scan_optimization(clean_dir))


def test_opt009_missing_max_tokens_python_and_ts(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "llm.py").write_text(
        "resp = client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'user', 'content': 'hi'}])\n",
        encoding="utf-8",
    )
    (bad_dir / "llm.ts").write_text(
        "const r = await client.messages.create({ model: 'claude-sonnet-4', messages: [] });\n",
        encoding="utf-8",
    )
    opt9 = [f for f in scan_optimization(bad_dir).findings if f.rule_id == "OPT009"]
    assert len(opt9) == 2

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "llm.py").write_text(
        "# client.chat.completions.create(model='gpt-4o')\n"
        "resp = client.chat.completions.create(model='gpt-4o-mini', max_completion_tokens=256, messages=[])\n",
        encoding="utf-8",
    )
    (clean_dir / "llm.ts").write_text(
        "// client.messages.create({ model: 'x' })\n"
        "const r = await client.messages.create({ model: 'claude-sonnet-4', max_tokens: 512, messages: [] });\n",
        encoding="utf-8",
    )
    assert "OPT009" not in _ids(scan_optimization(clean_dir))


def test_opt010_unbounded_agent_loops(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "agents.py").write_text(
        "from crewai import Agent\n"
        "from langchain.agents import AgentExecutor\n"
        "from agents import Runner\n"
        "from langgraph.graph import CompiledStateGraph\n"
        "graph: CompiledStateGraph\n"
        "a = Agent(role='researcher', goal='find docs')\n"
        "e = AgentExecutor(agent=a, tools=[])\n"
        "Runner.run(a, 'hello')\n"
        "graph.invoke({'input': 'hi'})\n",
        encoding="utf-8",
    )
    opt10 = [f for f in scan_optimization(bad_dir).findings if f.rule_id == "OPT010"]
    assert len(opt10) == 4

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "agents.py").write_text(
        "from crewai import Agent\n"
        "a = Agent(role='researcher', goal='find docs', max_iter=10)\n"
        "e = AgentExecutor(agent=a, tools=[], max_iterations=10)\n"
        "Runner.run(a, 'hello', max_turns=10)\n"
        "graph.invoke({'input': 'hi'}, config={'recursion_limit': 12})\n",
        encoding="utf-8",
    )
    assert "OPT010" not in _ids(scan_optimization(clean_dir))


def test_opt011_frontier_model_overkill(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "router.py").write_text(
        "def classify_ticket(text):\n"
        "    return client.messages.create(model='claude-opus-4', max_tokens=64, messages=[{'role': 'user', 'content': text}])\n",
        encoding="utf-8",
    )
    assert "OPT011" in _ids(scan_optimization(bad_dir))

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "router.py").write_text(
        "def classify_ticket(text):\n"
        "    return client.messages.create(model='claude-haiku-4', max_tokens=64, messages=[{'role': 'user', 'content': text}])\n",
        encoding="utf-8",
    )
    assert "OPT011" not in _ids(scan_optimization(clean_dir))


def test_opt012_sequential_llm_calls_in_loop(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "batch.py").write_text(
        "def run_all(items):\n"
        "    out = []\n"
        "    for item in items:\n"
        "        out.append(client.chat.completions.create(model='gpt-4o-mini', max_tokens=128, messages=[{'role': 'user', 'content': item}]))\n"
        "    return out\n",
        encoding="utf-8",
    )
    assert "OPT012" in _ids(scan_optimization(bad_dir))

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "batch.py").write_text(
        "import asyncio\n"
        "async def run_all(items):\n"
        "    tasks = [client.chat.completions.create(model='gpt-4o-mini', max_tokens=128, messages=[{'role': 'user', 'content': x}]) for x in items]\n"
        "    return await asyncio.gather(*tasks)\n",
        encoding="utf-8",
    )
    assert "OPT012" not in _ids(scan_optimization(clean_dir))


def test_opt013_raw_prose_json_scraping(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "parse.py").write_text(
        "import json\n"
        "def parse_it(prompt):\n"
        "    resp = client.chat.completions.create(model='gpt-4o-mini', max_tokens=200, messages=[{'role': 'user', 'content': prompt}])\n"
        "    return json.loads(resp.choices[0].message.content)\n",
        encoding="utf-8",
    )
    assert "OPT013" in _ids(scan_optimization(bad_dir))

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "parse.py").write_text(
        "import json\n"
        "def parse_it(prompt):\n"
        "    resp = client.chat.completions.create(model='gpt-4o-mini', max_tokens=200, response_format={'type': 'json_object'}, messages=[{'role': 'user', 'content': prompt}])\n"
        "    return json.loads(resp.choices[0].message.content)\n",
        encoding="utf-8",
    )
    assert "OPT013" not in _ids(scan_optimization(clean_dir))


def test_opt014_oversized_rag_retrieval(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "rag.py").write_text(
        "retriever = db.as_retriever(search_kwargs={'k': 40})\n"
        "splitter = RecursiveCharacterTextSplitter(chunk_size=4000)\n",
        encoding="utf-8",
    )
    opt14 = [f for f in scan_optimization(bad_dir).findings if f.rule_id == "OPT014"]
    assert len(opt14) == 2

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "rag.py").write_text(
        "from sentence_transformers import CrossEncoder\n"
        "reranker = CrossEncoder('BAAI/bge-reranker-base')\n"
        "retriever = db.as_retriever(search_kwargs={'k': 30})\n",
        encoding="utf-8",
    )
    assert "OPT014" not in _ids(scan_optimization(clean_dir))


def test_opt015_uncached_embeddings_in_loop(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "emb.py").write_text(
        "def embed_all(docs):\n"
        "    vecs = []\n"
        "    for d in docs:\n"
        "        vecs.append(client.embeddings.create(model='text-embedding-3-small', input=d))\n"
        "    return vecs\n",
        encoding="utf-8",
    )
    assert "OPT015" in _ids(scan_optimization(bad_dir))

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "emb.py").write_text(
        "import hashlib\n"
        "def embed_all(docs, cache):\n"
        "    for d in docs:\n"
        "        h = hashlib.sha256(d.encode()).hexdigest()\n"
        "        if h not in cache:\n"
        "            cache[h] = client.embeddings.create(model='text-embedding-3-small', input=d)\n",
        encoding="utf-8",
    )
    assert "OPT015" not in _ids(scan_optimization(clean_dir))


def test_opt016_unbounded_tool_output(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "tools.py").write_text(
        "import subprocess\n"
        "from pathlib import Path\n"
        "@mcp.tool()\n"
        "def read_logs(path: str) -> str:\n"
        "    return Path(path).read_text()\n\n"
        "@mcp.tool()\n"
        "def run_cmd(cmd: list[str]) -> str:\n"
        "    return subprocess.run(cmd, capture_output=True, text=True).stdout\n",
        encoding="utf-8",
    )
    opt16 = [f for f in scan_optimization(bad_dir).findings if f.rule_id == "OPT016"]
    assert len(opt16) == 2

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "tools.py").write_text(
        "from pathlib import Path\n"
        "@mcp.tool()\n"
        "def read_logs(path: str) -> str:\n"
        "    return Path(path).read_text()[:4000]\n",
        encoding="utf-8",
    )
    assert "OPT016" not in _ids(scan_optimization(clean_dir))


def test_opt017_opt018_opt019_deterministic_offload_and_score(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "offload.py").write_text(
        "def bad_tasks(x):\n"
        "    client.messages.create(model='claude-sonnet-4', max_tokens=200, system='Validate whether the email address is valid and convert CSV to JSON.', messages=[{'role': 'user', 'content': x}])\n"
        "    client.messages.create(model='claude-sonnet-4', max_tokens=200, system='Calculate the sum and average of these numbers. If the input contains billing, return BILLING.', messages=[{'role': 'user', 'content': x}])\n"
        "    client.messages.create(model='claude-sonnet-4', max_tokens=200, system='Format this JSON into a markdown table.', messages=[{'role': 'user', 'content': x}])\n",
        encoding="utf-8",
    )
    trace_line = json.dumps({"model": "gpt-4o", "prompt": "Normalize this customer address into uppercase lines for shipping labels."})
    (bad_dir / "trace.jsonl").write_text("\n".join([trace_line] * 4) + "\n", encoding="utf-8")

    res_bad = scan_optimization(bad_dir)
    ids = _ids(res_bad)
    assert {"OPT017", "OPT018", "OPT019"}.issubset(ids)
    for f in res_bad.findings:
        _assert_opt_metadata(f)
        if f.rule_id in ("OPT017", "OPT018", "OPT019"):
            assert f.metadata["optimization_category"] == "deterministic-offload"
            assert f.metadata["offload_tier"] == "tier1_deterministic"

    summary = summarize_optimization_impact(res_bad.findings)
    assert summary["offload_score"] == 100
    assert summary["estimated_deterministic_offload_pct"] == 100.0
    assert summary["routing_recommendation"]["tier1_deterministic_candidates"] >= 3
    assert summary["estimated_tokens_saved_per_turn"] > 0
    assert summary["tokens_per_10k_turns"] == summary["estimated_tokens_saved_per_turn"] * 10_000
    rendered = format_optimization_summary_text(summary)
    assert "Deterministic Offload Score: 100/100" in rendered
    assert "3-Tier Routing Breakdown:" in rendered

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "ok.py").write_text(
        "def explain_arch(code):\n"
        "    return client.messages.create(model='claude-sonnet-4', max_tokens=512, system='Explain the architectural trade-offs of this distributed system.', messages=[{'role': 'user', 'content': code}])\n",
        encoding="utf-8",
    )
    res_clean = scan_optimization(clean_dir)
    assert not ({"OPT017", "OPT018", "OPT019"} & _ids(res_clean))
    clean_summary = summarize_optimization_impact(res_clean.findings)
    assert clean_summary["offload_score"] == 0


def test_cli_optimize_text_json_ocsf_and_scan_only(tmp_path: Path, capsys) -> None:
    (tmp_path / "app.py").write_text(
        "def classify_intent(q):\n"
        "    return client.messages.create(model='claude-opus-4', system='Validate whether the email address is valid.', messages=[{'role': 'user', 'content': q}])\n",
        encoding="utf-8",
    )

    # remmap optimize text
    rc = main(["optimize", str(tmp_path), "--format", "text"])
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "Optimization Impact Summary:" in out_text
    assert "Deterministic Offload Score:" in out_text

    # remmap optimize json
    rc = main(["optimize", str(tmp_path), "--format", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "optimization_summary" in payload
    opt_sum = payload["optimization_summary"]
    assert 1 <= opt_sum["offload_score"] <= 100
    assert opt_sum["routing_recommendation"]["tier1_deterministic_candidates"] >= 1
    assert opt_sum["routing_recommendation"]["tier2_small_model_candidates"] >= 1

    # remmap optimize ocsf
    rc = main(["optimize", str(tmp_path), "--format", "ocsf"])
    assert rc == 0
    ocsf_out = capsys.readouterr().out
    assert "OPT009" in ocsf_out or "OPT017" in ocsf_out

    # remmap scan --only optimization
    rc = main(["scan", str(tmp_path), "--only", "optimization", "--format", "json"])
    assert rc == 0
    scan_payload = json.loads(capsys.readouterr().out)
    assert "optimization" in scan_payload["scanners_run"]
    assert "optimization_summary" in scan_payload


def test_autofix_opt005_opt009_opt010_dry_run_apply_and_verify(tmp_path: Path) -> None:
    fix_ids = {s.fix_id for s in FIX_REGISTRY}
    assert {"FIX-OPT-MDC-ALWAYS-APPLY", "FIX-OPT-MAX-TOKENS", "FIX-OPT-AGENT-LOOP-CAP"}.issubset(fix_ids)

    rules_dir = tmp_path / ".cursor" / "rules"
    rules_dir.mkdir(parents=True)
    mdc = rules_dir / "style.mdc"
    mdc.write_text("---\ndescription: Style\nglobs: **/*.py\nalwaysApply: true\n---\nKeep it clean.\n", encoding="utf-8")

    py_file = tmp_path / "agent.py"
    py_file.write_text(
        "from crewai import Agent\n"
        "def run(q):\n"
        "    a = Agent(role='ops', goal='audit')\n"
        "    e = AgentExecutor(agent=a, tools=[])\n"
        "    Runner.run(a, q)\n"
        "    return client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'user', 'content': q}])\n",
        encoding="utf-8",
    )

    pre = scan_optimization(tmp_path)
    assert {"OPT005", "OPT009", "OPT010"}.issubset(_ids(pre))

    # Dry-run makes no writes
    dry = run_fix(tmp_path, apply=False, rules=["OPT005", "OPT009", "OPT010"])
    assert len(dry.changes) == 2
    assert "alwaysApply: true" in mdc.read_text(encoding="utf-8")

    # Apply + verify clears OPT005, OPT009, OPT010 to 0 findings
    applied = run_fix(tmp_path, apply=True, rules=["OPT005", "OPT009", "OPT010"], backup=False, verify=True)
    assert applied.verified is True
    assert {"OPT005", "OPT009", "OPT010"}.issubset(set(applied.cleared_rule_ids))
    assert applied.remaining_rule_ids == []

    post = scan_optimization(tmp_path)
    assert not ({"OPT005", "OPT009", "OPT010"} & _ids(post))

    # Idempotent: second run proposes 0 changes
    second = run_fix(tmp_path, apply=False, rules=["OPT005", "OPT009", "OPT010"])
    assert second.changes == []


def test_self_scan_remmap_zero_false_positives() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    src_res = scan_optimization(repo_root / "src")
    assert src_res.findings == [], f"Unexpected self-scan findings in src/: {[(f.rule_id, f.target, f.line, f.evidence) for f in src_res.findings]}"

def test_opt007_preserves_small_blocks_and_required_output_templates(tmp_path):
    fence = chr(96) * 3
    path = tmp_path / "SKILL.md"

    def write(heading, lang, body):
        path.write_text(f"# Skill\n\n{heading}\n\n{fence}{lang}\n{body}\n{fence}\n", encoding="utf-8")
        return _ids(scan_optimization(tmp_path))

    small = "{\n" + ",\n".join(f'  "field_{i}": "value"' for i in range(43)) + "\n}"
    assert "OPT007" not in write("## Reference data", "json", small)

    template = "{\n" + ",\n".join(f'  "field_{i}": "Describe the expected value here"' for i in range(43)) + "\n}"
    for heading in ("**Output**:", "## Output format", "## Response schema", "Return the result in the following format:"):
        assert "OPT007" not in write(heading, "json", template), heading

    # Raw datasets and logs remain actionable under the same heading.
    dataset = ",\n".join(f'{{"id": {i}, "value": "recorded observation number {i}"}}' for i in range(45))
    dataset = "[\n" + dataset + "\n]"
    assert "OPT007" in write("## Output", "json", dataset)
    assert "OPT007" in write("## Reference data", "json", template)

    logs = "\n".join(f"2026-01-01 12:00:00 INFO recorded observation number {i}" for i in range(45))
    assert "OPT007" in write("## Output", "log", logs)

    large = "{\n" + ",\n".join(f'  "field_{i}": "{"x" * 100}"' for i in range(45)) + "\n}"
    assert "OPT007" in write("## Output", "json", large)

    separated = template
    assert "OPT007" in write("## Output\n\n## Reference data", "json", separated)
