"""Zero-dependency drop-in framework adapters for RemMap middleware.

All adapters use duck-typing and optional runtime inspection -- no third-party
agent SDKs are imported at module load time, keeping pip install remmap pure stdlib.
"""

from __future__ import annotations

import functools
import inspect
import json
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Sequence

from remmap._data_masking import MaskingError
from remmap.embed import Decision, Policy
from remmap.middleware.core import ToolGuard
from remmap.middleware.policy import GuardPolicy, GuardViolation
from remmap.middleware.sinks import AuditSink
from remmap.policy import RemMapPolicy


def _ensure_guard(
    policy: GuardPolicy | Policy | RemMapPolicy | None = None,
    *,
    guard: ToolGuard | None = None,
    sinks: list[AuditSink] | None = None,
    framework: str = "generic",
    server_name: str | None = None,
) -> ToolGuard:
    if guard is not None:
        return guard
    return ToolGuard(policy=policy, sinks=sinks, framework=framework, server_name=server_name)


def _parse_json_if_str(value: Any) -> Any:
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                return value
    return value


# ---------------------------------------------------------------------------
# 1. MCP Server & Client Adapter (FastMCP + standard MCP)
# ---------------------------------------------------------------------------

class _GuardedMCPClientProxy:
    """Lightweight proxy wrapping an MCP client session call_tool() method."""

    def __init__(self, client: Any, guard: ToolGuard, server_name: str | None = None) -> None:
        self._client = client
        self._guard = guard
        self._server_name = server_name

    def __getattr__(self, item: str) -> Any:
        return getattr(self._client, item)

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None, *args: Any, **kwargs: Any) -> Any:
        target_fn = getattr(self._client, 'call_tool')
        if inspect.iscoroutinefunction(target_fn):
            async def _run() -> Any:
                return await self._guard.acall(
                    name,
                    target_fn,
                    name,
                    arguments,
                    *args,
                    arguments=arguments,
                    server_name=self._server_name,
                    framework="mcp",
                    **kwargs,
                )
            return _run()
        return self._guard.call(
            name,
            target_fn,
            name,
            arguments,
            *args,
            arguments=arguments,
            server_name=self._server_name,
            framework="mcp",
            **kwargs,
        )


class MCPToolGuard:
    """Guardrail adapter for FastMCP and standard MCP servers and clients."""

    def __init__(
        self,
        policy: GuardPolicy | Policy | RemMapPolicy | None = None,
        *,
        guard: ToolGuard | None = None,
        server_name: str | None = None,
        sinks: list[AuditSink] | None = None,
    ) -> None:
        self.guard = _ensure_guard(
            policy,
            guard=guard,
            sinks=sinks,
            framework="mcp",
            server_name=server_name,
        )
        self.server_name = server_name

    def wrap_tool(self, func: Callable[..., Any], *, name: str | None = None) -> Callable[..., Any]:
        """Wrap an MCP tool handler function (sync or async)."""
        return self.guard.wrap(
            func,
            name=name,
            server_name=self.server_name,
            framework="mcp",
        )

    def wrap_call_tool_handler(self, handler: Callable[..., Any]) -> Callable[..., Any]:
        """Wrap a low-level MCP Server.call_tool(name, arguments) dispatcher."""
        if inspect.iscoroutinefunction(handler):
            @functools.wraps(handler)
            async def _async_dispatch(name: str, arguments: dict[str, Any] | None = None, *args: Any, **kwargs: Any) -> Any:
                return await self.guard.acall(
                    name,
                    handler,
                    name,
                    arguments,
                    *args,
                    arguments=arguments,
                    server_name=self.server_name,
                    framework="mcp",
                    **kwargs,
                )
            return _async_dispatch

        @functools.wraps(handler)
        def _sync_dispatch(name: str, arguments: dict[str, Any] | None = None, *args: Any, **kwargs: Any) -> Any:
            return self.guard.call(
                name,
                handler,
                name,
                arguments,
                *args,
                arguments=arguments,
                server_name=self.server_name,
                framework="mcp",
                **kwargs,
            )
        return _sync_dispatch

    def wrap_server(self, server: Any) -> Any:
        """Intercept @server.tool() / server.add_tool() on a FastMCP or MCP server instance."""
        orig_tool = getattr(server, 'tool', None)
        if callable(orig_tool):
            @functools.wraps(orig_tool)
            def _guarded_tool(*d_args: Any, **d_kwargs: Any) -> Any:
                # Direct @server.tool usage without parentheses
                if len(d_args) == 1 and callable(d_args[0]) and not d_kwargs:
                    fn = d_args[0]
                    wrapped = self.wrap_tool(fn)
                    return orig_tool(wrapped)
                explicit_name = d_kwargs.get('name')
                inner_dec = orig_tool(*d_args, **d_kwargs)
                if callable(inner_dec):
                    def _apply(fn: Callable[..., Any]) -> Any:
                        wrapped = self.wrap_tool(fn, name=explicit_name)
                        return inner_dec(wrapped)
                    return _apply
                return inner_dec
            setattr(server, 'tool', _guarded_tool)

        orig_add_tool = getattr(server, 'add_tool', None)
        if callable(orig_add_tool):
            @functools.wraps(orig_add_tool)
            def _guarded_add_tool(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
                wrapped = self.wrap_tool(fn, name=kwargs.get('name')) if callable(fn) else fn
                return orig_add_tool(wrapped, *args, **kwargs)
            setattr(server, 'add_tool', _guarded_add_tool)

        return server

    def wrap_client(self, client: Any, *, server_name: str | None = None) -> Any:
        """Wrap an MCP client session so call_tool() is guarded on inputs and outputs."""
        return _GuardedMCPClientProxy(client, self.guard, server_name=server_name or self.server_name)


def wrap_mcp_server(
    server: Any,
    *,
    policy: GuardPolicy | Policy | RemMapPolicy | None = None,
    guard: ToolGuard | None = None,
    server_name: str | None = None,
    sinks: list[AuditSink] | None = None,
) -> Any:
    """One-line helper to attach RemMap guardrails to a FastMCP or MCP server."""
    return MCPToolGuard(policy=policy, guard=guard, server_name=server_name, sinks=sinks).wrap_server(server)


# ---------------------------------------------------------------------------
# 2. LangChain & LangGraph Adapter
# ---------------------------------------------------------------------------

class _GuardedToolProxy:
    """Duck-typed wrapper around LangChain / CrewAI tool objects."""

    def __init__(self, tool: Any, guard: ToolGuard, *, framework: str) -> None:
        self._tool = tool
        self._guard = guard
        self._framework = framework
        self.name = getattr(tool, "name", getattr(tool, "__name__", "tool"))
        self.description = getattr(tool, "description", "")

    def __getattr__(self, item: str) -> Any:
        return getattr(self._tool, item)

    def _extract_args(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        if kwargs and not args:
            return kwargs
        if len(args) == 1 and not kwargs:
            return args[0]
        return {'args': list(args), 'kwargs': kwargs}

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        target = getattr(self._tool, '_run', self._tool)
        return self._guard.call(
            self.name,
            target,
            *args,
            arguments=self._extract_args(args, kwargs),
            framework=self._framework,
            **kwargs,
        )

    async def _arun(self, *args: Any, **kwargs: Any) -> Any:
        target = getattr(self._tool, '_arun', None) or getattr(self._tool, '_run', self._tool)
        return await self._guard.acall(
            self.name,
            target,
            *args,
            arguments=self._extract_args(args, kwargs),
            framework=self._framework,
            **kwargs,
        )

    def run(self, *args: Any, **kwargs: Any) -> Any:
        target = getattr(self._tool, 'run', None) or getattr(self._tool, '_run', self._tool)
        return self._guard.call(
            self.name,
            target,
            *args,
            arguments=self._extract_args(args, kwargs),
            framework=self._framework,
            **kwargs,
        )

    async def arun(self, *args: Any, **kwargs: Any) -> Any:
        target = getattr(self._tool, 'arun', None) or getattr(self._tool, '_arun', None) or getattr(self._tool, 'run', self._tool)
        return await self._guard.acall(
            self.name,
            target,
            *args,
            arguments=self._extract_args(args, kwargs),
            framework=self._framework,
            **kwargs,
        )

    def invoke(self, tool_input: Any, *args: Any, **kwargs: Any) -> Any:
        target = getattr(self._tool, 'invoke', None) or getattr(self._tool, 'run', self._tool)
        return self._guard.call(
            self.name,
            target,
            tool_input,
            *args,
            arguments=tool_input,
            framework=self._framework,
            **kwargs,
        )

    async def ainvoke(self, tool_input: Any, *args: Any, **kwargs: Any) -> Any:
        target = getattr(self._tool, 'ainvoke', None) or getattr(self._tool, 'arun', None) or getattr(self._tool, 'invoke', self._tool)
        return await self._guard.acall(
            self.name,
            target,
            tool_input,
            *args,
            arguments=tool_input,
            framework=self._framework,
            **kwargs,
        )

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        if callable(self._tool):
            return self._guard.call(
                self.name,
                self._tool,
                *args,
                arguments=self._extract_args(args, kwargs),
                framework=self._framework,
                **kwargs,
            )
        return self.run(*args, **kwargs)


class LangChainToolGuard:
    """Middleware adapter for LangChain BaseTool / StructuredTool and LangGraph wrap_tool_call."""

    def __init__(
        self,
        policy: GuardPolicy | Policy | RemMapPolicy | None = None,
        *,
        guard: ToolGuard | None = None,
        sinks: list[AuditSink] | None = None,
    ) -> None:
        self.guard = _ensure_guard(policy, guard=guard, sinks=sinks, framework="langchain")

    def wrap_tool(self, tool: Any) -> Any:
        """Wrap a LangChain BaseTool, StructuredTool, or callable."""
        if inspect.isfunction(tool) or inspect.ismethod(tool):
            return self.guard.wrap(tool, framework="langchain")
        return _GuardedToolProxy(tool, self.guard, framework="langchain")

    def wrap_tools(self, tools: Iterable[Any]) -> list[Any]:
        return [self.wrap_tool(t) for t in tools]

    def _parse_request(self, request: Any) -> tuple[str, Any]:
        if hasattr(request, 'tool_call'):
            tc = request.tool_call
            if isinstance(tc, dict):
                return str(tc.get("name", "unknown_tool")), tc.get("args")
            return str(getattr(tc, "name", "unknown_tool")), getattr(tc, "args", None)
        if isinstance(request, dict):
            return str(request.get("name", "unknown_tool")), request.get("args", request.get("arguments"))
        return str(getattr(request, "name", "unknown_tool")), getattr(request, "args", None)

    def _masking_request(self, request: Any) -> Any:
        """Copy a framework request with masked tool arguments."""
        masker = self.guard._new_masker()
        if isinstance(request, dict):
            return masker.mask(request)
        tc = getattr(request, "tool_call", None)
        if isinstance(tc, dict):
            masked = masker.mask(tc)
            if masked is tc:
                return request
            override = getattr(request, "override", None)
            if callable(override):
                return override(tool_call=masked)
            raise MaskingError("Framework request cannot be copied with masked tool data.")
        masked_request = masker.mask(request)
        if masked_request is not request:
            return masked_request
        _, args = self._parse_request(request)
        before = sum(masker.counts.values())
        masker.mask(args)
        if sum(masker.counts.values()) != before:
            raise MaskingError("Framework request cannot be copied with masked tool data.")
        return request

    def _needs_input_masking(self) -> bool:
        policy = self.guard.policy
        return policy.sensitive_data_action == "mask" and "input" in policy.sensitive_data_directions

    def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        """LangGraph / LangChain v1 synchronous wrap_tool_call middleware hook."""
        tool_name, tool_args = self._parse_request(request)
        if self._needs_input_masking():
            original_handler = handler

            def masked_handler(req: Any) -> Any:
                if isinstance(request, dict):
                    return original_handler(req)
                return original_handler(self._masking_request(request))

            handler = masked_handler
        return self.guard.call(
            tool_name,
            handler,
            request,
            arguments=tool_args,
            framework="langchain",
        )

    async def awrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        """LangGraph / LangChain v1 asynchronous awrap_tool_call middleware hook."""
        tool_name, tool_args = self._parse_request(request)
        if self._needs_input_masking():
            original_handler = handler

            def masked_handler(req: Any) -> Any:
                if isinstance(request, dict):
                    return original_handler(req)
                return original_handler(self._masking_request(request))

            handler = masked_handler
        return await self.guard.acall(
            tool_name,
            handler,
            request,
            arguments=tool_args,
            framework="langchain",
        )


def wrap_langchain_tool(
    tool: Any,
    *,
    policy: GuardPolicy | Policy | RemMapPolicy | None = None,
    guard: ToolGuard | None = None,
    sinks: list[AuditSink] | None = None,
) -> Any:
    """One-line helper to wrap a LangChain tool."""
    return LangChainToolGuard(policy=policy, guard=guard, sinks=sinks).wrap_tool(tool)


class LangChainCallbackGuard:
    """Duck-typed LangChain BaseCallbackHandler for 1-line callbacks=[LangChainCallbackGuard(...)]."""

    ignore_llm: bool = True
    ignore_chain: bool = True
    ignore_agent: bool = True
    ignore_retriever: bool = True
    ignore_chat_model: bool = True
    raise_error: bool = True

    def __init__(
        self,
        policy: GuardPolicy | Policy | RemMapPolicy | None = None,
        *,
        guard: ToolGuard | None = None,
        sinks: list[AuditSink] | None = None,
    ) -> None:
        self.guard = _ensure_guard(policy, guard=guard, sinks=sinks, framework="langchain")
        self._active_tool_by_run: dict[str, str] = {}

    def on_tool_start(
        self,
        serialized: dict[str, Any],
        input_str: str,
        *,
        run_id: Any = None,
        inputs: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> Decision:
        name = str((serialized or {}).get("name") or kwargs.get("name") or "unknown_tool")
        if run_id is not None:
            self._active_tool_by_run[str(run_id)] = name
        payload = inputs if inputs is not None else _parse_json_if_str(input_str)
        dec = self.guard.evaluate_input(name, payload, framework="langchain")
        if dec.verdict == "deny":
            raise GuardViolation(dec, tool_name=name, phase="input")
        return dec

    def on_tool_end(
        self,
        output: Any,
        *,
        run_id: Any = None,
        name: str | None = None,
        **kwargs: Any,
    ) -> Decision:
        tool_name = name or (self._active_tool_by_run.pop(str(run_id), None) if run_id is not None else None) or 'unknown_tool'
        dec = self.guard.evaluate_output(tool_name, output, framework="langchain")
        if dec.verdict == "deny":
            raise GuardViolation(dec, tool_name=tool_name, phase="output")
        return dec

    def on_tool_error(self, error: BaseException, *, run_id: Any = None, **kwargs: Any) -> None:
        if run_id is not None:
            self._active_tool_by_run.pop(str(run_id), None)

    async def aon_tool_start(
        self,
        serialized: dict[str, Any],
        input_str: str,
        *,
        run_id: Any = None,
        inputs: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> Decision:
        return self.on_tool_start(serialized, input_str, run_id=run_id, inputs=inputs, **kwargs)

    async def aon_tool_end(
        self,
        output: Any,
        *,
        run_id: Any = None,
        name: str | None = None,
        **kwargs: Any,
    ) -> Decision:
        return self.on_tool_end(output, run_id=run_id, name=name, **kwargs)

    async def aon_tool_error(self, error: BaseException, *, run_id: Any = None, **kwargs: Any) -> None:
        self.on_tool_error(error, run_id=run_id, **kwargs)


# ---------------------------------------------------------------------------
# 3. CrewAI Adapter
# ---------------------------------------------------------------------------

class CrewAIToolGuard:
    """Middleware adapter for CrewAI BaseTool instances, @tool functions, and tool hooks."""

    def __init__(
        self,
        policy: GuardPolicy | Policy | RemMapPolicy | None = None,
        *,
        guard: ToolGuard | None = None,
        sinks: list[AuditSink] | None = None,
    ) -> None:
        self.guard = _ensure_guard(policy, guard=guard, sinks=sinks, framework="crewai")

    def wrap_tool(self, tool: Any) -> Any:
        """Wrap a CrewAI BaseTool or @tool callable."""
        if inspect.isfunction(tool) or inspect.ismethod(tool):
            return self.guard.wrap(tool, framework="crewai")
        return _GuardedToolProxy(tool, self.guard, framework="crewai")

    def wrap_tools(self, tools: Sequence[Any]) -> list[Any]:
        return [self.wrap_tool(t) for t in tools]

    def before_tool_call(self, context: Any, *, raise_on_deny: bool = True) -> bool:
        """CrewAI before_tool_call hook (returns False or raises GuardViolation on deny)."""
        if isinstance(context, dict):
            name = str(context.get("tool_name") or context.get("name") or "unknown_tool")
            args = context.get("tool_input", context.get("arguments"))
        else:
            name = str(getattr(context, "tool_name", None) or getattr(context, "name", "unknown_tool"))
            args = getattr(context, "tool_input", getattr(context, "arguments", None))
        dec = self.guard.evaluate_input(name, args, framework="crewai")
        if dec.verdict == "deny":
            if raise_on_deny:
                raise GuardViolation(dec, tool_name=name, phase="input")
            return False
        return True

    def after_tool_call(self, context: Any, *, raise_on_deny: bool = True) -> Any:
        """CrewAI after_tool_call hook inspecting tool output."""
        if isinstance(context, dict):
            name = str(context.get("tool_name") or context.get("name") or "unknown_tool")
            result = context.get("tool_result", context.get("result"))
        else:
            name = str(getattr(context, "tool_name", None) or getattr(context, "name", "unknown_tool"))
            result = getattr(context, "tool_result", getattr(context, "result", None))
        dec = self.guard.evaluate_output(name, result, framework="crewai")
        if dec.verdict == "deny" and raise_on_deny:
            raise GuardViolation(dec, tool_name=name, phase="output")
        policy = self.guard.policy
        if policy.sensitive_data_action == "mask" and "output" in policy.sensitive_data_directions:
            return self.guard._new_masker().mask(result)
        return result


def wrap_crewai_tool(
    tool: Any,
    *,
    policy: GuardPolicy | Policy | RemMapPolicy | None = None,
    guard: ToolGuard | None = None,
    sinks: list[AuditSink] | None = None,
) -> Any:
    """One-line helper to wrap a CrewAI tool."""
    return CrewAIToolGuard(policy=policy, guard=guard, sinks=sinks).wrap_tool(tool)


# ---------------------------------------------------------------------------
# 4. OpenAI Agents SDK Adapter
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OpenAIGuardrailOutput:
    """Structured output matching OpenAI Agents SDK ToolGuardrailFunctionOutput semantics."""

    tripwire_triggered: bool
    output_info: dict[str, Any]
    verdict: str
    reason: str
    decision: Decision

    @property
    def behavior(self) -> dict[str, Any]:
        if self.tripwire_triggered:
            return {"type": "reject_content", "message": self.reason}
        return {"type": "allow"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "tripwire_triggered": self.tripwire_triggered,
            "verdict": self.verdict,
            "reason": self.reason,
            "behavior": self.behavior,
            "output_info": self.output_info,
            "decision": self.decision.to_dict(),
        }

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]


class OpenAIAgentsGuard:
    """Tool input/output guardrail hooks and FunctionTool wrapper for OpenAI Agents SDK."""

    def __init__(
        self,
        policy: GuardPolicy | Policy | RemMapPolicy | None = None,
        *,
        guard: ToolGuard | None = None,
        sinks: list[AuditSink] | None = None,
    ) -> None:
        self.guard = _ensure_guard(policy, guard=guard, sinks=sinks, framework="openai-agents")

    def _extract_input_fields(self, data: Any, tool_name: str | None, tool_arguments: Any) -> tuple[str, Any]:
        name = tool_name
        args = tool_arguments
        if data is not None:
            ctx = getattr(data, 'context', None)
            if name is None:
                name = (
                    getattr(ctx, 'tool_name', None)
                    or getattr(data, 'tool_name', None)
                    or getattr(data, 'name', None)
                    or (data.get('tool_name') or data.get('name') if isinstance(data, dict) else None)
                )
            if args is None:
                if ctx is not None and hasattr(ctx, 'tool_arguments'):
                    args = getattr(ctx, 'tool_arguments')
                elif hasattr(data, 'tool_arguments'):
                    args = getattr(data, 'tool_arguments')
                elif hasattr(data, 'arguments'):
                    args = getattr(data, 'arguments')
                elif isinstance(data, dict):
                    args = data.get('tool_arguments', data.get('arguments', data.get('args')))
        return str(name or "unknown_tool"), _parse_json_if_str(args)

    def input_guardrail(
        self,
        data: Any = None,
        *,
        tool_name: str | None = None,
        tool_arguments: Any = None,
    ) -> OpenAIGuardrailOutput:
        """Evaluate an OpenAI Agents SDK tool input guardrail."""
        name, args = self._extract_input_fields(data, tool_name, tool_arguments)
        dec = self.guard.evaluate_input(name, args, framework="openai-agents")
        return OpenAIGuardrailOutput(
            tripwire_triggered=dec.verdict == "deny",
            output_info=dec.to_dict(),
            verdict=dec.verdict,
            reason=dec.reason,
            decision=dec,
        )

    async def ainput_guardrail(
        self,
        data: Any = None,
        *,
        tool_name: str | None = None,
        tool_arguments: Any = None,
    ) -> OpenAIGuardrailOutput:
        return self.input_guardrail(data, tool_name=tool_name, tool_arguments=tool_arguments)

    def output_guardrail(
        self,
        data: Any = None,
        *,
        tool_name: str | None = None,
        output: Any = None,
    ) -> OpenAIGuardrailOutput:
        """Evaluate an OpenAI Agents SDK tool output guardrail."""
        name, _ = self._extract_input_fields(data, tool_name, None)
        out_val = output
        if out_val is None and data is not None:
            if hasattr(data, 'output'):
                out_val = getattr(data, 'output')
            elif isinstance(data, dict):
                out_val = data.get('output')
        dec = self.guard.evaluate_output(name, out_val, framework="openai-agents")
        return OpenAIGuardrailOutput(
            tripwire_triggered=dec.verdict == "deny",
            output_info=dec.to_dict(),
            verdict=dec.verdict,
            reason=dec.reason,
            decision=dec,
        )

    async def aoutput_guardrail(
        self,
        data: Any = None,
        *,
        tool_name: str | None = None,
        output: Any = None,
    ) -> OpenAIGuardrailOutput:
        return self.output_guardrail(data, tool_name=tool_name, output=output)

    def wrap_function_tool(self, tool: Any) -> Any:
        """Wrap an OpenAI Agents SDK FunctionTool by intercepting on_invoke_tool."""
        orig = getattr(tool, 'on_invoke_tool', None)
        if not callable(orig):
            return self.guard.wrap(tool, framework="openai-agents")
        tool_name = str(getattr(tool, "name", "function_tool"))

        @functools.wraps(orig)
        async def _guarded_invoke(ctx: Any, args_json: str) -> Any:
            parsed = _parse_json_if_str(args_json)
            return await self.guard.acall(
                tool_name,
                orig,
                ctx,
                args_json,
                arguments=parsed,
                framework="openai-agents",
            )

        setattr(tool, 'on_invoke_tool', _guarded_invoke)
        return tool


# ---------------------------------------------------------------------------
# 5. Claude Agent SDK & Anthropic Tool-Use Adapter
# ---------------------------------------------------------------------------

class ClaudeAgentGuard:
    """PreToolUse / PostToolUse hooks and tool dispatcher for Claude Agent SDK."""

    def __init__(
        self,
        policy: GuardPolicy | Policy | RemMapPolicy | None = None,
        *,
        guard: ToolGuard | None = None,
        sinks: list[AuditSink] | None = None,
    ) -> None:
        self.guard = _ensure_guard(policy, guard=guard, sinks=sinks, framework="claude-agent")

    def pre_tool_use_hook(
        self,
        input_data: dict[str, Any],
        tool_use_id: str | None = None,
        context: Any = None,
    ) -> dict[str, Any]:
        """Synchronous Claude Agent SDK PreToolUse hook callback."""
        tool_name = str(input_data.get("tool_name") or input_data.get("name") or "unknown_tool")
        tool_input = input_data.get("tool_input", input_data.get("input"))
        dec = self.guard.evaluate_input(tool_name, tool_input, framework="claude-agent")
        permission = "deny" if dec.verdict == "deny" else "allow"
        resp: dict[str, Any] = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": permission,
                "permissionDecisionReason": dec.reason,
            },
            "remmapDecision": dec.to_dict(),
        }
        if tool_use_id is not None:
            resp["toolUseId"] = tool_use_id
        return resp

    async def apre_tool_use_hook(
        self,
        input_data: dict[str, Any],
        tool_use_id: str | None = None,
        context: Any = None,
    ) -> dict[str, Any]:
        """Asynchronous Claude Agent SDK PreToolUse hook callback."""
        return self.pre_tool_use_hook(input_data, tool_use_id=tool_use_id, context=context)

    def post_tool_use_hook(
        self,
        input_data: dict[str, Any],
        tool_use_id: str | None = None,
        context: Any = None,
    ) -> dict[str, Any]:
        """Synchronous Claude Agent SDK PostToolUse hook callback."""
        tool_name = str(input_data.get("tool_name") or input_data.get("name") or "unknown_tool")
        tool_response = input_data.get("tool_response", input_data.get("output"))
        dec = self.guard.evaluate_output(tool_name, tool_response, framework="claude-agent")
        resp: dict[str, Any] = {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": dec.reason if dec.verdict != "allow" else "",
            },
            "remmapDecision": dec.to_dict(),
        }
        if dec.verdict == "deny":
            resp["decision"] = "block"
            resp["reason"] = dec.reason
        if tool_use_id is not None:
            resp["toolUseId"] = tool_use_id
        return resp

    async def apost_tool_use_hook(
        self,
        input_data: dict[str, Any],
        tool_use_id: str | None = None,
        context: Any = None,
    ) -> dict[str, Any]:
        """Asynchronous Claude Agent SDK PostToolUse hook callback."""
        return self.post_tool_use_hook(input_data, tool_use_id=tool_use_id, context=context)

    def hooks_dict(self, *, matcher: str = ".*") -> dict[str, list[dict[str, Any]]]:
        """Return a ClaudeAgentOptions-compatible hooks mapping."""
        return {
            "PreToolUse": [{"matcher": matcher, "hooks": [self.apre_tool_use_hook]}],
            "PostToolUse": [{"matcher": matcher, "hooks": [self.apost_tool_use_hook]}],
        }

    def dispatch_tool_use(
        self,
        tool_use_block: Any,
        registry: dict[str, Callable[..., Any]],
    ) -> Any:
        """Guard and dispatch an Anthropic SDK tool_use block against a handler registry."""
        if isinstance(tool_use_block, dict):
            name = str(tool_use_block.get("name", ""))
            tool_input = tool_use_block.get("input") or {}
        else:
            name = str(getattr(tool_use_block, "name", ""))
            tool_input = getattr(tool_use_block, "input", None) or {}
        if name not in registry:
            raise KeyError(f"Unknown tool: {name!r}")
        fn = registry[name]
        if isinstance(tool_input, dict):
            return self.guard.call(name, fn, arguments=tool_input, framework="claude-agent", **tool_input)
        return self.guard.call(name, fn, tool_input, arguments=tool_input, framework="claude-agent")

    async def adispatch_tool_use(
        self,
        tool_use_block: Any,
        registry: dict[str, Callable[..., Any]],
    ) -> Any:
        """Async guard and dispatch for an Anthropic SDK tool_use block."""
        if isinstance(tool_use_block, dict):
            name = str(tool_use_block.get("name", ""))
            tool_input = tool_use_block.get("input") or {}
        else:
            name = str(getattr(tool_use_block, "name", ""))
            tool_input = getattr(tool_use_block, "input", None) or {}
        if name not in registry:
            raise KeyError(f"Unknown tool: {name!r}")
        fn = registry[name]
        if isinstance(tool_input, dict):
            return await self.guard.acall(name, fn, arguments=tool_input, framework="claude-agent", **tool_input)
        return await self.guard.acall(name, fn, tool_input, arguments=tool_input, framework="claude-agent")
