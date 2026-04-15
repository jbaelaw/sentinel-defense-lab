from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from .provider import ChatMessage, LLMProvider
from .tools import ToolRegistry

logger = logging.getLogger(__name__)


@dataclass
class AgentStep:
    step_number: int
    action: str
    tool_name: str | None = None
    tool_input: dict[str, Any] | None = None
    tool_output: str | None = None
    content: str | None = None


@dataclass
class AgentFinding:
    title: str
    description: str
    severity: str
    confidence: str
    layer: str
    affected_surface: str
    recommendation: str
    rationale: str
    evidence_title: str
    evidence_content: str


@dataclass
class AgentResult:
    agent_role: str
    steps: list[AgentStep]
    findings: list[AgentFinding]
    summary: str
    total_steps: int
    total_tokens: int


class AgentRunner:
    def __init__(
        self,
        provider: LLMProvider,
        tool_registry: ToolRegistry,
        role: str,
        system_prompt: str,
        max_steps: int = 40,
        temperature: float = 0.2,
    ) -> None:
        self._provider = provider
        self._tools = tool_registry
        self._role = role
        self._system_prompt = system_prompt
        self._max_steps = max_steps
        self._temperature = temperature

    def run(self, initial_context: str) -> AgentResult:
        messages: list[ChatMessage] = [
            ChatMessage(role="system", content=self._system_prompt),
            ChatMessage(role="user", content=initial_context),
        ]
        steps: list[AgentStep] = []
        total_tokens = 0
        step_counter = 0
        exhausted = False

        while step_counter < self._max_steps and not exhausted:
            try:
                response = self._provider.chat_completion(
                    messages=messages,
                    tools=self._tools.specs,
                    temperature=self._temperature,
                )
            except Exception:
                logger.exception("Agent %s provider call failed at step %d", self._role, step_counter)
                break

            total_tokens += response.usage.get("total_tokens", 0)

            if not response.tool_calls:
                step_counter += 1
                steps.append(
                    AgentStep(
                        step_number=step_counter,
                        action="final_answer",
                        content=response.content or "",
                    )
                )
                break

            assistant_msg = ChatMessage(
                role="assistant",
                content=response.content,
                tool_calls=response.tool_calls,
            )
            messages.append(assistant_msg)

            for tool_call in response.tool_calls:
                if step_counter >= self._max_steps:
                    exhausted = True
                    break

                step_counter += 1
                steps.append(
                    AgentStep(
                        step_number=step_counter,
                        action="tool_call",
                        tool_name=tool_call.tool_name,
                        tool_input=tool_call.arguments,
                    )
                )

                result = self._tools.execute(tool_call)

                step_counter += 1
                steps.append(
                    AgentStep(
                        step_number=step_counter,
                        action="tool_result",
                        tool_name=tool_call.tool_name,
                        tool_output=result.content,
                    )
                )

                messages.append(
                    ChatMessage(
                        role="tool",
                        content=result.content,
                        tool_call_id=tool_call.call_id,
                        name=tool_call.tool_name,
                    )
                )

            if exhausted or step_counter >= self._max_steps:
                logger.warning(
                    "Agent %s hit max steps (%d)", self._role, self._max_steps,
                )
                break

        findings = self._collect_findings()
        summary = self._build_summary(steps, findings)

        return AgentResult(
            agent_role=self._role,
            steps=steps,
            findings=findings,
            summary=summary,
            total_steps=len(steps),
            total_tokens=total_tokens,
        )

    def _collect_findings(self) -> list[AgentFinding]:
        raw_findings: list[dict[str, Any]] = self._tools.context.get("findings", [])
        findings: list[AgentFinding] = []
        for raw in raw_findings:
            evidence = raw.get("evidence", {})
            findings.append(
                AgentFinding(
                    title=raw.get("title", ""),
                    description=raw.get("description", ""),
                    severity=raw.get("severity", "medium"),
                    confidence=raw.get("confidence", "medium"),
                    layer=raw.get("layer", "application"),
                    affected_surface=raw.get("affected_surface", ""),
                    recommendation=raw.get("recommendation", ""),
                    rationale=raw.get("rationale", ""),
                    evidence_title=evidence.get("title", raw.get("evidence_title", "")),
                    evidence_content=evidence.get("content", raw.get("evidence_content", "")),
                )
            )
        return findings

    def _build_summary(
        self,
        steps: list[AgentStep],
        findings: list[AgentFinding],
    ) -> str:
        tool_calls = [s for s in steps if s.action == "tool_call"]
        final = next((s for s in steps if s.action == "final_answer"), None)

        severity_counts: dict[str, int] = {}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        parts = [
            f"{self._role} completed with {len(findings)} finding(s) "
            f"across {len(tool_calls)} tool call(s).",
        ]
        if severity_counts:
            breakdown = ", ".join(
                f"{count} {sev}" for sev, count in sorted(severity_counts.items())
            )
            parts.append(f"Severity breakdown: {breakdown}.")
        if final and final.content:
            parts.append(final.content[:500])

        return " ".join(parts)
