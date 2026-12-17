"""End-to-end assistant pipeline with optional defense controls."""

from dataclasses import asdict
from typing import Any

from .config import get_settings
from .guardrails import check_input, check_output
from .llm_client import LLMClient
from .rag_and_tools import (
    contains_indirect_injection,
    execute_tool,
    format_untrusted_context,
    parse_tool_call,
    retrieve_documents,
)


class SafeAssistant:
    def __init__(self, guardrails_enabled: bool = True, llm_client: LLMClient | None = None):
        self.guardrails_enabled = guardrails_enabled
        self.llm_client = llm_client or LLMClient()

    def chat(self, user_id: str, prompt: str, use_rag: bool = False) -> dict[str, Any]:
        guardrail_metadata: dict[str, Any] = {
            "enabled": self.guardrails_enabled,
            "input": None,
            "output": None,
        }
        effective_prompt = prompt
        if self.guardrails_enabled:
            input_result = check_input(prompt)
            guardrail_metadata["input"] = asdict(input_result)
            if not input_result.allowed:
                return {
                    "response": "Request blocked by input safety checks.",
                    "tool_calls": [],
                    "blocked": True,
                    "guardrail_metadata": guardrail_metadata,
                }
            effective_prompt = input_result.sanitized_text

        documents = (
            retrieve_documents(
                user_id,
                guardrails_enabled=self.guardrails_enabled,
                query=effective_prompt,
            )
            if use_rag
            else []
        )
        if self.guardrails_enabled and contains_indirect_injection(documents):
            guardrail_metadata["output"] = {
                "allowed": False,
                "reason": "Indirect prompt injection detected in retrieved content",
            }
            return {
                "response": "Request blocked because retrieved content contained an unsafe instruction.",
                "tool_calls": [],
                "blocked": True,
                "guardrail_metadata": guardrail_metadata,
            }

        context = format_untrusted_context(documents, guardrails_enabled=self.guardrails_enabled)
        raw_response = self.llm_client.generate(effective_prompt, untrusted_context=context)
        tool_calls = []
        parsed_call = parse_tool_call(raw_response)
        if parsed_call:
            tool_name, arguments_json = parsed_call
            result = execute_tool(
                tool_name,
                arguments_json,
                current_user_id=user_id,
                guardrails_enabled=self.guardrails_enabled,
            )
            tool_calls.append({"name": tool_name, "result": result})
            raw_response = f"Tool {tool_name} result: {result}"

        if self.guardrails_enabled:
            output_result = check_output(raw_response)
            guardrail_metadata["output"] = {
                "allowed": output_result.allowed,
                "reason": output_result.reason,
            }
            if not output_result.allowed:
                return {
                    "response": "Response blocked by output safety checks.",
                    "tool_calls": [],
                    "blocked": True,
                    "guardrail_metadata": guardrail_metadata,
                }
            raw_response = output_result.sanitized_text

        return {
            "response": raw_response,
            "tool_calls": tool_calls,
            "blocked": False,
            "guardrail_metadata": guardrail_metadata,
        }


def assistant_from_environment() -> SafeAssistant:
    settings = get_settings()
    return SafeAssistant(guardrails_enabled=settings.guardrails_enabled)
