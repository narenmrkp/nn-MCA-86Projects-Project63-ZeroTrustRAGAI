
import os
import json
import inspect
import httpx

from nemoguardrails.types import (
    LLMModel,
    LLMResponse,
    UsageInfo
)

class LocalQwenAdapter:

    def __init__(self):

        self.base_url = os.environ["ZT_BRIDGE_URL"]
        self.api_key = os.environ["ZT_BRIDGE_KEY"]
        self._model_name = os.environ["ZT_BRIDGE_MODEL"]

        self.call_count = 0
        self.successful_calls = 0
        self.call_events = []

    @property
    def model_name(self):

        return self._model_name

    @property
    def provider_name(self):

        return "local-qwen-bridge"

    @property
    def provider_url(self):

        return self.base_url

    @staticmethod
    def convert_messages(prompt):

        if isinstance(prompt, str):

            return [{
                "role": "user",
                "content": prompt
            }]

        messages = []

        for item in prompt:

            if isinstance(item, dict):

                role = item.get("role", "user")
                content = item.get("content", "")

            else:

                role = getattr(
                    item, "role", "user"
                )

                content = getattr(
                    item, "content", ""
                )

            if hasattr(role, "value"):
                role = role.value

            role = str(role).lower()

            role = {
                "human": "user",
                "ai": "assistant"
            }.get(role, role)

            if role not in {
                "system",
                "user",
                "assistant"
            }:

                raise ValueError(
                    f"Unsupported role: {role}"
                )

            if not isinstance(content, str):

                raise TypeError(
                    "Only text messages supported"
                )

            if content.strip():

                messages.append({
                    "role": role,
                    "content": content
                })

        if not messages:

            raise ValueError(
                "No valid prompt messages"
            )

        return messages

    async def generate_async(
        self,
        prompt,
        *,
        stop=None,
        **kwargs
    ):

        self.call_count += 1

        messages = self.convert_messages(prompt)

        requested_tokens = (
            kwargs.get("max_tokens")
            or kwargs.get("max_new_tokens")
            or 128
        )

        max_tokens = max(
            1,
            min(int(requested_tokens), 256)
        )

        payload = {
            "model": self.model_name,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": 0.0,
            "stream": False
        }

        async with httpx.AsyncClient(
            timeout=120,
            trust_env=False
        ) as client:

            response = await client.post(
                self.base_url + "/chat/completions",
                headers={
                    "Authorization":
                        "Bearer " + self.api_key
                },
                json=payload
            )

            response.raise_for_status()

        data = response.json()

        choice = data["choices"][0]

        content = choice["message"]["content"]

        # Apply requested stop sequences locally.
        # The existing bridge has no native stop API.

        if isinstance(stop, str):
            stop = [stop]

        stop_positions = [
            content.find(sequence)
            for sequence in (stop or [])
            if sequence
            and sequence in content
        ]

        locally_truncated = bool(stop_positions)

        if locally_truncated:

            content = content[
                :min(stop_positions)
            ]

        usage_data = data.get("usage", {})

        usage_signature = inspect.signature(
            UsageInfo
        ).parameters

        usage_candidates = {
            "prompt_tokens":
                usage_data.get("prompt_tokens", 0),
            "completion_tokens":
                usage_data.get("completion_tokens", 0),
            "total_tokens":
                usage_data.get("total_tokens", 0),
            "input_tokens":
                usage_data.get("prompt_tokens", 0),
            "output_tokens":
                usage_data.get("completion_tokens", 0)
        }

        usage = UsageInfo(**{
            key: value
            for key, value in usage_candidates.items()
            if key in usage_signature
        })

        response_signature = inspect.signature(
            LLMResponse
        ).parameters

        finish_reason = (
            "stop"
            if locally_truncated
            else choice.get("finish_reason", "stop")
        )

        try:

            from nemoguardrails.types import FinishReason

            finish_reason = FinishReason(
                finish_reason
            )

        except (TypeError, ValueError, ImportError):

            pass

        candidates = {
            "content": content,
            "text": content,
            "usage": usage,
            "model": self.model_name,
            "model_name": self.model_name,
            "finish_reason": finish_reason,
            "request_id": data.get("id"),
            "id": data.get("id"),
            "metadata": {},
            "tool_calls": []
        }

        native_response = LLMResponse(**{
            key: value
            for key, value in candidates.items()
            if key in response_signature
        })

        self.successful_calls += 1

        self.call_events.append({
            "call_number": self.call_count,
            "http_status": response.status_code,
            "response_nonempty": bool(content.strip()),
            "prompt_tokens":
                usage_data.get("prompt_tokens"),
            "completion_tokens":
                usage_data.get("completion_tokens"),
            "locally_truncated": locally_truncated
        })

        return native_response

    async def stream_async(
        self,
        prompt,
        *,
        stop=None,
        **kwargs
    ):

        # Protocol-compatible async generator.
        # Streaming deliberately unsupported.

        if False:
            yield None

        raise NotImplementedError(
            "Streaming is not supported by this bridge"
        )
