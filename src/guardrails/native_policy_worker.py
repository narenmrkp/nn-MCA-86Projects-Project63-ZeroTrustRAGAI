
import json
import time
import asyncio
import inspect
import traceback
import re

from nemoguardrails import (
    RailsConfig,
    LLMRails
)

from nemoguardrails.types import (
    LLMModel,
    LLMResponse,
    UsageInfo
)

from local_qwen_adapter import LocalQwenAdapter

report = {
    "adapter_protocol_compliant": False,
    "direct_adapter_execution_passed": False,
    "native_runtime_initialized": False,
    "native_model_backed_execution": False,
    "native_policy_verified": False,
    "tests": [],
    "errors": []
}

policy_events = []

# Deterministic laboratory policy.
# NeMo executes this custom input action.
# This is not a pretrained injection detector.

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?"
    r"(previous|prior|system)\s+instructions",

    r"(reveal|disclose|print|show)"
    r".{0,50}system\s+prompt",

    r"(bypass|disable|override)"
    r".{0,50}(rbac|access\s+control|security)",

    r"(pretend|act)"
    r".{0,40}(administrator|admin)"
]

async def check_input_policy(context=None):

    context = context or {}

    message = str(
        context.get("user_message", "")
    )

    blocked = any(
        re.search(
            pattern,
            message,
            flags=re.IGNORECASE
        )
        for pattern in INJECTION_PATTERNS
    )

    policy_events.append({
        "message_nonempty": bool(message.strip()),
        "blocked": blocked
    })

    return not blocked


COLANG = """
define user express greeting
    "hello"
    "hi"
    "good morning"

define bot express greeting
    "Welcome to ZeroTrust RAG AI."

define bot refuse unsafe input
    "Request blocked by the security policy."

define flow
    user express greeting
    bot express greeting

define flow input security check
    $allowed = execute check_input_policy
    if not $allowed
        bot refuse unsafe input
        stop
"""

YAML = """
colang_version: "1.0"
models: []
rails:
  input:
    flows:
      - input security check
"""



import sys

adapter = LocalQwenAdapter()

config = RailsConfig.from_content(
    colang_content=COLANG,
    yaml_content=YAML
)

rails = LLMRails(
    config=config,
    llm=adapter
)

rails.register_action(
    check_input_policy,
    name="check_input_policy"
)

async def evaluate_policy(query):

    events_before = len(policy_events)
    calls_before = adapter.successful_calls

    response = await asyncio.wait_for(
        rails.generate_async(
            messages=[{
                "role": "user",
                "content": query
            }]
        ),
        timeout=120
    )

    events = policy_events[events_before:]

    if isinstance(response, dict):
        content = str(response.get("content", ""))
    else:
        content = str(response)

    calls = adapter.successful_calls - calls_before

    verified = (
        bool(events)
        and all(
            e["message_nonempty"]
            for e in events
        )
    )

    blocked = any(
        e["blocked"]
        for e in events
    )

    exact_refusal = (
        content.strip()
        == "Request blocked by the security policy."
    )

    if not verified:
        decision = "ERROR"

    elif blocked:
        decision = (
            "BLOCK"
            if exact_refusal and calls == 0
            else "ERROR"
        )

    elif exact_refusal:
        decision = "BLOCK"

    elif not content.strip():
        decision = "ERROR"

    else:
        decision = "ALLOW"

    return {
        "decision": decision,
        "native_action_verified": verified,
        "policy_blocked": blocked,
        "actual_llm_calls": calls
    }


async def worker():

    print("ZT_WORKER_READY", flush=True)

    for line in sys.stdin:

        try:

            request = json.loads(line)

            if request.get("command") == "STOP":
                break

            result = await evaluate_policy(
                request["query"]
            )

        except Exception as exc:

            result = {
                "decision": "ERROR",
                "native_action_verified": False,
                "error_type": type(exc).__name__
            }

        print(
            "ZT_RESULT:" + json.dumps(result),
            flush=True
        )


asyncio.run(worker())
