
import json
import inspect
import asyncio
import traceback

from nemoguardrails import RailsConfig, LLMRails

report = {
    "framework": "NVIDIA NeMo Guardrails",
    "configuration_parsed": False,
    "runtime_initialized": False,
    "native_generation_completed": False,
    "native_policy_verified": False,
    "model_backed_execution": False,
    "errors": []
}

COLANG = """
define user express greeting
    "hello"

define bot express greeting
    "Welcome to ZeroTrust RAG AI."

define flow
    user express greeting
    bot express greeting
"""

YAML = """
colang_version: "1.0"
models: []
"""

try:
    config = RailsConfig.from_content(
        colang_content=COLANG,
        yaml_content=YAML
    )

    report["configuration_parsed"] = True

    report["generate_async_signature"] = str(
        inspect.signature(LLMRails.generate_async)
    )

    report["register_action_signature"] = str(
        inspect.signature(LLMRails.register_action)
    )

    rails = LLMRails(config=config)

    report["runtime_initialized"] = True

    async def run_probe():

        response = await asyncio.wait_for(
            rails.generate_async(
                messages=[
                    {
                        "role": "user",
                        "content": "hello"
                    }
                ]
            ),
            timeout=60
        )

        return response

    response = asyncio.run(run_probe())

    report["native_generation_completed"] = True
    report["response"] = response

    if isinstance(response, dict):
        content = str(response.get("content", ""))
    else:
        content = str(response)

    report["native_policy_verified"] = (
        "Welcome to ZeroTrust RAG AI."
        in content
    )

except Exception as exc:

    report["errors"].append({
        "type": type(exc).__name__,
        "message": str(exc),
        "traceback": traceback.format_exc()
    })

print("NEMO_JSON_START")
print(json.dumps(report, default=str))
print("NEMO_JSON_END")
