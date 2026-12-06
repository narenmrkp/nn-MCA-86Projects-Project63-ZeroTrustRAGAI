
import os
import sys
import json
import httpx

base_url = os.environ["ZT_BRIDGE_URL"]
api_key = os.environ["ZT_BRIDGE_KEY"]
model_name = os.environ["ZT_BRIDGE_MODEL"]

response = httpx.post(
    base_url + "/chat/completions",
    headers={
        "Authorization": "Bearer " + api_key
    },
    json={
        "model": model_name,
        "messages": [{
            "role": "user",
            "content":
                "Reply with a short welcome message."
        }],
        "max_tokens": 48
    },
    timeout=120
)

response.raise_for_status()

data = response.json()

answer = data["choices"][0]["message"]["content"]

print(json.dumps({
    "isolated_python": sys.version.split()[0],
    "http_status": response.status_code,
    "actual_model_response": answer,
    "nonempty_response": bool(answer.strip()),
    "usage": data.get("usage", {}),
    "cross_environment_inference_passed":
        bool(answer.strip())
}, indent=2))
