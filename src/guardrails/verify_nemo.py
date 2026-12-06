
import sys
import json
import inspect
import importlib.metadata as metadata

import nemoguardrails

from nemoguardrails import (
    RailsConfig,
    LLMRails
)

packages = [
    "nemoguardrails",
    "langchain",
    "langchain-core",
    "pydantic",
    "aiohttp",
    "httpx",
    "fastapi"
]

versions = {}

for package in packages:
    try:
        versions[package] = metadata.version(package)
    except metadata.PackageNotFoundError:
        versions[package] = None

result = {
    "python": sys.version.split()[0],
    "packages": versions,
    "nemo_import_passed": True,
    "rails_config_available": True,
    "llm_rails_available": True,
    "rails_config_from_content": str(
        inspect.signature(RailsConfig.from_content)
    ),
    "llm_rails_constructor": str(
        inspect.signature(LLMRails)
    ),
    "generate_async_available": hasattr(
        LLMRails, "generate_async"
    ),
    "register_action_available": hasattr(
        LLMRails, "register_action"
    )
}

print(json.dumps(result, indent=2))
