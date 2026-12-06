
import json

from nemoguardrails import RailsConfig

COLANG = """
define user express greeting
    "hello"
    "hi"

define bot express greeting
    "Hello. Welcome to ZeroTrust RAG AI."

define flow
    user express greeting
    bot express greeting
"""

YAML = """
colang_version: "1.0"
models: []
"""

config = RailsConfig.from_content(
    colang_content=COLANG,
    yaml_content=YAML
)

print(json.dumps({
    "configuration_parse_passed": True,
    "configuration_type": type(config).__name__,
    "colang_version": getattr(
        config, "colang_version", None
    )
}, indent=2))
