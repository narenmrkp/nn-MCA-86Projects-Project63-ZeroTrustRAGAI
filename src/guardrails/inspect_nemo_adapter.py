
import json
import inspect
import typing
import importlib
import traceback

report = {
    "inspection_completed": False,
    "modules": {},
    "errors": []
}

for module_name in [
    "nemoguardrails.types",
    "nemoguardrails.llm.call",
    "nemoguardrails.llm.providers"
]:

    try:

        module = importlib.import_module(
            module_name
        )

        report["modules"][module_name] = {
            "file": getattr(
                module, "__file__", None
            ),
            "public_members": [
                name for name in dir(module)
                if not name.startswith("_")
            ]
        }

    except Exception as exc:

        report["errors"].append({
            "module": module_name,
            "error": str(exc)
        })

try:

    from nemoguardrails.types import LLMModel

    report["llm_model_type"] = str(LLMModel)

    report["llm_model_origin"] = str(
        typing.get_origin(LLMModel)
    )

    report["llm_model_args"] = [
        str(arg)
        for arg in typing.get_args(LLMModel)
    ]

    try:

        report["llm_model_source"] = (
            inspect.getsource(LLMModel)
        )

    except Exception:

        report["llm_model_source"] = None

    if inspect.isclass(LLMModel):

        methods = {}

        for name in dir(LLMModel):

            if name.startswith("_"):
                continue

            member = getattr(LLMModel, name)

            if callable(member):

                try:

                    methods[name] = str(
                        inspect.signature(member)
                    )

                except Exception:

                    methods[name] = "Unavailable"

        report["llm_model_methods"] = methods

except Exception as exc:

    report["errors"].append({
        "component": "LLMModel",
        "error": str(exc)
    })

try:

    from nemoguardrails.llm.call import llm_call

    report["llm_call_signature"] = str(
        inspect.signature(llm_call)
    )

    report["llm_call_source"] = (
        inspect.getsource(
            inspect.unwrap(llm_call)
        )
    )

    report["inspection_completed"] = True

except Exception as exc:

    report["errors"].append({
        "component": "llm_call",
        "error": str(exc)
    })

print(json.dumps(report, indent=2, default=str))
