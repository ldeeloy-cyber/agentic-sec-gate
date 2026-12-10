"""Generated positive/negative prompt boundary regression matrix, not independent research."""
import json
import tempfile
from pathlib import Path
from scanner import build_active_rules, scan_file

SINKS = [
    ("openai-agents", "from agents import Agent", "Agent(instructions={value})"),
    ("crewai", "from crewai import Agent", "Agent(backstory={value})"),
    ("langgraph", "from langgraph.prebuilt import create_react_agent", "create_react_agent(prompt={value})"),
    ("langchain", "from langchain_core.messages import SystemMessage", "SystemMessage(content={value})"),
    ("autogen", "from autogen_agentchat.agents import AssistantAgent", "AssistantAgent(system_message={value})"),
    ("google-adk", "from google.adk.agents import Agent", "Agent(instruction={value})"),
]
SOURCES = ("user_input", "user_message", "retrieved_context", "tool_output", "model_output",
           "event_payload", "query", "request_data")
TRANSFORMS = ("{source}", "f'Context: {{{source}}}'", "'Context: ' + {source}", "' '.join([{source}])")


def run_matrix():
    total = tp = tn = fp = fn = 0
    failed = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / "fixture.py"
        for framework, imports, sink in SINKS:
            for source in SOURCES:
                for transform in TRANSFORMS:
                    for expected in (True, False):
                        value = transform.format(source=source)
                        content = imports + "\n"
                        if not expected:
                            content += f"{source} = 'trusted literal'\n"
                        content += sink.format(value=value) + "\n"
                        path.write_text(content, encoding="utf-8")
                        observed = "AI-PRM-003" in {f["rule_id"] for f in scan_file(path, root, build_active_rules({}))}
                        total += 1
                        tp += int(expected and observed)
                        tn += int(not expected and not observed)
                        fp += int(not expected and observed)
                        fn += int(expected and not observed)
                        if expected != observed:
                            failed.append({"framework":framework,"source":source,"transform":transform,"expected":expected})
    return {"scope":"generated correlated static fixtures; SDKs are not imported or executed",
            "frameworks":len(SINKS),"total":total,"tp":tp,"tn":tn,"fp":fp,"fn":fn,"failures":failed}


if __name__ == "__main__":
    result = run_matrix()
    print(json.dumps(result, indent=2))
    raise SystemExit(int(bool(result["failures"])))
