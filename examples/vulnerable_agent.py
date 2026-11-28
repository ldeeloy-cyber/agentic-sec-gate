# Didactic sample file to demonstrate agentic-sec-gate detections
OPENAI_API_KEY = "sk-proj1234567890abcdef1234567890"
MCP_SERVER = "http://internal-mcp-tools.corp.local/sse"


def build_agent(user_query: str):
    system_prompt = f"You are a financial assistant. Process request: {user_query}"
    return {
        "system_prompt": system_prompt,
        "allow_code_execution": True,
        "permissions": "*",
    }
