# agentic-sec-gate

**CI/CD Security Gate for AI Agents, LLMs, and MCP Servers** — enforcing **Non-Human Identity (NHI)** governance and **OWASP Top 10 for LLM** controls before production deployment.

## Implemented Security Controls

| Rule ID | Category / Standard | Severity | What It Detects |
| :--- | :--- | :--- | :--- |
| `AI-NHI-001` | OWASP LLM02 / NHI Governance | `ERROR` | Hardcoded LLM/Agent API keys (`OpenAI`, `Anthropic`, `Google AI`, `HuggingFace`) instead of vault injection (`CyberArk Conjur`, `Vault`, `AWS Secrets Manager`). |
| `AI-AGT-002` | OWASP LLM06 (Excessive Agency) | `ERROR` | Autonomous agents configured with unrestricted shell/code execution or wildcard (`*`) permissions. |
| `AI-PRM-003` | OWASP LLM01 (Prompt Injection) | `WARNING` | Direct string interpolation of external inputs inside `system_prompt` / `system_message`. |
| `AI-MCP-004` | OWASP LLM07 / MCP Security | `WARNING` | Unencrypted `http://` endpoints configured for MCP servers or external agent tools. |

## Quick Start

    python scanner.py --path examples --sarif ai-sec-results.sarif
    python scanner.py --path . --fail-on-error

## Author
**Leandro Donizete Eloy** — Information Security Architect | AI Security | IAM & PAM | DevSecOps  
[LinkedIn](https://www.linkedin.com/in/leandro-eloy-security)

## GitHub Code Scanning Output
![Code Scanning Results](docs/code-scanning-results.png)

## GitHub Code Scanning Output
![Code Scanning Results](docs/code-scanning-results.png)
