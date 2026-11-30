# agentic-sec-gate

CI/CD Security Gate for AI Agents, LLMs, and MCP Servers — enforcing **Non-Human Identity (NHI)** governance, **AST taint analysis**, **MCP/RAG manifest checks**, and **OWASP Top 10 for LLM** controls before production deployment.

## Implemented Security Controls

| Rule ID | Category / Standard | Severity | CVSS | What It Detects |
| ::-- | ::--- | ::-- | ::-- | ::--- |
| `AI-NHI-001` | OWASP LLM02 / NHI Governance | **CRITICAL** | `9.8` | Hardcoded LLM/Agent API keys (`OpenAI`, `Anthropic`, `Google AI`, hHuggingFace`) instead of vault injection (`CyberArk Conjur`, `Vault`, `AWS Secrets Manager`). |
| `AI-AGT-002` | OWASP LLM06 (Excessive Agency) | **HIGH** | `8.8` | Autonomous agents configured with unrestricted shell/code execution, wildcard (`*`) permissions, or `ShellTool`/`BashProcess`/`PythonREPLTool` sinks. |
| `AI-MCP-005` | OWASP LLM07 / MCP Supply Chain | **HIGH** | `8.1` | Unpinned MCP server commands (`npx`/`uvx` without pinned version) or listeners bound to `0.0.0.0`. |
| `AI-RAG-006` | OWASP LLM08 / Vector & Data Stores | **HIGH** | `7.5` | Vector databases and RAG connectors (`Pinecone`, `Qdrant`, `Weaviate`, `Chroma`, `pgvector`) over unencrypted `http://` or missing auth. |
| `AI-PRM-003` | OWASP LLM01 (Prompt Injection) | **MEDIUM** | `6.5` | Direct or AST-propagated external/tainted variables inside `system_prompt` / `system_message` / `instructions`. |
| `AI-MCP-004` | OWASP LLM07 / MCP Security | **MEDIUM** | `5.3` | Unencrypted `http://` endpoints configured for MCP servers or external agent tools. |

## Quick Start

```bash
# Audit mode (non-blocking) with SARIF 2.1.0 and AI-BOM inventory export
python scanner.py --path examples --sarif ai-sec-results.sarif --ai-bom ai-bom.json

# Incremental PR scan (only modified files in Git diff)
python scanner.py --diff-only --fail-on CRITICAL,HIGH

# Full blocking gate for CRITICAL and HIGH findings
python scanner.py --path . --fail-on CRITICAL,HIGH
```

### Repository Configuration (`.agentic-sec.yml`) & Inline Suppression

Customize `fail_on`, `ignore_paths`, and rule `enabled`/`severity` via `.agentic-sec.yml` at the repository root, or suppress validated exceptions inline using `# nosec` / `// nosec`:

```python
INTERNAL_LAB_ENDPOINT = "http://lab-mock-mcp.local/health"  # nosec: isolated local lab network
```

## Author

**Leandro Donizete Eloy** — Information Security Architect | AI Security | IAM & PAM | DevSecOps  
[LinkedIn](https://www.linkedin.com/in/leandro-eloy-security)

## GitHub Code Scanning Output

![GitHub Code Scanning Output](docs/code-scanning-output.png)
