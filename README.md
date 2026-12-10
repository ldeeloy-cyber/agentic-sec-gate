# Agentic Sec Gate — v2.2 candidate

AI-specific CI/CD security gate for agents, LLM applications and MCP configurations. Static heuristics and Python AST analysis provide early warning, not proof of runtime security.

## Quick start

Python 3.10+ and Git are required for incremental scanning.

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scanner.py --path examples --include-ignored --mode audit --sarif ai-sec-results.sarif --ai-bom ai-bom.json
python scanner.py --path . --mode enforce --fail-on CRITICAL,HIGH
python scanner.py --diff-only --base-ref BASE_SHA --head-ref HEAD_SHA --mode enforce
```

Exit codes: 0 = completed (audit or passed), 1 = blocked, 2 = incomplete/error. Audit mode does not block on findings. Incremental mode requires the checked-out head and clean tracked files. Inline nosec suppressions no longer bypass rules.

## Security boundaries

The repository policy intentionally excludes scanner implementation, tests and vulnerable fixtures. The clean local sample in demo/ remains eligible for default scans; CLI contract tests verify both clean and intentionally vulnerable samples. The explicit fixture demo overrides configured exclusions. Protect policy, scanner and workflow changes with required independent review and required status checks before relying on the gate. Pull request code executes with read-only repository permissions; SARIF publishing is a separate job on main. Third-party Actions tags must be pinned and verified before production deployment.

## Rules

AI-NHI-001 hardcoded provider credentials; AI-AGT-002 excessive agency; AI-PRM-003 prompt interpolation/taint; AI-MCP-004 plaintext endpoints; AI-MCP-005 unpinned commands/wildcard binding; AI-RAG-006 insecure vector stores; AI-OUT-007 potential flow of untrusted output into execution sinks. Numeric severity scores are provisional rule defaults, not per-finding CVSS calculations. Heuristics have false positives and negatives. Python AST handles branch joins, named sources, keyword and dictionary sinks, and bounded direct-return summaries. JSON/YAML MCP checks parse nested manifests without executing tools. Manifest findings are file-level (line 1). SARIF fingerprints are stable for the same rule, path and line, not across line movement. These are heuristics, not full interprocedural analysis. AI-BOM is a heuristic inventory, not a complete supply-chain attestation.

## Roadmap

See [engineering roadmap](docs/ROADMAP.md). Candidate changes require green CI before release. No runtime, NHI provider or red-team integration is claimed yet.

Author: Leandro Donizete Eloy — [LinkedIn](https://www.linkedin.com/in/leandro-eloy-security).

Structured configuration rejects duplicate keys; MCP runner detection includes constant Python command lists. RAG checks flag explicit unsafe transport/authentication settings, not absence of authentication in every deployment. Inventory exports endpoint origins only (no URL paths, queries, or userinfo). Analysis complexity budgets fail closed. The curated smoke corpus is intentionally small and is not an independent benchmark.
