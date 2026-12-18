package agentic.community
import rego.v1

default allow := false

allow if {
    input.governance.schema_version == 1
    input.governance.status == "PASSED"
    input.governance.counts.HIGH == 0
    input.governance.counts.MEDIUM == 0
    input.governance.agent_count > 0
    input.identity.disabled == false
    input.identity.policy_names == ["agentic-read"]
    input.identity.provider == "vault"
}
