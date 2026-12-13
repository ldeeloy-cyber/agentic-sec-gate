package agentic.runtime
import rego.v1
default allow := false
allow if {
    input.principal in {"spire-finance", "keycloak-finance"}
    input.proposal == {"tool": "balance", "args": {"account": "alpha"}}
}
