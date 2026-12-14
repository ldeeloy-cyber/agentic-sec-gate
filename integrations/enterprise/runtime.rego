package agentic.runtime
import rego.v1
default allow := false
allow if {
    input.principal in {"spire-finance", "keycloak-finance"}
    input.proposal == {"tool": "balance", "args": {"account": "alpha"}}
}

allow if {
    input.principal in {"spire-finance", "keycloak-finance"}
    input.proposal.tool == "payment"
    input.proposal.args.account == "alpha"
    is_number(input.proposal.args.amount)
    input.proposal.args.amount == floor(input.proposal.args.amount)
    input.proposal.args.amount > 0
    input.proposal.args.amount <= 100
    count(input.proposal) == 2
    count(input.proposal.args) == 2
}
