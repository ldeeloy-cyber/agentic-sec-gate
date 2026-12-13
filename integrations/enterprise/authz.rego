package system.authz
import rego.v1
default allow := false
allow if {
    input.identity == "CN=agentic-worker"
    input.method == "POST"
    input.path == ["v1", "data", "agentic", "runtime", "allow"]
}
