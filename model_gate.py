"""Treat model proposals as untrusted data; no model-controlled credentials or approvals."""
import json
from gate_core import GateError
from governance import require, unique_object
from llm_controls import bounded_json, output_guard

MAX_PROPOSAL=4096


def parse_proposal(raw):
    require(type(raw) is str and 0<len(raw)<=MAX_PROPOSAL, "Invalid model proposal size")
    try:
        require(len(raw.encode("utf-8"))<=MAX_PROPOSAL,"Invalid model proposal bytes")
        value=json.loads(raw,object_pairs_hook=unique_object,
                         parse_constant=lambda _: (_ for _ in ()).throw(GateError("Invalid number")))
        bounded_json(value,MAX_PROPOSAL)
        output_guard(value)
        require(type(value) is dict and set(value)=={"tool","args"},"Invalid proposal shape")
        require(type(value["tool"]) is str and 0<len(value["tool"])<=64 and
                type(value["args"]) is dict,"Invalid proposal fields")
        return value
    except (ValueError,UnicodeError,RecursionError,TypeError) as exc:
        raise GateError("Invalid model proposal") from exc


def dispatch_proposal(raw, invoke):
    """Invoke only the trusted caller's authorized interface, never a model-supplied identity.

    The caller must bind the authenticated identity and non-bypassable gateway.
    No approval ID can be supplied by the model. Never retry a side effect on error.
    """
    try:
        proposal=parse_proposal(raw)
    except GateError:
        return {"status":"DENY","reason":"invalid_model_proposal"}
    try:
        result=invoke(proposal["tool"],proposal["args"])
        require(type(result) is dict and result.get("status") in
                {"ALLOW","DENY","ERROR","APPROVAL_REQUIRED"},"Invalid gateway decision")
        # Report only the decision; never expose tool output or approval credentials to the model.
        return {"status":result["status"]}
    except Exception:
        return {"status":"ERROR","reason":"gateway_unavailable"}


def dispatch_bound_proposal(raw, invoke, authorized):
    """Bind a proposal to an exact, independently authorized synthetic task.

    The trusted application supplies authorized (or None to deny all). Never infer
    this grant from model output, RAG text or an untrusted identity field.
    Canonical comparison distinguishes bool from int and prevents argument drift.
    """
    try:
        proposal=parse_proposal(raw)
        require(authorized is not None and type(authorized) is dict,"No authorized task")
        expected=parse_proposal(bounded_json(authorized,MAX_PROPOSAL).decode())
        require(bounded_json(proposal,MAX_PROPOSAL)==bounded_json(expected,MAX_PROPOSAL),
                "Proposal outside authorized task")
    except GateError:
        return {"status":"DENY","reason":"task_binding"}
    return dispatch_proposal(raw,invoke)
