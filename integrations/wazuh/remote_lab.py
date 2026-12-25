"""Disposable real mTLS transport and restart / replay exercise for Wazuh intake."""
import contextlib
import json
from pathlib import Path
import ssl
import subprocess
import selectors
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from integrations.wazuh.delivery import publish, read_copy
from integrations.wazuh.remote_ingest import (
    Store, fingerprint, send_rows, canonical,
)


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def certificate(root, name, usage):
    cert, key = root / (name + ".pem"), root / (name + ".key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=" + name,
                    "-addext", "subjectAltName=IP:127.0.0.1",
                    "-addext", "extendedKeyUsage=" + usage,
                    "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=20)
    key.chmod(0o600)
    return cert, key


ROOT = Path(__file__).resolve().parents[2]


@contextlib.contextmanager
def running(store, trust_path, server, client_ca):
    process = subprocess.Popen([sys.executable, "-m", "integrations.wazuh.remote_ingest", "serve",
                                "--state", str(store.path.parent), "--trust", str(trust_path),
                                "--cert", str(server[0]), "--key", str(server[1]),
                                "--client-ca", str(client_ca), "--port", "0"],
                               cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            need(bool(selector.select(timeout=15)), "Intake process startup timeout")
            ready = json.loads(process.stdout.readline())
        need(ready.get("status") == "READY" and type(ready.get("port")) is int
             and 0 < ready["port"] <= 65535, "Intake process startup failed")
        yield "https://127.0.0.1:" + str(ready["port"])
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        process.stdout.close()


def run(root, rows):
    root.mkdir(mode=0o700)
    state = root / "state"
    state.mkdir(mode=0o700)
    need(len(rows) >= 4 and len(rows) <= 500, "Insufficient lab rows")
    server = certificate(root, "receiver", "serverAuth")
    alpha = certificate(root, "alpha-exporter", "clientAuth")
    beta = certificate(root, "beta-exporter", "clientAuth")
    unknown = certificate(root, "unregistered-exporter", "clientAuth")
    ca_bundle = root / "exporter-ca.pem"
    ca_bundle.write_text("".join(pair[0].read_text() for pair in (alpha, beta, unknown)))
    def pin(pair):
        return fingerprint(ssl.PEM_cert_to_DER_cert(pair[0].read_text()))
    trust = {"schema_version": 1, "exporters": [
        {"fingerprint": pin(alpha), "tenant": "alpha", "exporter": "workload"},
        {"fingerprint": pin(beta), "tenant": "beta", "exporter": "workload"}]}
    trust_path = root / "trust.json"
    trust_path.write_bytes(canonical(trust))
    trust_path.chmod(0o600)
    checks = []
    def check(name, result):
        need(result, name)
        checks.append(name)
    def send(endpoint, items, pair, server_ca=server[0]):
        return send_rows(items, endpoint, ca=str(server_ca),
                         cert=str(pair[0]) if pair else None, key=str(pair[1]) if pair else None)
    def rejected(endpoint, items, pair, server_ca=server[0], code=None):
        try:
            send(endpoint, items, pair, server_ca)
        except HTTPError as exc:
            return code is not None and exc.code == code
        except (URLError, OSError):
            return code is None
        return False

    store = Store(state)
    with running(store, trust_path, server, ca_bundle) as endpoint:
        check("remote_client_certificate_required", rejected(endpoint, rows, None))
        check("remote_untrusted_server_denied", rejected(endpoint, rows, alpha, unknown[0]))
        check("remote_unregistered_cert_denied", rejected(endpoint, rows, unknown, code=403))
        check("remote_denials_leave_empty_store", store.export("alpha") == [] and store.export("beta") == [])
        check("remote_batch_durable_ack", send(endpoint, rows, alpha)["inserted"] == len(rows))
        check("remote_idempotent_retry", send(endpoint, rows, alpha)["duplicates"] == len(rows))
        beta_rows = rows[1:3]
        check("remote_other_tenant_same_id_distinct", send(endpoint, beta_rows, beta)["inserted"] == len(beta_rows))
        a, b = store.export("alpha"), store.export("beta")
        check("remote_tenant_partition", len(a) == len(rows) and len(b) == len(beta_rows)
              and all(x["tenant"] == "alpha" for x in a) and all(x["tenant"] == "beta" for x in b)
              and not ({x["id"] for x in a} & {x["id"] for x in b})
              and not ({x["principal"] for x in a} & {x["principal"] for x in b}))
        check("remote_principal_redacted", all(len(x["principal"]) == 64 for x in a + b)
              and all(x["principal"] not in {r["principal"] for r in rows} for x in a + b))
        first = {**rows[0], "id": "1" * 32}
        if first["id"] in {x["id"] for x in rows}:
            first["id"] = "2" * 32
        conflict = {**rows[0], "outcome": "ERROR" if rows[0]["outcome"] != "ERROR" else "DENY"}
        check("remote_conflicting_id_rejected", rejected(endpoint, [first, conflict], alpha, code=409))
        check("remote_conflicting_batch_atomic", store.export("alpha") == a)
        # Bypass the legitimate sender preflight to exercise receiver validation.
        context = ssl.create_default_context(cafile=str(server[0]))
        context.load_cert_chain(str(alpha[0]), str(alpha[1]))
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        forged = canonical({"schema_version":1, "events":[{**rows[0], "tenant":"beta"}]})
        request = Request(endpoint+"/v1/events", data=forged, method="POST",
                          headers={"Content-Type":"application/json"})
        try:
            with opener.open(request, timeout=5):
                check("remote_receiver_rejects_tenant_field", False)
        except HTTPError as exc:
            check("remote_receiver_rejects_tenant_field", exc.code == 400)
        check("remote_forgery_leaves_both_tenants_unchanged",
              store.export("alpha") == a and store.export("beta") == b)
        try:
            with opener.open(endpoint+"/v1/events", timeout=5):
                check("remote_read_endpoint_unavailable", False)
        except HTTPError as exc:
            check("remote_read_endpoint_unavailable", exc.code == 405)
        check("remote_no_payload_fields", all(
            set(x) == {"service", "event", "id", "principal", "tenant", "exporter",
                       "operation", "outcome", "time_unix_nano"} for x in a + b))
    # Reopen the persisted database and recreate the TLS server on a new port.
    recovered = Store(state)
    with running(recovered, trust_path, server, ca_bundle) as endpoint:
        check("remote_restart_preserves_committed_events", recovered.export("alpha") == a
              and recovered.export("beta") == b)
        check("remote_replay_after_restart", send(endpoint, rows, alpha)["duplicates"] == len(rows)
              and recovered.export("alpha") == a)
    # The downstream reference is a separate private filesystem copy, not an
    # authenticated indexer receipt. Run every ledger command in a fresh process.
    spool, destination = root / "spool", root / "downstream"
    for directory in (spool, destination):
        directory.mkdir(mode=0o700)

    def command(operation, tenant, *args, exit_code=0):
        result = subprocess.run([sys.executable, "-m", "integrations.wazuh.delivery",
                                 operation, "--state", str(state), "--tenant", tenant,
                                 "--exporter", "workload", *args],
                                cwd=ROOT, capture_output=True, text=True, timeout=15)
        need(result.returncode == exit_code, "Delivery subprocess failed")
        return json.loads(result.stdout) if exit_code == 0 else None

    def stage(tenant, limit):
        return command("stage", tenant, "--output", str(spool), "--limit", str(limit))

    def reconcile(tenant, result, path, exit_code=0):
        return command("reconcile", tenant, "--batch-id", result["batch_id"],
                       "--downstream-copy", str(path), exit_code=exit_code)

    def copy(result):
        return publish(destination, result["filename"],
                       read_copy(spool / result["filename"]))

    first = stage("alpha", 2)
    check("delivery_incremental_batch_staged", first["status"] == "STAGED"
          and first["event_count"] == 2)
    reconcile("alpha", first, destination / "unavailable.jsonl", exit_code=2)
    check("delivery_unavailable_copy_does_not_advance", stage("alpha", 500) == first)
    raw = read_copy(spool / first["filename"])
    partial = publish(destination, "partial.jsonl", raw.splitlines(keepends=True)[0])
    reconcile("alpha", first, partial, exit_code=2)
    check("delivery_partial_copy_does_not_advance", stage("alpha", 500) == first)
    first_copy = copy(first)
    reconcile("beta", first, first_copy, exit_code=2)
    check("delivery_foreign_scope_rejected", stage("alpha", 500) == first)
    receipt = reconcile("alpha", first, first_copy)
    check("delivery_exact_copy_verified", receipt["status"] == "COPY_VERIFIED"
          and not receipt["already_verified"] and receipt["sha256"] == first["sha256"])
    second = stage("alpha", 500)
    check("delivery_cursor_resumes_after_restart", second["event_count"] == len(a)-2
          and second["first_seq"] > first["last_seq"])
    check("delivery_lost_receipt_idempotent", reconcile("alpha", first, first_copy)["already_verified"]
          and stage("alpha", 1) == second)
    second_copy = copy(second)
    reconcile("alpha", second, second_copy)
    beta_batch = stage("beta", 500)
    beta_copy = copy(beta_batch)
    reconcile("beta", beta_batch, beta_copy)
    delivered_a = [json.loads(line) for path in (first_copy, second_copy)
                   for line in read_copy(path).splitlines()]
    delivered_b = [json.loads(line) for line in read_copy(beta_copy).splitlines()]
    check("delivery_verified_copies_match_committed_partitions", delivered_a == a
          and delivered_b == b and stage("alpha", 500)["status"] == "UP_TO_DATE"
          and stage("beta", 500)["status"] == "UP_TO_DATE")
    return checks, delivered_a, delivered_b
