"""Verify a publisher-provided, detached Ed25519 artifact statement offline.

The statement format is a project reference contract, not a supplier's
native attestation. A trusted operator must pin the authorized publisher key.
Signatures link artifact bytes to that key, not to truth about training history.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

HEX = re.compile(r"[0-9a-f]{64}")
PUBLISHER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MODEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}:[a-z0-9][a-z0-9._-]{0,63}")
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
MAX_STATEMENT = 128 * 1024
MAX_MANIFEST = 1_000_000
MAX_ARTIFACT = 1_100_000_000
MAX_TOTAL = 8_000_000_000


class VerificationError(ValueError):
    pass


def require(ok, detail="Invalid provenance input"):
    if not ok:
        raise VerificationError(detail)


def digest(value):
    require(type(value) is str and HEX.fullmatch(value), "Invalid SHA-256")
    return value


def unique(pairs):
    output = {}
    for key, value in pairs:
        require(key not in output, "Duplicate JSON key")
        output[key] = value
    return output


def constant(_):
    raise VerificationError("Unsupported JSON number")


def decode(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise VerificationError("Invalid JSON") from exc


def open_regular(path):
    path = Path(path).absolute()
    require(path.resolve() == path, "Symlink artifact path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    try:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode), "Artifact must be a regular file")
        return stream, meta
    except BaseException:
        stream.close()
        raise


def unchanged(before, after):
    return (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
            before.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_size,
                                   after.st_mtime_ns, after.st_ctime_ns)


def bounded_read(path, limit):
    stream, meta = open_regular(path)
    with stream:
        require(0 < meta.st_size <= limit, "Input size limit")
        raw = stream.read(limit + 1)
        require(len(raw) == meta.st_size and unchanged(meta, os.fstat(stream.fileno())),
                "Input changed while reading")
    return raw


def audit_artifact(directory, sha, size):
    # Only digest-derived names: no path or URL supplied in a statement is used.
    digest(sha)
    require(type(size) is int and 0 < size <= MAX_ARTIFACT, "Artifact size limit")
    stream, meta = open_regular(directory / ("sha256-" + sha))
    with stream:
        require(meta.st_size == size, "Artifact size mismatch")
        hasher = hashlib.sha256()
        total = 0
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            total += len(block)
            require(total <= size, "Artifact grew while reading")
            hasher.update(block)
        require(total == size and unchanged(meta, os.fstat(stream.fileno()))
                and hasher.hexdigest() == sha, "Artifact digest or size mismatch")


def verify_signature(statement, signature, public_key, key_sha256):
    require(len(signature) == 64 and len(public_key) <= 4096, "Invalid signature or key size")
    with tempfile.TemporaryDirectory(prefix="model-provenance-") as tmp:
        root = Path(tmp)
        key = root / "public.pem"
        payload = root / "statement.json"
        sig = root / "signature.bin"
        for path, data in ((key, public_key), (payload, statement), (sig, signature)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
        result = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(key),
                                 "-outform", "DER"], capture_output=True, timeout=10)
        require(result.returncode == 0 and len(result.stdout) == 44
                and result.stdout.startswith(ED25519_SPKI), "Expected Ed25519 public key")
        require(hashlib.sha256(result.stdout).hexdigest() == digest(key_sha256),
                "Authorized publisher key pin mismatch")
        result = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey",
                                 str(key), "-rawin", "-in", str(payload), "-sigfile",
                                 str(sig)], capture_output=True, timeout=10)
        require(result.returncode == 0, "Statement signature invalid")


def validate_statement(raw, publisher, model):
    value = decode(raw)
    require(type(value) is dict and set(value) == {"schema_version", "publisher", "model",
                "manifest_sha256", "layers", "datasets"}
            and type(value["schema_version"]) is int and value["schema_version"] == 1
            and type(publisher) is str and PUBLISHER.fullmatch(publisher)
            and type(model) is str and MODEL.fullmatch(model)
            and value["publisher"] == publisher and value["model"] == model,
            "Statement identity or schema mismatch")
    digest(value["manifest_sha256"])
    require(type(value["layers"]) is list and 1 <= len(value["layers"]) <= 20
            and type(value["datasets"]) is list and len(value["datasets"]) <= 10,
            "Statement artifact budget")
    all_artifacts = {}
    for row, dataset in [(x, False) for x in value["layers"]] + [(x, True) for x in value["datasets"]]:
        keys = {"sha256", "size", "purpose"} if dataset else {"sha256", "size"}
        require(type(row) is dict and set(row) == keys)
        sha = digest(row["sha256"])
        size = row["size"]
        require(type(size) is int and 0 < size <= MAX_ARTIFACT)
        if dataset:
            require(type(row["purpose"]) is str and row["purpose"] in {"evaluation", "training-claimed"})
        require(sha not in all_artifacts, "Duplicate signed artifact")
        all_artifacts[sha] = size
    require(sum(all_artifacts.values()) <= MAX_TOTAL, "Aggregate verification budget")
    return value, all_artifacts


def manifest_layers(raw):
    value = decode(raw)
    require(type(value) is dict and type(value.get("schemaVersion")) is int
            and value["schemaVersion"] == 2 and type(value.get("config")) is dict
            and type(value.get("layers")) is list and 1 <= len(value["layers"]) <= 19,
            "Unsupported model manifest")
    observed = {}
    for layer in [value["config"], *value["layers"]]:
        require(type(layer) is dict and type(layer.get("digest")) is str
                and layer["digest"].startswith("sha256:")
                and type(layer.get("size")) is int and 0 < layer["size"] <= MAX_ARTIFACT
                and type(layer.get("mediaType")) is str and 0 < len(layer["mediaType"]) <= 160)
        key = digest(layer["digest"][7:])
        require(key not in observed or observed[key] == layer["size"], "Conflicting manifest artifact")
        observed[key] = layer["size"]
    return observed


def verify(*, statement_path, signature_path, public_key_path, key_sha256,
           publisher, model, manifest_path, blob_directory):
    raw = bounded_read(statement_path, MAX_STATEMENT)
    signature = bounded_read(signature_path, 64)
    key = bounded_read(public_key_path, 4096)
    # Explicit key authority and exact signed bytes are verified before any blob reads.
    verify_signature(raw, signature, key, key_sha256)
    value, artifacts = validate_statement(raw, publisher, model)
    manifest = bounded_read(manifest_path, MAX_MANIFEST)
    require(hashlib.sha256(manifest).hexdigest() == value["manifest_sha256"],
            "Signed manifest digest mismatch")
    signed_layers = {x["sha256"]: x["size"] for x in value["layers"]}
    require(manifest_layers(manifest) == signed_layers, "Signed layer inventory mismatch")
    directory = Path(blob_directory).absolute()
    require(directory.resolve() == directory and directory.is_dir(), "Invalid artifact directory")
    for sha, size in artifacts.items():
        audit_artifact(directory, sha, size)
    return {
        "schema_version": 1,
        "status": "VERIFIED_AGAINST_CONFIGURED_KEY",
        "scope": "detached Ed25519 statement and local artifact bytes",
        "publisher": publisher, "model": model,
        "key_sha256": key_sha256, "statement_sha256": hashlib.sha256(raw).hexdigest(),
        "manifest_sha256": value["manifest_sha256"], "verified_layer_count": len(signed_layers),
        "verified_dataset_count": len(value["datasets"]),
        "datasets": value["datasets"],
        "training_provenance": "not-independently-verified",
        "publisher_key_authority": "operator-must-confirm-out-of-band",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("statement", "signature", "public-key", "key-sha256",
                "publisher", "model", "manifest", "blob-directory"):
        parser.add_argument("--" + arg, required=True)
    a = parser.parse_args(argv)
    try:
        print(json.dumps(verify(statement_path=a.statement, signature_path=a.signature,
                                public_key_path=a.public_key, key_sha256=a.key_sha256,
                                publisher=a.publisher, model=a.model, manifest_path=a.manifest,
                                blob_directory=a.blob_directory), indent=2))
        return 0
    except (VerificationError, OSError, subprocess.SubprocessError, ValueError):
        print(json.dumps({"schema_version":1, "status":"VERIFICATION_FAILED",
                          "training_provenance":"not-independently-verified"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
