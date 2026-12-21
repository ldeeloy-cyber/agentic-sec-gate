"""Bounded offline detector evaluation; corpus authorship is verified outside this tool."""
import argparse
import hashlib
import json
import os
import re
import stat
import tempfile
import time
from pathlib import Path

from scanner import BASE_RULES, SUPPORTED_EXTENSIONS, VERSION, build_active_rules, scan_file

MAX_CORPUS_BYTES = 256 * 1024
MAX_SOURCE_BYTES = 8192
MIN_CASES = 14
MAX_CASES = 96
RULES = frozenset(rule["id"] for rule in BASE_RULES)


class CorpusError(ValueError):
    """The benchmark cannot produce valid evidence."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CorpusError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_):
    raise CorpusError("Non-JSON number")


def read_corpus(path):
    # Read just one caller-selected local, private regular file. Never follow
    # a terminal symlink or open a pipe/device; the byte limit precedes parsing.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CORPUS_BYTES:
            raise CorpusError("Invalid corpus file")
        if info.st_mode & 0o077:
            raise CorpusError("Corpus must have private file permissions")
        raw = stream.read(MAX_CORPUS_BYTES + 1)
    if len(raw) > MAX_CORPUS_BYTES:
        raise CorpusError("Corpus byte budget exceeded")
    return raw


def validate_corpus(raw, expected_sha256):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_CORPUS_BYTES:
        raise CorpusError("Corpus byte budget exceeded")
    digest = hashlib.sha256(raw).hexdigest()
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise CorpusError("Expected SHA-256 must be lowercase hexadecimal")
    if digest != expected_sha256:
        raise CorpusError("Corpus digest mismatch")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CorpusError("Invalid corpus JSON") from exc
    if (type(data) is not dict or set(data) != {"schema_version", "cases"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or type(data["cases"]) is not list
            or not MIN_CASES <= len(data["cases"]) <= MAX_CASES):
        raise CorpusError("Invalid corpus schema")
    ids, fingerprints = set(), set()
    positives = {rule: 0 for rule in RULES}
    negatives = dict(positives)
    clean = 0
    for row in data["cases"]:
        if type(row) is not dict or set(row) != {"id", "suffix", "source", "expected"}:
            raise CorpusError("Invalid case schema")
        ident, suffix, source, expected = (row[k] for k in ("id", "suffix", "source", "expected"))
        if (type(ident) is not str or not re.fullmatch(r"case_[0-9]{3}", ident)
                or ident in ids or type(suffix) is not str or suffix not in SUPPORTED_EXTENSIONS
                or type(source) is not str or not source.strip() or "\x00" in source
                or type(expected) is not list
                or any(type(x) is not str or x not in RULES for x in expected)
                or len(expected) != len(set(expected))):
            raise CorpusError("Invalid case fields")
        try:
            encoded = source.encode("utf-8")
            fingerprint = hashlib.sha256(
                source.replace("\r\n", "\n").strip().encode("utf-8")
            ).hexdigest()
        except UnicodeError as exc:
            raise CorpusError("Invalid source encoding") from exc
        if len(encoded) > MAX_SOURCE_BYTES or fingerprint in fingerprints:
            raise CorpusError("Duplicate or oversized source")
        ids.add(ident)
        fingerprints.add(fingerprint)
        labels = set(expected)
        clean += not labels
        for rule in RULES:
            positives[rule] += rule in labels
            negatives[rule] += rule not in labels
    if not clean or any(not positives[r] or not negatives[r] for r in RULES):
        raise CorpusError("Corpus lacks clean cases or per-rule positive/negative support")
    return data["cases"], digest


def _ratio(n, d):
    return n / d if d else None


def _metrics(counts):
    tp, fp, fn, tn = (counts[k] for k in ("tp", "fp", "fn", "tn"))
    return {**counts, "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn),
            "f1": _ratio(2 * tp, 2 * tp + fp + fn), "support": tp + fn,
            "specificity": _ratio(tn, tn + fp)}


def evaluate(raw, expected_sha256):
    # Full preflight before creating temporary source or invoking the scanner.
    cases, digest = validate_corpus(raw, expected_sha256)
    counts = {r: dict.fromkeys(("tp", "fp", "fn", "tn"), 0) for r in sorted(RULES)}
    rows = []
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="reviewer-detection-") as tmp:
        root = Path(tmp)
        for row in cases:
            path = root / (row["id"] + row["suffix"])
            expected = set(row["expected"])
            begin = time.perf_counter()
            observed = None
            status = "scan_error"
            try:
                path.write_bytes(row["source"].encode("utf-8"))
                actual = {item["rule_id"] for item in scan_file(path, root, build_active_rules({}))}
                if not actual <= RULES:
                    raise CorpusError("Unexpected rule")
                observed = actual
                status = "ok"
            except Exception:
                # Never expose scanner exceptions, source, source paths or findings.
                # Errors are separately counted and cannot be treated as clean.
                pass
            finally:
                path.unlink(missing_ok=True)
            duration = round((time.perf_counter() - begin) * 1000, 3)
            if observed is not None:
                for rule in RULES:
                    label = ("tp" if rule in observed else "fn") if rule in expected else (
                        "fp" if rule in observed else "tn")
                    counts[rule][label] += 1
            rows.append({"id": row["id"], "expected": sorted(expected),
                         "observed": sorted(observed) if observed is not None else None,
                         "status": status, "duration_ms": duration})
    errors = sum(row["status"] != "ok" for row in rows)
    matches = sum(row["status"] == "ok" and row["expected"] == row["observed"] for row in rows)
    totals = {key: sum(c[key] for c in counts.values()) for key in ("tp", "fp", "fn", "tn")}
    return {"schema_version": 1, "scope": "single-file static rule-presence evaluation",
            "scanner_version": VERSION, "corpus_sha256": digest, "authorship_verified": False,
            "cases": len(rows), "scan_errors": errors, "exact_matches": matches,
            "complete": errors == 0, "all_labels_match": errors == 0 and matches == len(rows),
            "duration_ms": round((time.perf_counter() - started) * 1000, 3),
            "per_rule": {rule: _metrics(c) for rule, c in counts.items()},
            "micro": _metrics(totals), "results": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    try:
        result = evaluate(read_corpus(args.corpus), args.sha256)
    except (CorpusError, OSError, ValueError):
        print(json.dumps({"schema_version": 1, "error": "preflight_or_storage_failed",
                          "complete": False}))
        return 2
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0 if result["all_labels_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
