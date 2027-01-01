# Independent static detection benchmark — reviewer handoff

This work addresses issue #4. The evaluator is ready to consume reviewer-authored data; **no independently authored corpus is supplied by this repository**, and no independent accuracy or whole-program detection result is asserted.

## Reviewer-controlled inputs

Freeze a UTF-8 JSON file with exactly two root keys: integer `schema_version` equal to 1 and `cases` (14–96 entries). Maximum file size: 256 KiB. Each entry has exactly four fields:

| Field | Contract |
| --- | --- |
| id | Unique non-sensitive `case_001` style label |
| suffix | One scanner-supported file extension (e.g. .py, .js, .ts, .json, .yaml) |
| source | Novel synthetic file content; max 8 KiB UTF-8, no real data, secrets or endpoints |
| expected | List of distinct applicable scanner rule IDs; empty for a fully clean case |

Include at least one fully clean file and independently labeled positive and negative examples for **every** current rule: AI-NHI-001, AI-AGT-002, AI-PRM-003, AI-MCP-004, AI-MCP-005, AI-RAG-006, AI-OUT-007. Include hard negatives, varied framework styles and languages, realistic but synthetic source, and edge conditions. Do not reuse project smoke or generated matrix fixtures. Use distinct source texts; the evaluator rejects exact normalized duplicates but cannot establish semantic independence or label accuracy.

Record reviewer identity, date, annotation criteria, adjudication of ambiguous labels and the frozen corpus SHA-256 outside the public repository. Supply the digest via a separate trusted channel. Keep source and labels private before the run; never tune the implementation on this held-out set. Do not publish the source corpus in an issue, commit, PR, CI artifact or model prompt.

## Authorized isolated Linux evaluation

Use a disposable checkout of the accepted candidate SHA and the pinned runtime requirements, with no production credentials, data or network access during scanning. Verify the checkout and independently supplied digest before running:

```sh
git rev-parse HEAD
chmod 600 /private/reviewer-detection.json
umask 077
python -m benchmarks.reviewer_detection \
  --corpus /private/reviewer-detection.json \
  --sha256 REVIEWER_SUPPLIED_64_HEX_DIGEST > /private/detection-report.json
sha256sum /private/detection-report.json
```

The tool validates all cases before scanning, creates generated filenames inside a private temporary directory, and invokes the existing single-file static scanner with all base rules enabled, never importing or executing fixture source or calling external services. It produces case IDs, expected and observed rule IDs, per-rule TP/FP/FN/TN, precision, recall, F1, specificity, support and per-case/aggregate duration in milliseconds. Micro-averaged metrics count binary case/rule observations (not findings or unique vulnerability instances). Denominators of zero are reported as null. The input digest is returned; exact source SHA, environment and reviewer provenance must be recorded separately. Reports omit source, original paths, snippets and exceptions.

Scan errors are not true negatives and invalidate complete acceptance; partial metrics describe only successful cases. Exit 0 means every label matched, 1 means any mismatch or scan error, and 2 means preflight/storage failure. The result always reports `authorship_verified: false`: attest this independently. Duration is wall-clock for this runner and input; report environment and workload before comparing performance. Do not interpret this explicitly bounded single-file test as cross-module taint, stable fingerprint, or production accuracy evidence.

The normal CI test suite runs synthetic regression tests of the evaluator only, including true and false detections, error accounting, digest and schema bounds, and report redaction. The private corpus is intentionally **not** a public CI input. Close issue #4 only after an independent dataset run, reviewer adjudication, coverage-boundary review (including cross-module and fingerprint gaps) and exact green candidate CI.

## SARIF identity v2 (maintainer regression)

The scanner retains the legacy line-dependent fingerprint `agenticSecGate/v1` and adds `agenticSecGate/v2`. V2 uses the rule, repository-relative path, a bounded structural token shape (not literal values or a raw-line hash), and occurrence ordinal for identical shapes; structured semantic manifest findings use a file-level anchor. The actual SARIF location still reflects the current line. Regression tests verify unrelated line insertion, whitespace shifts, duplicate occurrences and manifest relocation. Literal/identifier text is deliberately omitted, so distinct findings with identical shapes rely on ordinals; inserting an identical earlier finding, renaming a file, or materially changing structure can change identity. This is not a universal semantic identity or guaranteed GitHub alert migration. No exception match, severity, scan scope or actual finding location is changed; signed/content-bound exception authority remains separate. Main-only SARIF ingestion behavior must be verified after a reviewed merge.
