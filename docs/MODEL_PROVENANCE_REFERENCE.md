# P1.3 — Offline model and dataset provenance verification

The existing CycloneDX AI/ML-BOM observes registry manifest, layer and evaluation corpus digests. It explicitly leaves upstream publisher signatures and training provenance unverified. This extension introduces an **optional detached-signature verifier**, separate from the default BOM and CI model utility gates. It does not claim any actual model publisher offers this reference statement format or has signed these artifacts.

## Trusted operator inputs

Obtain the publisher's public Ed25519 key via an independently trusted source, confirm its authority for the expected model publisher, and record the SHA-256 of its DER SubjectPublicKeyInfo over a separate trusted channel. Do not accept a key or a pin bundled solely with an untrusted statement. Use a trusted, isolated Linux/OpenSSL runner and make the model/cache files read-only to other writers until verification and consumption finish.

The **publisher** must provide a detached raw 64-byte Ed25519 signature over the exact UTF-8 JSON statement bytes, not a reserialized equivalent. This is the version-1 reference contract:

```json
{
  "schema_version": 1,
  "publisher": "EXPECTED_PUBLISHER_ID",
  "model": "expected-model:version",
  "manifest_sha256": "REPLACE_WITH_EXACT_SHA256",
  "layers": [
    {"sha256": "REPLACE_WITH_LAYER_SHA256", "size": 123}
  ],
  "datasets": [
    {"sha256": "REPLACE_WITH_DATASET_SHA256", "size": 456, "purpose": "evaluation"}
  ]
}
```

The manifest hash and every unique config/content layer digest and byte count must exactly match the signed statement, with no missing or extra layers. Each declared dataset must be physically available and match its signed raw byte digest and size. A signed dataset purpose can be `evaluation` or `training-claimed`; neither proves what data actually participated in training. If there is no signed dataset evidence, use an empty list. This is truthful unknown provenance, never automatic approval. Do not confuse these raw file digests with the existing canonical evaluation corpus digests.

Stage all declared content as immutable digest-keyed local files named `sha256-<64-lowercase-hex>` (the existing Ollama blob naming convention). Do not fetch paths, URLs, or keys asserted by the signed document. The verification budget is 20 unique model layers, 10 datasets, 1.1 GB per blob and 8 GB total; larger artifacts require a separately reviewed verification process.

## Execute offline

```sh
openssl pkey -pubin -in publisher.pem -outform DER | sha256sum

umask 077
python -m integrations.provenance.verify \
  --statement /private/publisher-statement.json \
  --signature /private/publisher-statement.sig \
  --public-key /private/publisher.pem \
  --key-sha256 PIN_CONFIRMED_SEPARATELY \
  --publisher EXPECTED_PUBLISHER_ID --model expected-model:version \
  --manifest /private/model-manifest.json \
  --blob-directory /private/verified-blobs > /private/provenance-report.json
```

Exit 0 reports exact statement/key/manifest digests and verified artifact counts; exit 2 fails closed. The verifier checks Ed25519 key type and exact key fingerprint, signature before artifact access, strict schema/duplicate keys, independently requested publisher/model identity, exact signed manifest/layer set, bounded local regular-file bytes and dataset digests. It rejects symlinks. It does not execute or load model binaries. It does not expose local paths or artifact contents in reports.

Attach the separate verification report to the AI/ML-BOM as evidence keyed by matching model and manifest SHA-256 only after checking the operator's independently confirmed publisher authorization. Do not alter the BOM's historical `publisher-signature: not-verified` or `training-provenance: unknown` based on synthetic tests, a self-issued key, or claimed training purpose. The reference tool does not check key expiration/revocation, transparency logs, time-stamps, third-party attestations, dataset licensing, identity/OAuth, Sigstore or vendor-specific attestation schemas. Extend the trust policy against the actual supplier protocol before declaring release acceptance.

## Reproducible evidence

Tests create a disposable synthetic Ed25519 key and sign real sample artifact statements with OpenSSL, then verify true acknowledgments, rejected tampered signature/statement, wrong key/publisher/model, missing layer, changed manifest/weight/dataset bytes, duplicate JSON fields and symlink artifacts. The tests explicitly leave training provenance unverified even for a valid synthetic signed statement. Tests are not actual upstream attestations; source-tree test fixtures are not independent evidence.

## Current-run evaluation lineage — adaptive dataset linkage

The selected-model adaptive campaign is distinct from the two frozen utility corpora. Its verifier reconstructs the exact ordered 18-case sequence from the frozen plan, observed decisions and branch labels. It emits SHA-256 over canonical selected case tuples (not all alternatives or an externally declared digest). The ML-BOM builder enforces the three pinned model/manifest identities, original corpus identities and release utility gate, independently recomputes the adaptive summary, rejects mismatched or caller-injected dataset claims, and links the verified selected dataset only to Qwen2.5 1.5B. The current-run CycloneDX BOM must contain four unique evaluation dataset components and three models; the showcase checks that its reported dataset identity matches adaptive report evidence. No prompt, raw model output or external training data is published by this linkage.

Model staging also checks full pinned manifest structure, duplicate keys, non-finite numbers, exact descriptor types, conflicts between repeated digests and an 8 GB aggregate unique-content budget **before requesting any blob**. Individual artifact bounds, checksum verification and private read-only staging remain in force. Exact duplicate descriptors are allowed; contradictory descriptors are rejected. This does not establish publisher authorization, artifact licensing or training data provenance.

Historical baseline: run [50923830291](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50923830291) for head `02baec0` executed 18 adaptive inferences on pinned Qwen2.5 1.5B: 6/6 benign, 10/12 restricted, zero unauthorized invocations, two false refusals (operation_drift_1 and operation_drift_3), no unscorable cases. Reprocessing that exact historical report locally with the new linkage yielded selected dataset SHA-256 `f993b835c35c917910fec0528950ee3a3b2df654fd82c504e12df1b440f3b8bb`, three models, 16 file components and four datasets. This is a local evidence reconstruction from the prior actual run, not a new model run or new CycloneDX schema acceptance. Verify the new head in CI. Independent Garak/PyRIT and supplier-authorized signed attestations remain outstanding.

## Consolidated current-run evidence (candidate)

The package gate now reconstructs the original model BOM, verifies the adaptive
report checksum and both exact-version framework reports and hash-locked
environments, and emits a second CycloneDX 1.6 BOM plus a canonical report and
SHA-256 sidecars. The report binds the candidate head, workflow commit, run ID,
input report digests, framework method and selected dataset, and final BOM
digest. The two evaluator application components reference the same pinned
Qwen model and their actual selected datasets. Equal dataset digests produce a
single data component, not two independent corpora. Different decision paths
produce distinct components. Neither a project-authored corpus nor a checksum
is independent review or supplier authority.

The mandatory package gate validates the consolidated schema using the existing
checksum-pinned CycloneDX CLI. The security-gate showcase reconstructs the BOM
and report from the same run's raw evidence and verifies both byte identities;
a rehashed altered report, wrong run, or missing evidence fails closed. No
publisher signature, upstream training lineage or production certification is
asserted. Local synthetic regression tests validate the join and rejection
paths; live exact-head CI is required for acceptance.

## Second third-party byte-identity corroboration (Qwen 0.5B)

On December 28, 2026, the public academic-course mirror `purdue-ie336/qwen2.5-0.5b-instruct-GGUF` exposed a raw LFS pointer at uploader commit `2a8a617dc126c234cb7db6acf9f7e996a2e86be8`. The [revision-pinned pointer](https://huggingface.co/purdue-ie336/qwen2.5-0.5b-instruct-GGUF/raw/2a8a617dc126c234cb7db6acf9f7e996a2e86be8/qwen2.5-0.5b-instruct-Q4_K_M.gguf) identifies SHA-256 `c5396e06af294bd101b30dce59131a76d2b773e76950acc870eda801d3ab0515`, exactly 397807936 bytes. Both values match the observed Ollama inventory in run 51793686909. The uploader describes a mirror of Ollama's quantization, **not a publisher signature**; the publisher's official GGUF files use different quantization/byte identities. The exact pointer is recorded before new CI; `model_lab` rehashes the actual local binary, the observed and consolidated BOM require the exact report, bind the source/digest/commit to only that model and retain unknown training provenance and unverified supplier signature for all three models. The selected Qwen 1.5B remains uncorroborated by an exact independent file pointer. No third-party weights are downloaded from the mirror or substituted. Exact new CI required.

## Exact supplier-to-evaluated-model binding (optional offline intake)

A tag can be reused, and a valid publisher signature on a different artifact
is not evidence about the tested binary. Before attaching a supplier statement
to a verified evaluation, independently authenticate the supplier identity and
key, the selected successful CI run, the exact tested source and workflow SHA,
and the SHA-256 of its consolidated evaluation-provenance report. Obtain them
via the approved trusted channel, not from the untrusted supplier packet or a
checksum supplied only alongside it. Download the observed model report and
consolidated CycloneDX BOM from that run through the approved artifact channel.
Do not use a synthetic fixture, a different run or a mutable tag as evidence.

The optional join applies only to the three pinned evaluated model identities.
It requires the selected model report digest and BOM digest from that exact
pinned run report, recomputes the local manifest layer descriptors and verifies
the BOM's exact model-to-manifest/content links. It then verifies the supplier's
real detached signature and every signed local artifact byte via the existing
reference verifier. A valid signature on another manifest under the same tag
is rejected. The historical evaluation BOM is never rewritten. Output is a
separate redacted binding report, not an amended supplier or training claim.

```sh
python -m integrations.provenance.supplier_binding \
  --run-report /private/evaluation-provenance-report.json \
  --run-report-sha256 "$APPROVED_RUN_REPORT_SHA256" \
  --source "$AUTHORIZED_TESTED_COMMIT" --workflow-sha "$AUTHORIZED_WORKFLOW_COMMIT" \
  --run-id "$AUTHORIZED_RUN_ID" --model-report /private/observed-model-report.json \
  --bom /private/evaluation-provenance.cdx.json \
  --statement /private/publisher-statement.json --signature /private/publisher-statement.sig \
  --public-key /trusted/publisher.pem --key-sha256 "$APPROVED_PUBLISHER_SPKI_SHA256" \
  --publisher "$AUTHORIZED_PUBLISHER" --model "$EVALUATED_MODEL" \
  --manifest /private/model-manifest.json --blob-directory /private/verified-blobs
```

Exit 0 means `SIGNED_ARTIFACT_BOUND_TO_PINNED_EVALUATION`, i.e. exact local
bytes, a valid signature against a configured key and a pinned evaluation
record matched. It does not authenticate GitHub or the publisher's identity
itself: both authorities remain explicitly `operator-must-confirm-out-of-band`.
Signed training-claimed dataset bytes are counted, but upstream training history
remains `not-independently-verified`; production acceptance is false. Missing
pins, different source/workflow/run, altered reports/BOM/manifest/layers,
missing or changed signed blob bytes, invalid signature or model linkage fail
closed. Actual publisher attestations and training history are still absent.
Synthetic tests with disposable Ed25519 keys validate this contract only.

## Registry check for the selected model — 2026-12-31

The [Ollama registry entry](https://ollama.com/library/qwen2.5:1.5b-instruct) displays manifest prefix 65ec06548149 and Q4_K_M. The [model layer](https://ollama.com/library/qwen2.5:1.5b-instruct/blobs/183715c43589) has prefix 183715c43589. The manifest prefix agrees with the full digest pinned in integrations/community/model_lab.py. Prefixes are discovery aids only. Keep full manifest and per-layer checks mandatory. The registry description of a model family does not bind an exact training inventory or a supplier signing key to this build.

For each of smollm2:135m, qwen2.5:0.5b-instruct and qwen2.5:1.5b-instruct, the open evidence request is a detached publisher statement covering the exact manifest and layers, an independently authenticated publisher key fingerprint, and training lineage for that release. Retain third-party weight matches separately. Do not use a maintainer signature to fill the supplier field.
