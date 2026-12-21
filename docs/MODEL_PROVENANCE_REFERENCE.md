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
