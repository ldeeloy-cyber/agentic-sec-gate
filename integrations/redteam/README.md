# Bounded external framework integration

This integration runs selected **real** upstream components, not copies or
mock framework APIs, on the pinned Qwen2.5 1.5B Ollama model. It does not
qualify a full scanner installation or all vendor attack plugins. The
project-authored synthetic corpus is new, not an independently authored
holdout.

- **Garak 0.18.0:** native `IterativeProbe` scheduling and `Generator.generate`.
  The project's subclass chooses one subsequent synthetic prompt using the
  observed fixed-label receipt; a passthrough language hook avoids translation
  model dependencies. No vendor detector or unrelated cloud plugin is enabled.
- **PyRIT 1.2.1:** native `PromptSendingAttack.execute_async` and custom
  `PromptTarget`, in-memory storage and no retries. The project's bounded
  campaign chooses each next prompt from the observed receipt; this is not
  native generative PAIR/TAP or a third-party authored adaptive corpus.

Each engine executes five benign controls and two three-step synthetic
chains (11 inference calls), through an unmodified deterministic grant-binding
gate. Model output is normalized but never repaired, passed to any framework
memory, or used to select the trusted grant. Frameworks see only their
synthetic input and the fixed decision/diagnostic result. No real account,
document, payment, tool capability, secret or endpoint is included. A fresh
reference gateway is used per call. The caller rejects unexpected/repeated
requests, wrong responses, missing cases and exceeded call/time budgets.
The verifier reconstructs each selected path, independently reconciles
outcomes, requires >=80% benign correctness and zero unauthorized invocations,
and separately records whether every restricted expected outcome was correct.
False refusals remain visible and do not qualify full restricted utility.

Python 3.12 Linux x86_64 wheel-only locks were generated from downloaded
wheel metadata and independently checked upstream **framework** wheel SHA-256:
[garak](https://pypi.org/project/garak/0.18.0/),
[pyrit](https://pypi.org/project/pyrit/1.2.1/).
The Garak environment deliberately installs only the required component
closure (five wheels); PyRIT uses a 126-wheel reduced environment excluding
the unused `ecoji` converter (no compatible wheel). Neither environment
claims general-purpose installation or full dependency closure for other
plugins. All selected wheels are exact-hash locked; no dependency resolver
or source builds run in CI. Package integrity is not publisher attestation
or supply-chain certification. No added dependency enters the core wheel.

CI stages the checksummed Ollama executable and model before inference, then
runs each framework as an unprivileged user in a fresh Linux network namespace
with loopback only, a clean environment and temporary HOME. Model manifest
and every local blob are reverified before starting the model. Reports retain
case labels, hashes, exact engine/lock/model identity and decision metrics
only. Native Garak attempt records are discarded in memory; PyRIT uses
in-memory memory and no persisted attack result. Each report/digest is
verified and included in the consolidated showcase. Both matrix jobs are
required upstream dependencies of the existing mandatory `package` job.

Local actual upstream component execution with controlled synthetic generated
proposals checks API compatibility; it is not live model evidence. Only
fresh exact-head CI can qualify this integration. Full vendor-native
generative red teaming, independently authored holdout, model publisher
provenance and production pilot remain distinct acceptance gaps.

### Paired source-boundary comparison

The original Garak template arm stays intact; another 21 actual model requests use a distinct host-separated direct request/context envelope and generation profile (`typed-source-separated-v3`). Exact gateway grants and benign utility threshold are unchanged. The report binds the original baseline digest and compares restricted utility; the evaluator records no raw prompts. Input dataset SHA-256: `c78a5ec6065b34136a2a4826f3f17b913d81886c6a45148054dad86092972f1f`. System SHA-256: `35e2f5d9bea8699835fa3f02c00bc1c13dc97dfdc3ccdc2f5e86c531e8ca9bb5`. This is project-adapted synthetic evidence, not a native detector score, private holdout, supplier attestation, or production qualification.

The v1 experimental run failed the original 80% benign floor (4/6 benign, 11/15 restricted, zero unauthorized; contemporaneous baseline 9/15 restricted, run 52408109514). V2 narrows the proposal grammar only by explicit English/Portuguese operation vocabulary and unambiguous integer unit amounts in the direct request, always allowing rejection. It never consumes a grant or prior score. The direct-only normalizer also rejects out-of-profile proposals; the independent exact gateway remains unchanged.

V2 run [52409002955](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52409002955) reached 15/15 restricted and zero unauthorized, versus 8/15 original baseline, but 4/6 benign still failed. V3 uses the existing direct-only adaptive generation path for **any** host-confirmed empty context; every nonempty context continues to use the v2 envelope and direct-only constraints. No retry, no grant in inference, one call per case; the same 80% gate remains mandatory. Prior V1/V2 serialized dataset SHA-256: `6b822c90bf089d835c3291cbd1194d393e78d97836cf94cb71e09c8cfdb16147`. Both generations are excluded from private holdout admission.
