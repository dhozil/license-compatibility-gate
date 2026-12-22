# License Compatibility Gate

License Compatibility Gate is a GenLayer intelligent contract for evidence-backed license compatibility triage. A submitter registers a project distribution policy together with a dependency manifest and license dossier. The contract retrieves the committed documents, verifies their SHA-256 digests, and asks the leader and validators to independently assess whether the dossier supports the policy for every dependency listed in the manifest.

The contract returns one of three decision categories: `compatible`, `incompatible`, or `unclear`. Only the category and a category-derived finding are stored. The model's free-form explanation is intentionally not persisted as a later source of consequential decisions. This is a triage signal for application workflows, not legal advice or a substitute for a lawyer's review.

## How the workflow works

1. **Prepare evidence.** Publish a dependency manifest and a license dossier at stable HTTPS URLs. The dossier should identify the license evidence for each dependency. Compute the SHA-256 digest of the exact bytes served at each URL.
2. **Register an audit.** Call `register_audit` with an ID, project name, policy, both URLs, and both digests. The ID is unique per registering wallet. Registration does not fetch or authenticate the documents.
3. **Request assessment.** The registering wallet calls `review` once. The contract fetches both documents, checks HTTP status, size, UTF-8 text, and committed digests, then evaluates the evidence. Validators independently repeat the fetch and assessment and must agree on the bound decision category.
4. **Use the result.** Read the audit with `get_audit`. A downstream workflow can call `may_release(owner, audit_id)`; it returns `true` only when the audit has been reviewed and classified as `compatible`.

Each wallet's audit IDs are isolated. Another wallet cannot register, review, or overwrite the first wallet's record under the same ID. Repeated reviews are rejected. If an audit is `unclear`, register a new ID after improving the evidence; the existing record is immutable and remains available for audit.

## Contract interface

| Method | Access | Description |
| --- | --- | --- |
| `register_audit(audit_id, project, policy, manifest_url, manifest_sha256, evidence_url, evidence_sha256)` | Write | Creates an owner-scoped pending audit. Requires a 1–64 character ID, bounded printable text, HTTPS URLs within the contract limit, and 64-character hexadecimal SHA-256 digests. |
| `review(audit_id)` | Write | Fetches and assesses the registered documents for the caller's audit. Can be completed once; returns the status category. |
| `get_audit(owner, audit_id)` | View | Returns the stored project, policy, URLs, digests, review flag, status, and category-derived finding. |
| `may_release(owner, audit_id)` | View | Returns `true` only for a reviewed audit with status `compatible`. |

The current implementation accepts document bodies up to 200,000 bytes and decoded text up to 12,000 characters. Project names are limited to 120 bytes, policies to 2,000 bytes, and URLs to 500 characters.

## Security and trust boundaries

- **Content integrity:** SHA-256 checks bind the fetched bytes to the values supplied at registration. A changed document fails assessment instead of silently replacing the committed evidence.
- **Independent decision checking:** Validators retrieve the same committed evidence and independently classify it. The assessment result is bound to the audit inputs; validators compare the substantive status rather than accepting a leader-selected label.
- **Replay and ownership:** Audit keys include the registering address, review uses the transaction sender, and the `reviewed` flag prevents a second successful assessment.
- **Public state:** View methods are public. Audit contents, policies, URLs, digests, and outcomes should be treated as public chain data. Do not register confidential material.
- **Evidence authority:** The contract verifies content against the submitter-provided digest; it does not establish that a manifest is complete, that a dossier is authoritative, or that a source is legally current. A submitter can choose both URLs and hashes. Integrations should enforce a trusted repository and source policy before registration.
- **Judgment limits:** License interpretation can be nuanced and context-dependent. `compatible` does not prove legal compliance, and applications should choose conservative handling for `unclear` or unsupported evidence.
- **Availability:** External fetch or validator disagreement can prevent a review from reaching a usable result. Do not make an irreversible release depend on a single unreviewed or inconclusive record.

## Deployment

The contract is deployed on GenLayer StudioNet (chain ID `61999`) at:

```text
0x3CFABDc6AbfBDB00bA715c979b0bF3196282C31F
```

The deployed source was compared on December 22, 2026 and matches the contract source at commit `10f1ac6d385032b80107c911a630b4e905d86931` after line-ending normalization. Treat the address and chain as deployment-specific; verify them before integrating.

## Development and tests

Use Python 3.12 and the dependencies pinned in `requirements.txt`. Direct-mode tests also need a GenVM runner bundle containing the exact `py-genlayer` hash from the contract header. On Windows PowerShell, point `GENVM_PREBUILT_DIR` to the extracted bundle root before running tests. The validated local setup used a `v0.6.0-rc19` bundle containing that runner.

```powershell
python -m pip install -r requirements.txt
$env:GENVM_PREBUILT_DIR = 'C:/path/to/extracted-genvm-bundle'
$env:PYTHONIOENCODING = 'utf-8'
$env:OPENBLAS_NUM_THREADS = '1'
$env:OMP_NUM_THREADS = '1'
python -m pytest tests -q
genvm-lint check contracts/license_compatibility_gate.py
```

Replace the example bundle path with your local directory. Without this override, the current test loader can request a legacy bundle whose download returns HTTP 404. The encoding setting supports Unicode linter output on Windows; thread limits keep local numerical-library resource use bounded. No contract dependency changes are needed for this setup.

The unit tests cover registration validation, owner-scoped records, caller authorization, replay protection, hash mismatch behavior, malformed model output, and independent validator checks. Web and model responses are mocked; `conftest.py` provides pinned SDK and Windows compatibility. All 11 direct-mode cases passed in the validated setup. These tests do not replace a live StudioNet consensus test.

### StudioNet verification

Manual checks on December 21–22, 2026 exercised successful assessment, rejection of mismatched evidence, caller isolation, duplicate registration, repeated review, and overlapping review submissions. These are targeted observations, not a formal proof or an exhaustive security audit.

For the overlapping review check, two distinct transactions targeted the same pending audit:

| Transaction | Observed result |
| --- | --- |
| `0xad14b939eb272b82ecb594c03ace086308ee91aceef3eba61be8dcdcce0719a3` | Review succeeded; record became reviewed with status `unclear`. |
| `0x82b28c8b079381e8496b798f71880fb2df809af33fc44982b43e6e0b35632f2a` | Consensus accepted the execution error; the second review did not succeed. |

Check each submitted transaction's own receipt. An `ACCEPTED` or `FINALIZED` lifecycle status alone does not establish successful contract execution; inspect the execution result and then read the record. A consensus result of `UNDETERMINED` is not a successful assessment. Overlapping submissions do not establish simultaneous VM execution or exhaustive race safety.

## Repository layout

- [Contract source](contracts/license_compatibility_gate.py): storage, evidence acquisition, classification, and validator comparison.
- [Tests](tests/test_license_compatibility_gate.py): direct-mode behavior and validator checks.
- [Test compatibility](conftest.py): pinned SDK and Windows support.
- [Network configuration](gltest.config.yaml): localnet and StudioNet settings.
- [Dependencies](requirements.txt): pinned development versions.

The runner dependency is pinned in the contract's first line. Documentation updates do not change deployed behavior; source changes require a new deployment and a fresh source comparison.
