# License Compatibility Gate

This contract assesses whether a project's dependency licenses fit its stated distribution policy. Registration pins a dependency manifest and a license dossier by URL and SHA-256. The leader and each validator fetch both documents and independently classify the result as `compatible`, `incompatible`, or `unclear`. The dossier is checked against every dependency found in the submitted manifest. Only the categorical outcome is stored.

Audit IDs are scoped to the registering wallet, so another wallet cannot squat an ID. Only the registering wallet can trigger its review. Read methods take the owner's address and local audit ID. A new ID is required after an inconclusive result so previous attempts remain intact. A release workflow can query `may_release(owner, audit_id)`.

The contract pins submitted contents but does not authenticate that a manifest is complete or that a license text is authoritative. The registrant chooses the source URLs and supplies their digests. Integrations should require trusted repository snapshots and verify provenance before registration. This is a triage aid, not legal advice or an SPDX parser.

Run `genvm-lint check contracts/license_compatibility_gate.py` and `python -m pytest tests -q` from this folder.
