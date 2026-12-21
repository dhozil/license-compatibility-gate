# License Compatibility Gate

An open-source release can combine dependency licenses with different conditions. This contract records a project's distribution policy and a hash-bound dossier of dependency license evidence, then asks GenLayer validators to independently classify the combination as \`compatible\`, \`incompatible\`, or \`unclear\`.

The dossier should list every dependency and include its version, license identifier, and relevant license text. The contract checks the dossier hash and stores only a consensus category with a deterministic finding. A release workflow can query may_release to enforce that only a reviewed compatible dossier passes. It is a triage aid, not legal advice or an SPDX parser.

Run \`genvm-lint check contracts/license_compatibility_gate.py\` and \`python -m pytest tests -q\` from this folder.

