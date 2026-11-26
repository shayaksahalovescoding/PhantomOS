# PHANTOM Lab Packaging

Deployment configuration for PHANTOM OS Lab Manager (`phantom.lab`):

- `phantom-lab-isolation.nft`: Boot-time `nftables` guard blocking WAN egress, inter-lab routing, and VM-to-host control plane access on all `br-ph-*` interfaces.
- `sysctl-phantom-lab.conf`: Host sysctl defaults hardening redirect handling.

Vulnerable target images (`juice-shop`, `dvwa`, `metasploitable-lab`) are intentionally **not** shipped in the OS image. Operators import locally obtained images after SHA-256 verification via `LabManager.import_image(name, path, expected_sha256)` or `POST /v1/lab/images/import`.
