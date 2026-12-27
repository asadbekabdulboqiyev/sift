# Disclaimer / Legal Notice

Sift is a security testing and evidence toolkit intended **only for systems you own or are explicitly authorized to test**.

## Authorization responsibility
- You are solely responsible for obtaining and keeping **written legal authorization** from the target owner before running any active scan, pentest, load test, replay, or other traffic-generating action.
- A Sift cryptographic ticket (`SIFT-TKT.v1`) is a **technical rate/scope control** used by the tool. It is **not** legal permission, not a contract, and **does not replace** written authorization from the target owner.
- Do not use Sift against third-party systems without permission. Unauthorized testing may be illegal.

## Safe defaults
- `localhost` / `127.0.0.1` / `::1` targets are available for local testing.
- `--passive` mode performs read-only checks (e.g., TLS/HTTP headers) with no active probing/load.
- External active runs require a valid ticket and must still be legally authorized.

## No warranty
Sift is provided "AS IS", without warranties or guarantees of fitness, completeness, or absence of false positives/false negatives. Use at your own risk.

## Contact
For ticket requests / contact: https://t.me/asadbekabdulboqiyev
