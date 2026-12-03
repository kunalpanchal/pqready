# Security policy

Report suspected vulnerabilities privately through GitHub private vulnerability reporting if enabled. Do not include secrets, private keys, or proprietary source in public issues.

## Trust boundary

Scan only authorized local projects. Source analysis is heuristic, does not execute scanned code, and cannot establish cryptographic safety. Reports can disclose paths and dependency names; review before sharing. The MCP server should only be granted the smallest trusted project directory, and is intended for local stdio, not an internet-facing service.

Network probes make a connection to an explicitly provided host. Only use them with authorization. TLS probes must not bypass certificate validation. SSH advertisements do not establish authentication, implementation safety, or the negotiated key exchange.

Migration guidance is advisory. Never automatically modify or deploy cryptographic replacements solely from these findings. Use qualified security review, interoperability testing, and rollback planning.
