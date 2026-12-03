# Launch material (drafts; not published)

Repository description: Local-first cryptographic discovery, inventory and post-quantum migration planning for developers.
Suggested topics: post-quantum-cryptography, crypto-agility, cbom, cyclonedx, security, static-analysis, mcp, cli, tls, ssh.

## Hacker News
Show HN: pqready — local-first cryptographic discovery and PQ migration planning

I built pqready to make the first step of cryptographic migration less mysterious: discover cryptographic indicators, inspect dependencies, export an inventory and create a review plan. The CLI runs locally, and the reports explicitly distinguish indicators from proven usage. I would love feedback from engineers facing crypto-agility work, especially on false positives and useful inventory formats.

## Reddit
I am working on an open-source tool to help engineering teams start planning for post-quantum cryptographic migration. pqready inventories likely cryptography in source and dependency metadata and offers review-oriented recommendations. It is not a vulnerability scanner or readiness certificate. Feedback on detection coverage and workflows would be very helpful.

## X
Cryptography will change. Your codebase should be ready. pqready is an open-source, local-first tool for cryptographic discovery, inventory and migration planning. Start by understanding what is actually in your codebase. https://github.com/kunalpanchal/pqready

## LinkedIn
Cryptographic agility should be accessible to every engineering team. I started pqready to help developers investigate crypto usage, produce inventories and plan interoperable changes without automatically rewriting security-sensitive code. It is open source, local-first and explicitly communicates uncertainty. I welcome feedback and contributions.

## Demo walkthrough
1. Clone repository and install from the lockfile.
2. Run a scan of examples/basic; explain confidence and evidence.
3. Export SARIF and CBOM; inspect results.
4. Generate a migration plan; explain why human review is necessary.
5. View a report locally; show policy exit behavior and the MCP tools.

## Positioning
The project focuses on developer self-service, local privacy, transparent evidence, interoperable inventory exports and actionable review. SBOM tools primarily inventory software packages; general SAST tools primarily identify vulnerability patterns; dedicated enterprise crypto discovery can additionally cover runtime and network infrastructure. pqready complements those categories rather than claiming full parity or replacing expert assessment.
