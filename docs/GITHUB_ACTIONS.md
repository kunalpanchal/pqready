# GitHub Actions

Use a reviewed commit SHA for the reusable action. For SARIF, inventory and PR policy enforcement, run the CLI as follows (code scanning upload needs security-events: write and may be unavailable for forked PRs).

```yaml
name: Crypto discovery
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
        with:
          node-version: 22
      - run: npm ci --ignore-scripts
      - run: node src/cli.mjs report . --format sarif > pqready.sarif
      - run: node src/cli.mjs cbom . > cbom.json
      - run: node src/cli.mjs check .
```

Use `--baseline previous.json` on `check` to gate added findings. Store baseline reports in a trusted location and never run a privileged workflow using untrusted pull request code. Review any artifact before sharing because reports contain paths and dependencies.

The reusable action exposes `sarif` and `cbom` paths. A consumer with code-scanning access can upload the SARIF file with the official `github/codeql-action/upload-sarif` action pinned to a reviewed SHA. Keep forked PR workflows unprivileged. Set `threshold` to the maximum number of policy violations allowed (default zero).
