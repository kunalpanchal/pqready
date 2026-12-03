# Operating the public checker

The Vercel project uses the Node runtime and production Git integration. The service performs one authenticated TLS handshake to an authorized public hostname on port 443. Successful results report only the negotiated connection. Supported versions/groups are not enumerated. Certificate signature metadata is included when exposed by Node; otherwise it is null. Certificate signatures and key exchange are distinct.

DNS A and AAAA records are checked against restricted ranges; mixed public/private responses fail closed. A vetted numeric IP is pinned and the original DNS hostname remains the SNI and certificate identity. No HTTP requests are made to scanned destinations. The API limits input size, DNS resolution, TLS timeout, parallel work, and requests per client and per server instance. Errors are sanitized. Anonymous report viewing runs in the browser.

Current limits: rate limiting is in-memory per serverless instance, not globally distributed. Before high-volume promotion, configure Vercel Firewall rate limits and consider dedicated deny-by-default network egress controls. Existing Vercel access protection should be preserved for preview URLs. Monitor runtime errors, latency, abuse and unexpected destination classes. No database or permanent report storage is required. No public adoption metric is displayed without a reliable dataset.

## Release

The npm package is prepared but first publication requires authenticated registry access and account authorization. Configure npm trusted publishing for repository `kunalpanchal/pqready`, workflow `publish.yml`, then use the manual publish workflow. Never paste credentials into issues or logs. The CLI can be installed directly from the repository before registry publication.
