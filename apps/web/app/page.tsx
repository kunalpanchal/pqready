import { ReportViewer, TLSChecker, Explorer, CopyButton } from './interactive.jsx';
export default function Home() {
  return <main id="main">
    <section className="hero" id="top">
      <div className="container hero-grid">
        <div>
          <p className="eyebrow"><span className="dot"></span> Open source · Local-first cryptographic discovery</p>
          <h1>Cryptography will change.<br/>Your codebase should be <span className="accent">ready.</span></h1>
          <p className="hero-copy">Map your cryptographic dependencies before the post-quantum transition. Find migration candidates, build an inventory, and turn evidence into an actionable plan.</p>
          <div className="actions">
            <a href="#quickstart" className="button primary">Get started <span aria-hidden="true">→</span></a>
            <a href="#viewer" className="button secondary">Explore a sample report</a>
          </div>
          <p className="fine hero-note">Apache-2.0 · Node.js 22+ · No cloud account required</p>
        </div>
        <aside className="terminal" aria-label="Illustrative terminal output">
          <div className="terminal-chrome"><span className="traffic" aria-hidden="true"><i/><i/><i/></span><span>local / pqready</span><span className="example">EXAMPLE</span></div>
          <pre><span className="prompt">$</span>{' pqready scan ./src\n'}<span className="term-muted">Scanning source files…</span>{'\n\n'}<span className="term-warning">●</span>{' crypto/sign.ts\n  RSA            '}<span className="term-warning">migration candidate</span>{'\n\n'}<span className="term-warning">●</span>{' crypto/keys.ts\n  X25519         '}<span className="term-warning">migration candidate</span>{'\n\n'}<span className="term-green">●</span>{' crypto/kem.ts\n  ML-KEM-768     '}<span className="term-green">PQC indicator</span>{'\n\n'}<span className="term-muted">Evidence requires manual review.</span></pre>
          <div className="terminal-footer"><span><b>3</b> indicators</span><span><b>2</b> migration candidates</span><span><b>1</b> PQC indicator</span></div>
        </aside>
      </div>
    </section>
    <section className="strip">
      <div className="container strip-grid">
        <div><strong>01 · Discover</strong><span>Locate cryptographic evidence.</span></div>
        <div><strong>02 · Inventory</strong><span>Understand algorithms and dependencies.</span></div>
        <div><strong>03 · Prioritize</strong><span>Plan and validate migration safely.</span></div>
      </div>
    </section>
    <section className="section container" id="tools">
      <div className="section-head">
        <div><p className="eyebrow light">THE TOOLKIT</p><h2>One workflow,<br/>from code to migration.</h2></div>
        <p>Inspect what your systems use, not just what they claim to support. Every result is an indicator, not a certification.</p>
      </div>
      <div className="tool-grid">
        <article className="feature"><span className="feature-icon" aria-hidden="true">⌘</span><span className="tag">SCAN</span><h3>Source scanner</h3><p>Discover cryptographic algorithm and API indicators in your source tree and review their locations.</p><code>pqready scan ./src</code></article>
        <article className="feature"><span className="feature-icon" aria-hidden="true">◇</span><span className="tag">DEPS</span><h3>Dependency inventory</h3><p>Inspect dependency metadata and surface packages for further cryptographic review. Unknown usage stays unknown.</p><code>pqready dependencies .</code></article>
        <article className="feature"><span className="feature-icon" aria-hidden="true">⇄</span><span className="tag">NETWORK</span><h3>TLS &amp; SSH checks</h3><p>Inspect authorized endpoints from your machine and distinguish observed handshake evidence from unsupported conclusions.</p><code>pqready tls example.com</code></article>
        <article className="feature"><span className="feature-icon" aria-hidden="true">▤</span><span className="tag">EXPORT</span><h3>Cryptographic bill of materials</h3><p>Export findings to a structured CycloneDX CBOM to bring cryptographic inventory into existing review workflows.</p><code>pqready cbom .</code></article>
        <article className="feature"><span className="feature-icon" aria-hidden="true">↗</span><span className="tag">PLAN</span><h3>Migration &amp; policy</h3><p>Prioritize candidates, review compatibility and enforce a chosen policy in CI. No automatic replacement of cryptography.</p><code>pqready plan .</code></article>
        <article className="feature"><span className="feature-icon" aria-hidden="true">•••</span><span className="tag">MCP</span><h3>Agent integration</h3><p>Use the local MCP server to make cryptographic inventory and migration evidence available to compatible development tools.</p><code>pqready mcp</code></article>
      </div>
    </section>
    <section className="section quickstart" id="quickstart">
      <div className="container quick-grid">
        <div>
          <p className="eyebrow light">QUICK START</p><h2>Run it where<br/>your code lives.</h2>
          <p>Start with a local clone. No source upload is required. Use Node.js 22 or later and review findings before making changes.</p>
          <a className="inline-link" href="https://github.com/kunalpanchal/pqready#readme">Read repository documentation ↗</a>
        </div>
        <div className="steps">
          <article><span className="step-num">01</span><div><h3>Install from source</h3><div className="codeblock"><pre id="install-code">{'git clone https://github.com/kunalpanchal/pqready.git\ncd pqready\nnpm ci\nnpm link'}</pre><CopyButton target="install-code"/></div></div></article>
          <article><span className="step-num">02</span><div><h3>Scan a project and export the report</h3><div className="codeblock"><pre id="scan-code">{'pqready scan . --json > report.json\npqready cbom . > cbom.json\npqready plan .'}</pre><CopyButton target="scan-code"/></div></div></article>
          <article><span className="step-num">03</span><div><h3>Review results</h3><p>Open your JSON report in the local viewer below to filter findings, find locations and prioritize manual investigation.</p></div></article>
        </div>
      </div>
    </section>
    <ReportViewer/>
    <Explorer/>
    <TLSChecker/>
    <section className="section guardrails">
      <div className="container guard-grid">
        <div><p className="eyebrow">BUILT FOR REVIEW, NOT GUESSWORK</p><h2>Evidence is not a<br/>readiness certificate<span className="accent">.</span></h2></div>
        <div><ul className="guard-list"><li><strong>Discovery is imperfect.</strong> Static source indicators cannot prove runtime use; network observations are limited to the tested connection.</li><li><strong>Migration is contextual.</strong> Verify parameters, protocols, library support and interoperability before changes. Treat PQC indicators as evidence, not assurance.</li><li><strong>Keep reports private.</strong> Source paths and dependencies can be sensitive. Probe only endpoints you own or have permission to test.</li></ul><a href="https://csrc.nist.gov/projects/post-quantum-cryptography" className="inline-link">NIST post-quantum cryptography resources ↗</a></div>
      </div>
    </section>
  </main>;
}
