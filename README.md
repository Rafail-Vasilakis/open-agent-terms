# Open Agent Terms (`v0.1`)

**Open protocol and working reference workbench for creator attribution, AI consent, and direct post-agentic licensing — with zero clearinghouse middlemen.**

Independent creators, educators, and small publishers lose both traffic and attribution when AI agents summarize their work without links or compensation. `Open Agent Terms` gives any static website or domain a simple, verifiable `/.well-known/agent-terms.json` declaration paired with deterministic HTTP enforcement semantics.

## What Is Included
- **JSON Schema (`spec/agent-terms.schema.json`):** Draft 2020-12 formal schema covering publisher identity, training consent, retrieval rules, citation formatting, direct payment rails, and content provenance.
- **Security-Hardened Validator & Simulator (`lib/validator.js`):** Zero-dependency ES module for Node 18+ and browsers featuring:
  - Strict `64 KB` payload bounds and prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`)
  - `https:`-only URL sanitization (rejects `javascript:`, `data:`, `http:`, and embedded credentials)
  - Deterministic canonical JSON sorting + Web Crypto `SHA-256` digest generation
  - HTTP verdict engine (`200 ALLOW`, `200 ALLOW_WITH_ATTRIBUTION`, `402 PAYMENT_REQUIRED`, `403 DENY`)
- **Interactive Web Workbench (`index.html`, `app.js`):** Static single-bundle web app (zero build step; ready for GitHub Pages / Cloudflare Pages) with Policy Builder, Agent Compliance Simulator, and Untrusted Policy Security Validator.

## Quick Verification
```bash
# Run unit & security test suite
node --test test/validator.test.js

# Serve locally
python -m http.server 8787
```

## License
Released under the **MIT License** (`LICENSE`).
