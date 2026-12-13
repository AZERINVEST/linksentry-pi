# LinkSentry — Deterministic Anti-Phishing Guard for the Pi Ecosystem

> **Built for Pi Next Hackathon 2026 (Standard Pi App)** · Independent community security utility (not affiliated with Pi Core Team).

**LinkSentry** protects Pioneers from fake Pi Wallet clones, lookalike domains, subdomain spoofing, Punycode/homoglyph attacks, and passphrase-stealing pages **before** they open a suspicious link.

## Why LinkSentry?
Pi Safety Center warns Pioneers that **only `wallet.pinet.com`** inside official Pi Browser is authorized to receive a 24-word Wallet Passphrase. Yet phishing links spread daily across Telegram, X, Discord, and WhatsApp.

LinkSentry solves this with a **deterministic, zero-hallucination security engine** (no LLM guesswork in phishing verdicts):
- **Official Pi Safety Center Registry:** Verifies exact official Pi domains (`wallet.pinet.com`, `minepi.com`, `developers.minepi.com`, `pinet.com`, `socialchain.app`) and clearly separates third-party `*.pinet.com` apps from `wallet.pinet.com`.
- **Lookalike & Homoglyph Detection:** Detects Punycode (`xn--`), confusable character substitution (`wa1let`, `0`/`o`, `rn`/`m`), Levenshtein typosquatting, `@` userinfo spoofing, subdomain brand spoofing (`minepi.com.kyc-verify.top`), and high-abuse TLDs.
- **SSRF & DNS-Rebinding Guard (Fail-Closed):** Blocks `localhost`, RFC1918 private IPs, CGNAT, link-local, IPv6 loopback/ULA, cloud metadata (`169.254.169.254`), and non-HTTP schemes on **every** redirect hop.
- **Static HTML Form Inspection (Zero JS Execution):** Capped at 128 KB with strict timeouts; flags pages soliciting a 24-word passphrase/seed phrase on non-wallet domains.
- **Cryptographic SHA-256 Receipts (`/proof`):** Every scan generates a deterministic `receiptSha256` hash auditable in the public Proof Center.

## Native Pi Network Integration (Verified Live in Pi Sandbox)
- **Single URL Protection:** Always **100% Free** (basic wallet safety should never be paywalled).
- **Pi Authentication (`/v2/me`):** Saves Personal Domain Watchlist (with drift detection) and submits evidence-backed Community Phishing Reports.
- **Pi Payments (`1.0 Pi` Pro Pass):** Server-side `/approve` and `/complete` via Pi Platform API unlocks Bulk URL Inspection (up to 15 URLs/batch) and unlimited Watchlist monitoring. Verified end-to-end on Pi Testnet (`1.0 Test-Pi`).
- **Pi Sandbox & Pi Browser CSP:** Configures `frame-ancestors 'self' https://*.pinet.com https://*.minepi.com` with no `X-Frame-Options`, plus `/validation-key.txt` for domain ownership verification.

## Quick Start
```bash
npm install
cp .env.example .env
# Add your PI_API_KEY from developers.minepi.com -> Settings
npm test       # 20/20 deterministic security, SSRF, pinnedFetch & Pi auth tests
npm start      # http://localhost:4173
```

## Security & Privacy
- LinkSentry **never** requests, stores, or transmits your 24-word Pi Wallet Passphrase.
- Disclaimer: LinkSentry is a deterministic pre-flight risk inspector, not an antivirus guarantee.
