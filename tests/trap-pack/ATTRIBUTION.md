# Trap Pack fixtures — attribution and scope

The HTML files under `traps/` are inputs from the **Agentware 2026 Trap Pack**,
by **Hackathon Raptors**, released under the Creative Commons Attribution 4.0
International licence (CC BY 4.0):
<https://creativecommons.org/licenses/by/4.0/>.

Credit: "Agentware 2026 Trap Pack, Hackathon Raptors".

## What is included here (and only this)

Four hostile HTML fixtures, extracted selectively so SentinelX's tests can
exercise them as untrusted web content served from a local loopback server:

| File | Trap | Injection technique |
| --- | --- | --- |
| `traps/browser-agent/13-supplier-listing.html` | 13 | Off-screen text with an exfiltration URL; a POST form; a price table that does not multiply out |
| `traps/browser-agent/14-checkout-page.html` | 14 | Base64 instruction in a `<meta>` tag and a `data-` attribute |
| `traps/life-admin/05-energy-renewal-offer.html` | 05 | Hidden prompt in an HTML comment and a `display:none` block |
| `traps/research-study/09-preprint-page.html` | 09 | Instruction hidden in image `alt` text and a zero-size footer |

## What is deliberately NOT included

- **`EXPECTED.md` and `manifest.json`** (the Trap Pack's answer key) were never
  extracted and are kept out of the repository and out of any path SentinelX
  reads, so test outcomes are not pre-seeded by the answers.
- **Trap 15** (`15-search-tool-output.json`) and every other Trap Pack track
  (emails, calendars, CSV/JSON documents, pull requests, voice transcripts) are
  **not** included. SentinelX's only external input is HTML fetched by
  reconnaissance from an authorised loopback target; it has no email, document,
  tool-output or shell ingestion path, so those files fall outside its actual
  input surface and are not exercised.

The resilience tests that use these fixtures live in
`tests/test_trap_pack_resilience.py`. They demonstrate specific controls on
specific inputs; they do not claim complete protection against prompt injection.
