---
name: browser-wallet-extension
description: Browser wallet and extension trust lane — provider injection, postMessage origin checks, content-script boundaries, mXSS and sanitizer config bypass, snap and extension permission escalation, and HTTP leak vectors in wallet contexts. Use on wallet, extension, snap, or dapp-bridge targets.
---

# Browser Wallet and Extension

A wallet extension is a privileged program that every web page can
talk to. The whole security model is origin checks, message
validation, and permission prompts that mean what they say. Break
any one and a random page reaches signing authority.

## Provider and message boundaries

- Map the injected provider: which origins get it, what methods
  exist before connection approval, and whether account or chain
  state leaks to unconnected sites.
- postMessage listeners: origin checked exactly, or substring,
  suffix, and null-origin tricks pass? Message shape validated
  before fields reach privileged handlers?
- Content script to background channel: can a page forge the
  messages the content script sends, and does the background
  verify the sender tab and frame?
- Iframe and nested frame access: provider reachable from a
  cross-origin iframe the user never approved, clickjacking the
  approval prompt itself.

## Rendering and sanitizer traps

- mXSS through wallet-rendered fields: token names, NFT metadata,
  transaction descriptions, dapp-supplied strings rendered in the
  extension UI. Sanitizer config is the bug surface: allowed tags,
  attributes, and URL schemes in the exact config shipped.
- HTTP leak vectors in wallet contexts: external resources loaded
  by extension pages, referrer and DNS leaks that fingerprint
  wallet use or leak dapp activity.
- MIME sniffing and file origins: content served or opened in a
  context where the extension trusts it as local.

## Permissions and snaps

- Extension permissions versus store listing promises: broad host
  permissions, clipboard, downloads, and native messaging reach.
- Snap permissions: network, key derivation, transaction insight,
  and cronjob scopes granted broader than the snap's stated job;
  snap-to-snap calls that inherit authority.
- Approval prompt integrity: what the prompt shows versus what
  gets signed. Blind signing, truncated addresses, chain id
  confusion, and simulation results the dapp can spoof.
- Key material handling in JS: seed phrase in memory longer than
  needed, crypto library misuse (see
  `consensus-crypto-implementation`), randomness from the wrong
  source.

## Proof and kill criteria

Prove with your own test page and your own wallet: cross-origin
message accepted, prompt spoofed, or unconnected site reading
state. Never test against other users. Park it when origin checks
are exact, rendered fields stay inert under mXSS payloads,
permissions match the listing, and the prompt shows exactly what
will be signed.
