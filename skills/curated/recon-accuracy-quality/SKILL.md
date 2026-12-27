---
name: recon-accuracy-quality
description: Recon accuracy discipline — kill false-alive hosts and false fingerprints before they eat hunt time or pollute a report. Covers wildcard DNS double-probe, tarpit/all-ports-open hosts, SPA fallback and redirect-echo fingerprint traps, CDN-IP misattribution, and stale platform snapshots. Use when validating a recon host list, when fingerprinting looks too good, and before ranking assets for testing.
---

# Recon Accuracy Quality

Accuracy beats quantity. One wrongly attributed or falsely alive
asset costs more hunt time — and more report credibility — than ten
missed hosts. Recon tools report what they saw; this skill is the
verification pass between raw output and the ranked target list.

Companions, do not duplicate them: `asset-relatedness-triage`
(ownership grading T0-T3), `subdomain-permutation-recon` /
`shuffledns` (host discovery), `hunt-coverage-ledger` (tested vs
untested accounting). This skill decides whether a host and its
fingerprint are real.

## When to use

- After any recon run, before ranking or testing hosts.
- Fingerprint results look suspiciously rich: every path exists,
  every product matches, every port is open.
- Merging host lists from multiple sources (CT logs, passive DNS,
  search engines, scanners) that disagree.
- Before citing an asset or version in a report.

## False-alive hosts

- [ ] **Wildcard DNS:** probe two random nonexistent subdomains. If
      both resolve to the same address as real hosts, wildcard is on
      and every host resolving only to that address is unproven.
      Require HTTP content distinct from the wildcard response before
      listing a host as alive.
- [ ] **Tarpit / blackhole IPs:** all ports open with undifferentiated
      banners is a trap or carrier blackhole, not a rich target.
      Mark for manual recheck; never feed it to active testers as-is.
- [ ] **CDN/WAF addresses:** many names on one CDN IP means the IP is
      the CDN's, not the asset's. Do not expand /24 neighbours from
      CDN addresses, and do not attribute other tenants' hosts.
- [ ] **Parked/for-sale pages:** alive host, dead asset. Fingerprint
      the parking provider; grade T2/T3 and move on.
- [ ] **DNS gone, service alive:** a host dropped from DNS may still
      serve on its old IP. For high-value names, one direct check
      (Host header / SNI to the known IP, in scope only) settles it
      before declaring the asset dead. The reverse also holds: DNS
      alive with a default vhost page is not the application.

## False fingerprints

- [ ] **SPA fallback:** single-page apps return 200 + the same HTML
      for every path, so keyword rules match everywhere. Before
      believing a path/product hit, compare against a random-path
      response; identical body means fallback, not existence.
- [ ] **Redirect echo:** a 302 whose Location contains the probed
      word is the server echoing input, not a found endpoint. Trust
      redirects only to known login/app paths.
- [ ] **JSON error echo:** API gateways return 200 with an error body
      (`code`/`message`) for unknown routes. Read the body shape,
      not just the status code.
- [ ] **Over-broad keywords:** `nginx`, `login`, `admin` alone never
      fingerprint a product. Require a combination: server + version,
      path + confirmation string, header + body marker.
- [ ] **Version claims:** a version banner is a hint, not proof of a
      vulnerable build (backported patches, spoofed banners, WAF
      rewriting). High-value version claims get one manual request
      and response read before they drive a hunt lane or a report.

## Multi-source merging

- [ ] Sources disagree normally: different collection windows and
      vantage points. Merge fields, keep per-field source tags, and
      never treat absence in one source as death.
- [ ] Platform snapshots are stale by construction. Title, status,
      and tech from a search engine describe collection time;
      refresh high-value assets with one live probe before ranking.
- [ ] Dedupe by canonical host (lowercase, strip trailing dot and
      default ports) before counting; inflated host counts produce
      inflated coverage claims later (`hunt-coverage-ledger`).
- [ ] Quota discipline: passive sources with credits get a budget
      and a remaining-quota note per run. Burning the quota on
      low-grade assets starves the next hunt.

## Critical/High patterns this catches

1. **The real host hiding in wildcard noise.** Wildcard filtering
   done right leaves the few genuinely distinct vhosts — often the
   legacy/admin surface that carries the Critical.
2. **SPA-masked API.** Fallback 200s hide which API routes truly
   exist; body-shape comparison recovers the real route list for
   authz testing.
3. **Stale-snapshot downgrade.** Platform says old version, live
   probe says patched — or the reverse, live host still on the
   vulnerable build the snapshot missed. Either way the hunt lane
   decision changes.
4. **DNS-dead admin panel.** Name removed, service still answering
   on IP; forgotten and unpatched is the classic High.

## Proving it

1. Host list carries per-host verdict: alive-verified, wildcard-
   suspect, tarpit-suspect, parked, dead — with the probe that
   decided it.
2. Every fingerprint cited in notes or a report was confirmed by a
   manual response read, not only a tool label.
3. Counts in the hunt summary are post-dedupe, post-verification
   numbers.

## Dupe & false-positive traps

- Reporting a finding on a wildcard/parked host that is not the
  program's application at all.
- Chasing a CVE lane from a spoofed or backported version banner.
- Treating search-engine cache as current state in a report;
  triagers recheck live and discount the whole submission.
- Counting CDN neighbours as program assets (see
  `asset-relatedness-triage` T2/T3).
- Trusting status codes without body comparison on SPA/API targets.

## Source

Concepts adapted from SeaOf0/dsh-redteam-model (MIT) asset-mapping
quality rules — wildcard double-probe, tarpit and CDN false-alive
classes, SPA/redirect/JSON-echo fingerprint traps, multi-source
snapshot staleness, and accuracy-over-quantity attribution — with
the China-specific registry (ICP) mechanics generalised to
ownership evidence. Rewritten for bug bounty; no upstream text,
scripts, or templates copied.
