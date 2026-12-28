# Quantum repo scrap, ranked by delta

Scraped 2026-12-29. Only repos that change what vulnexgg can do
are listed. Ideas are rewritten own-written; no upstream text or
code is copied. AGPL and CC-BY-SA material stays out.

## Tier 1, folded into the machine

1. C2SP/wycheproof. Adversarial PQC vectors for ML-KEM and
   ML-DSA. Already a gate; SLH-DSA corpus gap labelled NOT RUN.
2. pq-code-package/mlkem-native and mldsa-native. Verified
   implementations. Folded as the formal checklist: what the
   proof covers, what it does not, shipped binary identity.
3. cbomkit/cbomkit and sonar-cryptography. Crypto inventory and
   CBOM generation. Folded as CBOM readiness and migration queue.
4. KyberSlash demos and evaluation harnesses. Secret-dependent
   division timing. Folded as constant-time source lint plus
   TVLA measurement gate.
5. PQC TLS and SSH scanners (several small repos). Hybrid
   negotiation checks. Folded as TLS/SSH probe plan and hybrid
   downgrade probes.
6. Classical-exposure scanners (RSA/ECDSA inventory, HNDL
   scoring). Folded as classical exposure inventory and Mosca
   HNDL score.

## Tier 2, reference only

- open-quantum-safe/liboqs. KAT and test backend reference, not
  a production dependency.
- cloudflare/circl. Hybrid KEM combiner shapes, reference.
- fireblocks-labs/evm-ml-dsa-verifier and lean-sphincs-evm.
  EVM verifier gas and shape reference for the EVM lane.
- ACVP vector sets. Folded as an ACVP gate with the same
  NOT RUN honesty shape as Wycheproof.

## Skipped

- PQClean. Archived and retired upstream.
- Small audit-prompt repos with no executable check. Prompts do
  not beat gates.
- Wallet quantum scanners with no method. No delta.

## Honest limit

A scrap list is not proof. The machine checks shapes, vectors,
timing statistics, and configuration. A real finding still
needs a target, scope, and replayable proof.
