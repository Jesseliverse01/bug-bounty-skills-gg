# Licenses

This repo mixes original writing with skills written by other people. The licenses are not one thing, so this file says plainly what covers what.

## The repo's own writing

The GNU Affero General Public License v3.0 (AGPL-3.0) in
LICENSE covers the original content written for this repo:
README.md, INDEX.md, SOUL.md, machine/, original labs/ code,
eval/, tools-ci/, and the curated skills marked original below. Nothing else. Copies of this repo released under MIT before
2027-01-01 stay MIT for those copies; AGPL-3.0 applies from
this change forward.

Adapted patterns, ideas only, writing original:
kalil0321/reverse-api-engineer (MIT) behind machine/har_client.py
and the reverse-api-hunting skill; hindsightai/hindsight (MIT)
behind machine/episodic_memory.py; NVIDIA/NOCA (Apache-2.0)
behind machine/approval_replay.py. No code or text copied.
Wycheproof (Google, Apache-2.0): the vector-file format behind
the machine/quantum_audit.py runner gate; no vector data is
vendored, supply your own checkout. PQClean is archived
upstream and is not used.

## The bundled skills

Every skill group keeps the license it came with. The license file
inside each group folder is the one that applies to that group.
Counts are SKILL.md files per group, checked 2026-12-31, 632 total.

- skills/agentic-bug-hunter/: 23 skills, MIT. Source: awarexone/Agentic-Bug-Hunter.
- skills/anthropic-picks/: 63 skills, Apache-2.0. Source: mukul975/Anthropic-Cybersecurity-Skills.
- skills/artex/: 23 skills, AGPL-3.0. Source: BaaRai/ARTEX (github.com/BaaRai/ARTEX), community continuation of Autumn-27/ARTEX, LICENSE GNU Affero General Public License v3. Upstream skill text is vendored here under that license with its attribution kept; the AGPL applies to these skill files. machine/artex_delta.py and machine/artex_bridge.py are own-written AGPL-3.0 code that compares against BaaRai/ARTEX and failsafe-security/artex: ideas compared, writing original, nothing copied.
- skills/auditors/: 109 skills from public auditor skill repos, each folder keeps its upstream license.
- skills/bitsec/: 1 skill. Corpus metadata CC BY 4.0 with attribution to Dickson Wu; quoted finding text remains the publishers' copyright; dataset fetched locally, never committed.
- skills/claude-bughunter/: 88 skills, MIT code and CC BY 4.0 skill content. Source: elementalsouls/Claude-BugHunter.
- skills/curated/: 87 skills, original AGPL-3.0 writing for this repo, except humanizer below and adapted skills noted in this file.
- skills/curated/humanizer/: humanizer v5.0.2, MIT, Copyright (c) Siqi Chen. Source: https://github.com/blader/humanizer . Imported verbatim with its LICENSE and used for report prose. It removes AI writing patterns; it does not promise any detector result.
- skills/cyfrin/: 3 skills, AGPL-3.0 license copied in-folder. Source: Cyfrin/solskill.
- skills/osmedeus-expert/: 1 skill, MIT. Source: j3ssie/osmedeus.
- skills/pashov/: 5 skills, MIT. Source: pashov/skills.
- skills/quillshield/: 9 skills, upstream license in-folder.
- skills/securitytesting/: 1 skill, no license file upstream; reproduced with attribution, not relicensed. Source: The-XSS-Rat/SecurityTesting.
- skills/tools-skills/: 2 skills, own-written usage notes for external tools.
- skills/trailofbits/: 98 skills, CC-BY-SA-4.0, license copied in-folder. Source: trailofbits/skills.
- skills/unboundcompute/: 30 skills, MIT, license in-folder. Source: UnboundCompute/security-agent-skills.
- skills/web3/: 11 skills, own-written and adapted material, licenses in-folder where upstream applies.
- skills/zazy-picks/: 78 adapted skills, MIT. Source: AnandJogawade/Zazy-Pentest-Plugin-for-Claude; see CURATION.md in the folder.

No skill was relicensed. Upstream groups are copies of the saved
versions with their license files, apart from frontmatter name
prefixes and source notes recorded in this file.

- skills/curated/agent-scope-safety/, crew-hunt-orchestration/,
  hunt-playbook-phases/, skill-tool-retrieval/: original writing for
  this repo, adapted from concepts in GH05TCREW/pentestagent (MIT):
  playbook phase structure, crew orchestration, MCP RAG tool
  selection, and scope-validation security test cases. No upstream
  code or prompt text is reproduced. Source:
  https://github.com/GH05TCREW/pentestagent

- skills/curated/methodology-mapping-report/, hunt-coverage-ledger/,
  asset-relatedness-triage/, recon-accuracy-quality/ and
  machine/attack-graph.py, machine/vault.py, machine/scopeguard.py:
  original writing/code for this repo, adapted from concepts in the
  dsh-redteam plugin ecosystem for DeepSeek Harness (MIT):
  sm0k3net/dsh-redteam (attack graph, evidence vault, scope enforced
  in code, methodology knowledge base), Jueze-2019/dsh-redteam-mode
  (asset fact store, role split), SeaOf0/dsh-redteam-model (mode
  presets, asset mapping). No upstream code or prompt text is
  reproduced.

## Tools and frameworks

No third-party tool or framework code is vendored in this repo.
machine/install.sh installs external tools locally; each keeps its
upstream license. AGPL and GPL tools (for example kiterunner,
bbot, TruffleHog) run as standalone tools and are never folded
into the AGPL-3.0 writing here. The platform modules in machine/
(dashboard, packet recorder, human report, AI-slop lint, knowledge
RAG, CLI) are original AGPL-3.0 code written for this repo. ARTEX and
AntiFox were reviewed at idea level only; no AGPL code or text
from either is used.

## 9.9 additions (2026-12-27)

- `labs/zkbugs-subset/`: case files MIT, source zksecurity/zkbugs; license file included in the folder. README/cases.json are original.
- `skills/curated/sui-move-security/`: adapted from MystenLabs/skills and MystenLabs/sui, Apache-2.0; license file included in the folder, changes noted in the skill.
- `skills/zazy-picks/`: adapted skills, MIT, source AnandJogawade/Zazy-Pentest-Plugin-for-Claude (Copyright (c) 2026 Anand Jogawade); see CURATION.md in the folder.
- `skills/curated/mobile-mastg-checklist/`: adapted from OWASP MASTG, CC-BY-SA 4.0; share-alike applies to that adaptation.
- `labs/ovaa/`: pointer/subset notes, BSD-2-Clause, source oversecured/ovaa (Oversecured Inc); no APK/source vendored.
- `machine/web3/properties/`, `eval/`: original AGPL-3.0 writing. Property patterns inspired by crytic/properties (AGPL-3.0); no AGPL code copied. Eval pointers to paradigmxyz/evmbench and SunWeb3Sec/DeFiHackLabs (Apache-2.0); no upstream code vendored.
- External tools installed by `machine/install.sh`, not vendored: kiterunner (AGPL-3.0, assetnote), gitleaks (MIT), clairvoyance (Apache-2.0), graphql-cop (MIT). TruffleHog (AGPL-3.0) is a pointer only; live credential verification is never run by default.
- Scopeguard DNS-rebinding guard: concept after nccgroup/singularity (MIT); original implementation.
- BlitzStrike (shinthink/blitzstrike, MIT): installed from the official
  npm package pinned at 2.4.198 by `machine/install.sh`, outside this
  repo; no upstream code vendored. `skills/tools-skills/blitzstrike/`,
  `skills/curated/validation-gate/`, `machine/validation_gate.py` and
  `eval/vuln-safe/` are original writing/code adapting its concepts:
  validation before report, negative control, kill-list, and labelled
  vuln/safe bench pairs. No upstream case text or prompt text copied.
- `skills/curated/hunt-orchestrator/`, `critical-hypothesis-engine/`,
  `peer-review-gate/`, `machine/hunt.py`, `machine/hypothesis.py`,
  `machine/peer_review.py`, `machine/manifest.py`, and the original labs
  under `labs/zk-proof/`, `labs/move-proof/`, and `labs/mobile-proof/`:
  original AGPL-3.0 writing and code for this repo. Echidna, Medusa, and
  crytic-compile are external tools installed locally, not vendored.
- `skills/unboundcompute/`: 30 skills selectively imported from
  UnboundCompute/security-agent-skills, MIT, license included in the
  folder. Skill names carry an `unbound-` prefix in frontmatter to avoid
  collisions, and each imported skill notes its source.
- `skills/anthropic-picks/abusing-shadow-credentials-for-privesc/`,
  `performing-kubernetes-etcd-security-assessment/`, and
  `securing-agentic-ai-tool-invocation/`: delta picks from
  mukul975/Anthropic-Cybersecurity-Skills, Apache-2.0.
- `skills/curated/authorized-credential-exposure/`: original AGPL-3.0 writing.
  No credential dump, stealer log, payload, or wordlist material was
  imported from unlicensed sources.
- `skills/curated/contest-platform-playbook/`,
  `deployment-config-audit/`, `solana-anchor-deep/`,
  `l2-rollup-security/`, `uniswap-v4-hooks/`, `formal-spec-adequacy/`,
  `move-aptos-sui-deep/`, `consensus-crypto-implementation/`, and
  `browser-wallet-extension/`, and `soroban-stylus-fhe/`: original AGPL-3.0 synthesis written for this
  repo after reviewing public platform terms and auditor material.
  AGPL, GPL, and unlicensed sources were used as pointers and
  idea-mining only; no upstream text or code was vendored. Trident,
  Crucible, and similar tools are external, not vendored.

## Loop, gateway, corpus, and scanner additions (2026-12-28)

Four upstreams were reviewed and adapted by concept. No upstream
code, prompt text, playbooks, or dataset rows were vendored.

- scottfalconer/self-learning-skills (MIT, Copyright (c) 2025
  Scott Falconer): Aha Cards, dedupe key,
  proposed/accepted/backported lifecycle, negative knowledge, and
  the auditable backport bundle, adapted in
  `machine/self_learn.py`, `eval/self-learn/`, and
  `skills/curated/self-learning-eval-loop/`. The vendor script,
  popularity scoring, and auto-apply were not taken.
  Source: https://github.com/scottfalconer/self-learning-skills
- DicksonWu654/web3-audit-corpus v1.3.0, reviewed through the
  Bitsec-AI/web3-audit-corpus fork: upstream code MIT (Copyright
  (c) 2026 Dickson Wu), derived metadata and annotations CC BY
  4.0 with attribution "Web3 Audit Corpus, Dickson Wu,
  https://github.com/DicksonWu654/web3-audit-corpus", quoted
  finding titles and text remain the publishers' copyright. The
  dataset is fetched locally by `machine/fetch_bitsec_corpus.py`
  into a gitignored cache with checksum verification against
  `machine/bitsec-manifest.json`; no dataset, titles, or finding
  text are committed here. Neighbour results are shown locally
  with firm, severity, project, and source URL.
- Monesgoda/AgntX-Hunter (MIT, Copyright (c) 2026 mones goda
  mohamed): four patterns adapted as original code and prose, the
  fenced probe gateway with receipts (`machine/probe.py`),
  exact-endpoint scope intersection (`machine/scopeguard.py`),
  two-tier validation labels (`machine/validation_gate.py`), and
  role write asymmetry with hash-bound approval
  (`skills/curated/crew-hunt-orchestration/`,
  `skills/curated/peer-review-gate/`). The framework, agents, and
  playbooks were not taken.
  Source: https://github.com/Monesgoda/AgntX-Hunter
- NVIDIA/SkillSpector v2.14.0 (Apache-2.0): external static
  scanner installed locally by `machine/skill_scan.py` into a
  gitignored cache, never vendored. The reviewed false-positive
  baseline in `machine/skillspector-baseline.yaml` is original
  writing for this repo. Raw scan reports stay in the cache and
  are not committed.
  Source: https://github.com/NVIDIA/SkillSpector
- 0x4m4/hexstrike-ai (MIT, Copyright (c) 2026 Muhammad Osama
  (0x4m4)): compared against `machine/hypothesis.py` and
  `machine/attack-graph.py`, which already rank hypotheses with
  reasons and hold the attack graph. Only the missing deltas were
  adapted as original code in `machine/chain_plan.py`:
  technology fingerprint routing to test classes, chain planning
  with dependency order, compound probability, and critical-path
  time, and offline CVSS 3.1 scoring with structured CVE
  enrichment. A second comparison adapted the catalog, process
  lifecycle, result cache, tool doctor, and evidence card shapes
  as original code in `machine/tool_execution.py`, gated by
  named scope, argv-only plans, a validated sandbox plan, and
  recorded owner approval for intrusive tools. The MCP
  framework, server, arbitrary command endpoint, tool list, and
  attack pattern lists were not taken or installed; no code or
  text was copied.
  Source: https://github.com/0x4m4/hexstrike-ai
- openhackai/OpenHack (AGPL-3.0): compared 2027-01-01.
  Only proof and consent shapes were adapted as original code
  in `machine/proof_harness.py`: dual-run control, fresh
  replay, review merge/drop, two-account authorization pass,
  egress pacing/log, double consent marker, checkpoint limits.
  No code, text, binary, dashboard, or Docker engine was copied
  or installed.
  Source: https://github.com/openhackai/OpenHack
- BaaRai/ARTEX (AGPL-3.0): workflow compared 2027-01-01.
  Only dual-graph, intent-frontier, worker-claim, and coverage
  shapes were adapted as original code in
  `machine/autonomous_graph.py`, with vulnexgg scope, approval,
  lead-only proof, severity-verbatim, and submit-boundary gates.
  No Go runtime, dashboard, database, code, or text was copied
  or installed for this module. Vendored ARTEX skills keep the
  separate attribution above.
  Source: https://github.com/BaaRai/ARTEX
- Web3 drain patterns, compared 2027-01-01 and adapted as
  original code in `machine/drain_web3.py`, no incident PoC,
  property text, checklist text, or fixture code copied:
  SunWeb3Sec/DeFiHackLabs (Apache-2.0 repo) for incident
  taxonomy shape, crytic/properties (AGPL-3.0) and
  a16z/erc4626-tests (AGPL-3.0) for invariant property shape,
  pcaversaccio/reentrancy-attacks (AGPL-3.0) for reentrancy
  variant shape, coinspect/learn-evm-attacks (MIT) for bridge
  and liquidation pattern shape, d-xo/weird-erc20 (no license
  detected, pointer only) for weird-token fixture shape, and
  theredguild/damn-vulnerable-defi (MIT) for access-control
  fixture shape. Only class names, invariant ideas, and check
  shapes were adapted; wording and code here are original.
- CVE intelligence patterns, compared 2026-12-29 and adapted as
  original code in `machine/cve_intel.py`, no code or text copied:
  kijultzy/exploitpulse (MIT) for urgency scoring shape, EPSS
  velocity, and the pre-KEV radar; offseq/threat-finder
  (Apache-2.0) for exposure-aware ranking and ecosystem version
  rules; patchorder (MIT) for inventory identity confidence, the
  local version-range matcher, and transparent priority
  arithmetic; endoflife-date/endoflife.date (MIT) for the public
  end-of-life API. Feed data comes from CISA KEV, FIRST EPSS,
  OSV, and endoflife.date at runtime and is never committed.
  anchore/grype plus syft (Apache-2.0) and
  vulnerability-lookup/vulnerability-lookup (AGPL-3.0) are
  pointers only; no AGPL code or text is used anywhere in this
  repo.
- Swarm scheduler, benchmark denominator, and egress
  containment patterns, compared 2026-12-29 and adapted as
  original code in `machine/swarm_scheduler.py`,
  `machine/benchmark_lab.py`, and `machine/egress_guard.py`,
  no code or text copied: Armur-Ai/Pentest-Swarm-AI
  (AGPL-3.0, pointer only) for stigmergic pheromone lane
  scheduling, honest benchmark denominators, and layered
  egress containment.
- Smart-contract decision-tree routing order, compared
  2026-12-29 and adapted as original code in
  `machine/sc_decision_tree.py` and the routing section of
  `skills/curated/sc-audit-orchestrator/SKILL.md`, no text
  copied: yaklang/hack-skills (MIT), skill
  smart-contract-vulnerabilities, for the surface routing
  order proxy, external call, token/ETH, signature,
  randomness, DeFi, CREATE2.
- Defender shield patterns, compared 2026-12-29 and adapted
  as original code in `machine/defender_shield.py`, no code,
  rules, or IOC data copied: ThreatDefence/
  agentic-attack-detections (MIT) for the defender artifact
  catalog classes, decoy and honeytoken shapes, and the
  detection-rule formats a report can carry.
- Web critical lane patterns, compared 2026-12-29 and adapted
  as original code in `machine/web_critical.py`, no code or
  text copied: swisskyrepo/PayloadsAllTheThings (MIT) for class
  taxonomy and chain shapes, frohoff/ysoserial (MIT) and
  ambionics/phpggc (Apache-2.0) for deserialization sink-first
  thinking, defparam/smuggler (MIT) for desync taxonomy,
  KTH-LangSec/server-side-prototype-pollution (MIT) for merge
  sink plus gadget reachability. ticarpi/jwt_tool (GPL-3.0),
  vladko312/SSTImap (GPL-3.0), and PortSwigger research
  (NOASSERTION) contributed check-order ideas only; no GPL or
  NOASSERTION code or text is used anywhere in this repo.
- AntiFox (AGPL-3.0): idea-level review only. No AntiFox code or
  text is used anywhere in this repo, and nothing here is
  AGPL-licensed. Own-written implementations of three ideas live
  in `machine/evidence.py`: evidence steps auto-linked to their
  request/response packet files with hashes, a kill-chain
  delivery table in the finding summary, and structured
  CVSS/impact/fix enrichment. The dual-graph idea was not taken;
  `machine/attack-graph.py` already covers it.

- 0xSteph/pentest-ai (MIT): proof capsule and machine oracle
  pattern adapted as original code in `machine/proof_capsule.py`.
  The scanner framework was not taken.
  Source: https://github.com/0xSteph/pentest-ai
- BitterSecurity/Decepticon (Apache-2.0): OPPLAN/RoE artifact,
  fresh-context objective dispatch, model-tier routing, and
  attack-defend-verify loop adapted as original code in
  `machine/opplan.py`. C2, lateral movement, and the platform
  stack were not taken.
  Source: https://github.com/BitterSecurity/Decepticon
- 0sec-labs/0security (Apache-2.0, enterprise folder excluded):
  AI agent testing lanes and changed-verdict eval comparison
  adapted as original prose in
  `skills/curated/ai-agent-security-testing/` and original code
  in `machine/opplan.py`. No enterprise content used.
  Source: https://github.com/0sec-labs/0security

- LOLAOFs catalog (lolaofs.htora.dev): public defender catalog
  of agentic offensive frameworks read for pattern ideas only.
  No indicator data copied. Own-written implementations:
  `machine/self_fingerprint.py` (own-traffic artifact check),
  attribution discipline in `machine/opplan.py` and
  `machine/probe.py`, Cairn-style OODA blackboard view in
  `machine/autonomous.py`, and original prose in
  `skills/curated/autocve-source-audit/` and
  `skills/curated/detection-behavior/`.
  Source: https://lolaofs.htora.dev/

- hadriansecurity/openhack (MIT): whitebox state machine and
  coverage-decision pattern adapted as original code in
  `machine/whitebox_run.py` and original prose in
  `skills/curated/whitebox-coverage-run/`.
  Source: https://github.com/hadriansecurity/openhack
- ASCIT31/Dark-Moon (AGPL-3.0): privacy gateway and attack path
  labeling read as ideas only. No code or text taken.
  `machine/privacy_gateway.py` and `machine/attack_path.py` are
  original implementations. Its autonomous exploit chain and
  Docker host privileges were not taken.
  Source: https://github.com/ASCIT31/Dark-Moon
- openhackai/OpenHack (AGPL-3.0): independent reproduction gate
  and source-bound resume read as ideas only. No code or text
  taken. `machine/repro_gate.py` is an original implementation;
  its egress proxy containment was not taken (the swarm egress
  guard covers that seam).
  Source: https://github.com/openhackai/openhack
- s-b-repo/openhack (MIT): signed RoE hash-lock and per-tool-call
  enforcement hook adapted as original code in `machine/opplan.py`
  and `machine/mcp_server.py`. Post-exploit and C2 integrations
  were not taken; the sandbox lane in
  `machine/sandbox_postexploit.py` is detection and hardening
  checks against local fixtures only.
  Source: https://github.com/s-b-repo/openhack

- lufox-digital/security-audit-skill: security-logging reference
  read for the gap it pointed at. Its content is CC-BY-SA-4.0, so
  nothing was copied. `skills/curated/security-logging-audit/` is
  original prose written for this repo.
  Source: https://github.com/lufox-digital/security-audit-skill

- OWASP Web Security Testing Guide (WSTG) v4.2, OWASP
  Foundation, CC-BY-SA-4.0: category codes and test IDs used
  as identifiers in `skills/curated/wstg-mapping/`. No guide
  prose copied; the mapping and citation rules are original.
  Source: https://github.com/OWASP/wstg

- zhinea/tinydroid (AGPL-3.0): lightweight Android runtime
  referenced as a pointer in `skills/curated/mobile-deep-audit/`
  and `labs/mobile-proof/tinydroid_lab.py`. No code or text
  taken; the decision tree and lab script are original.
  Source: https://github.com/zhinea/tinydroid

- CyberStrikeus/CyberStrike (AGPL-3.0): traffic-native live
  session graph, rules-as-data canary verification, and remote
  node pairing read as ideas only. No code or text taken.
  `machine/traffic_native.py` is an original implementation;
  its post-exploitation tooling and Pro-locked agents were not
  taken.
  Source: https://github.com/cyberstrikeus/cyberstrike

- TheManticoreProject/Manticore (MIT): AD and Windows
  protocol surface list (SMB, LDAP, Kerberos, NTLM, name
  resolution) read as ideas only. No code or text taken.
  `machine/ad_protocol_audit.py` and
  `skills/curated/ad-windows-protocol-audit/` are original
  detection-only implementations; its ticket forging,
  roasting, and NTDS extraction tooling was not taken.
  Source: https://github.com/TheManticoreProject/Manticore

- 26zl/cybersec-toolkit (MIT): governed tool execution,
  tool-output injection sanitization, and installer
  doctor/dry-run/rollback/cooldown read as ideas only. No
  code or text taken. `machine/tool_governance.py` is an
  original implementation; its 670-tool root installer,
  Kata VM sandbox, bulk skill import, and C2/phishing
  frameworks were not taken. Bundled CC-BY-SA content in
  that repo was not used.
  Source: https://github.com/26zl/cybersec-toolkit

- ahlashkari/SCsVulLyzer (GPL-3.0): contract feature
  profiling idea (bytecode entropy, opcode frequency,
  keyword counts) read as ideas only, pointer only. No code,
  text, dataset, or model taken. `machine/sc_profiler.py`
  is an original deterministic implementation with no ML
  dependency.
  Source: https://github.com/ahlashkari/SCsVulLyzer

- Javad19/HOGAT-Smart-Contract-Vulnerability-Detection (no
  license file, all rights reserved): heterogeneous graph
  representation idea read as ideas only, pointer only. No
  code or text taken; graph reachability in
  `machine/sc_profiler.py` is original BFS over parsed
  functions.
  Source: https://github.com/Javad19/HOGAT-Smart-Contract-Vulnerability-Detection

- outdef/contract-vulnerability-action (MIT): CI packaging
  idea (Slither, Echidna, Mythril in one workflow with a
  severity gate and SARIF) read as ideas only. No code or
  text taken, and its stale unpinned example was not used;
  `machine/sc_ci.py` renders its own pinned template.
  Source: https://github.com/marketplace/actions/contract-vulnerability-detection

- Bitcoin-fork L1 bounty policy surface shape (node,
  proof-of-work circuits, stateful signatures, wallet, light
  client) read as scope facts only. No target code or text
  taken. `machine/l1_node_audit.py` and
  `skills/curated/l1-node-consensus-audit/` are original
  implementations; upstream implementations they audit
  against keep their own licenses.

- scabench-org/hound (Apache-2.0): knowledge-graph relations
  and persistent hypothesis loop read as ideas only. No code
  or text taken. `machine/auditor_trio.py` graph parsing and
  hypothesis loop are original implementations.
  Source: https://github.com/scabench-org/hound

- Plamen (MIT) and Nemesis (MIT): multi-agent phase discipline
  with verified PoC, and dual-auditor iteration to convergence,
  read as ideas only. No code or text taken; the eight-phase
  PoC gate and the plain-language versus state-inconsistency
  lenses in `machine/auditor_trio.py` are original, with no
  Claude Code or Codex runtime dependency.

- bitsec-ai/bitsec (license unverified, pointer only):
  reliability gating (repeated runs, all Critical/High, no
  partial credit) and anti-cheat fingerprinting read as ideas
  only. No code, text, benchmark case, or subnet component
  taken; `reliability_gate` and `anti_hardcode` in
  `machine/auditor_trio.py` are original implementations. The
  CC BY 4.0 audit corpus attribution stands separately above.
  Source: https://github.com/bitsec-ai/bitsec

- Blood Browser (MIT, context-dot-dev/blood-browser): pointer
  only. No code, binary, or text taken and no browser bundled;
  `machine/priority_updates.py` only emits and validates an
  isolated-container plan for an operator-supplied binary,
  with Chromium remaining the evidence browser.
  Source: https://github.com/context-dot-dev/blood-browser

- Jon-Becker/heimdall-rs (MIT) and palkeo/panoramix (MIT):
  decompiler lane shape read as ideas only. No code, binary, or
  text taken and no Rust toolchain required;
  `machine/decompiler_lane.py` only calls an operator-installed
  heimdall binary when present and otherwise reports NOT RUN,
  with an original pure-Python selector scan as fallback.
  Source: https://github.com/Jon-Becker/heimdall-rs

- Drosera TWAP trap examples, euler-xyz/euler-price-oracle
  (GPL-2.0, pattern only), and Uniswap v3-periphery (GPL-2.0,
  pattern only): multi-block TWAP simulation, oracle adapter
  staleness, and TWAP consult shapes read as ideas only. No
  code or text taken; `machine/oracle_sim.py` is an original
  offline implementation.

- crytic/slither (AGPL-3.0, pattern only): cross-contract call
  graph shape read as an idea only. No code or text taken;
  `machine/cross_protocol.py` trust-edge path modeling is an
  original implementation over hunter-supplied graphs.
- Playwright (Apache-2.0, microsoft/playwright): pattern pointer
  only. No code, text, or browser binary taken or bundled;
  `machine/browser_agent.py` is an original stdlib
  implementation that emits a scaffold the operator runs with
  their own Playwright install.
  Source: https://github.com/microsoft/playwright

- Limbo0x01/osm (MIT): deterministic evidence verification,
  OS-level sandbox scope enforcement, and masked-lesson recall
  read as ideas only. No code, text, playbook, or runtime taken;
  `machine/evidence_verifier.py` is an original stdlib
  implementation and no Go agent is bundled or required.
  Source: https://github.com/Limbo0x01/osm

- JoasASantos/artex-arsenal-kit (MIT): decoy detection,
  fingerprint config audit, intercept approval rules, and
  disabled-by-default MCP preset shapes read as ideas only.
  No code, text, skill, preset, or installer taken, and the
  C2 adapters, redirectors, stealth profiles, and sync
  installer were not adopted; `machine/agent_guard.py` is
  an original stdlib implementation. ARTEX itself is
  AGPL-3.0 and nothing of it is vendored here.
  Source: https://github.com/JoasASantos/artex-arsenal-kit

- aw-junaid/bug-bounty (MIT): broken-link hijacking methodology
  class read as an idea only. No text, payload, or checklist
  taken; `machine/broken_link.py` is an original stdlib
  implementation over offline snapshots and hunter records.
  Source: https://github.com/aw-junaid/bug-bounty

- Workflow and Web2 gap patterns (ARTEX AGPL-3.0, CyberStrike
  AGPL-3.0, BlitzStrike MIT, Schemathesis MIT, OWASP API Security
  guidance): autonomous dispatch, authorization matrix, stateful
  API chaining, taint source-to-sink, sibling-ID, and OOB canary
  shapes read as ideas only. No code, text, payload, or runtime
  taken; `machine/workflow_web2.py` is an original stdlib
  implementation over hunter-supplied records.

- Hunter-supplied reference notes (recon, vulnerability classes,
  Web3; no license stated): prioritization, detection-to-fix
  mapping, and funds-at-risk shapes read as ideas only. No text,
  checklist, payload, or code taken; `machine/recon_delta.py`
  is an original stdlib implementation over hunter records.

- Hunter-supplied toolkit index (no license file; mixed
  third-party markers inside): the gated-check-catalog and
  HAR-extraction shapes read as ideas only. No code, text,
  checklist, payload, or scanner taken, and its challenge and
  filter evasion material was not taken at all;
  `machine/web2_checks.py` is an original stdlib implementation
  over hunter-supplied records.

- Hunter-supplied skill-management notes (no license stated):
  corpus audit, anti-duplicate, strengthen, and skill-writing
  test shapes read as ideas only. No text, checklist, or code
  taken; `machine/skill_governance.py` is an original stdlib
  implementation over hunter-supplied records.

- Owner chain-aggregation rule (no external source): hold a
  found lead, hunt the pairing gap, aggregate impact.
  `machine/chain_aggregation.py` is an original stdlib
  implementation over hunter-supplied records.

- Foundry (foundry-rs/foundry, Apache-2.0 OR MIT): the
  forge binary is an external tool the owner installs; it is
  never vendored here and no Foundry code or text was taken.
  `machine/forge_runner.py` is an original stdlib
  implementation that invokes it argv-only.
  Source: https://github.com/foundry-rs/foundry

- cobusgreyling/loop-engineering (MIT): loop level, readiness
  audit, state-rot, attempt-cap, budget kill-switch, and
  gate-sync shapes read as ideas only. No code or text taken;
  `machine/loop_readiness.py` is an original stdlib
  implementation over hunter-supplied records.
  Source: https://github.com/cobusgreyling/loop-engineering

- BaaRai/ARTEX 0.7.3 (AGPL-3.0): proof-carrying PoC bundle,
  near-miss gap chain, hypothesis tournament, and deferred tool
  schema shapes read as ideas only from the release notes. No code,
  text, payload, or runtime taken; `machine/artex073.py` and
  the gated bundle runner in `machine/bundle_runner.py` are
  original stdlib implementations over hunter-supplied records.
  Source: https://github.com/BaaRai/ARTEX/releases

- Recorded seams (no external source): HAR evidence ingest,
  gated tool execution, dupe corpus fetch, and coverage
  margin shapes are the owner's gap list. No code or text
  taken; `machine/recorded_seams.py` is an original stdlib
  implementation over hunter-supplied records, invoking
  catalog binaries as external subprocesses only.
