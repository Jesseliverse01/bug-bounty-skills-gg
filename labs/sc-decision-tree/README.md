# sc-decision-tree lab

Fixtures for `machine/sc_decision_tree.py`.

`Vault.sol` lights all seven surfaces in routing order: proxy,
external call, token/ETH, signature, randomness, DeFi, CREATE2.
The scan emits 26 mandatory checks, every one NOT RUN until
`apply_results` resolves it with pass, fail, or a written
not-applicable reason.

`Counter.sol` lights none. The verdict is no-surface-detected,
which the module states plainly is not proof of absence:
inheritance, libraries, and assembly hide surface from a
pattern scan.

```bash
python3 machine/sc_decision_tree.py auto labs/sc-decision-tree
python3 machine/sc_decision_tree.py self-test
```
