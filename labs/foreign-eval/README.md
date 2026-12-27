# Foreign-eval lab

Original local targets for `machine/foreign_eval.py`. Nothing here
is copied from Juice Shop, crAPI, or DeFiHackLabs; the lab mimics
their bug classes so the checks can be proven on a vulnerable twin
and a safe twin before anyone points them at a real local instance.

## Web2 twin

`server.py` is one stdlib-only app with two modes:

```bash
python3 labs/foreign-eval/server.py --mode vuln --port 3000
python3 labs/foreign-eval/server.py --mode safe --port 3001
python3 machine/foreign_eval.py web2 --base-url http://127.0.0.1:3000
python3 machine/foreign_eval.py web2 --base-url http://127.0.0.1:3001
```

Seed users are `admin@lab.local` / `admin-pass`,
`alice@lab.local` / `alice-pass`, and `bob@lab.local` / `bob-pass`.
Vuln mode plants SQL injection in the login query, IDOR/BOLA on
user and basket reads, reflected XSS in search, `alg=none` JWT
acceptance on the admin route, and mass assignment of `role` and
`balance` at registration. Safe mode fixes all five. The server
binds localhost by default; keep the vuln mode that way.

## Web3 snippets

`web3/` holds four original vuln/safe Solidity pairs, one per
detector class (reentrancy, oracle manipulation, access control,
flash-loan governance), scored exact-match by:

```bash
python3 machine/foreign_eval.py web3-snippets labs/foreign-eval/web3
python3 machine/foreign_eval.py self-test   # both twins + snippets
```

Scores and the foreign-target mapping live in `eval/foreign-web2/`
and `eval/foreign-web3/`.
