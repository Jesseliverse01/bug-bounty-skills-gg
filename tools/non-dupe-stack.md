# Non-dupe hunter stack (2026-12-25)

The formula that keeps findings from dying as duplicates: hidden
surface, plus a specific workflow, plus 2 accounts or roles, plus
weird transaction state, plus chaining. That combination is where
non-dupe Critical and High bugs live.

Installed: jsluice, sourcemapper, waybackurls (~/go/bin); trufflehog
3.90.6, gitleaks 8.28.0 (/usr/local/bin); slither 0.11.6,
clairvoyance, linkfinder (venv-tools); foundry (forge/anvil/cast) in
~/.foundry/bin; subfinder/httpx/gau/arjun/ffuf/amass.

Hidden-surface signals: /api/v1 alive while the UI uses v2;
admin/merchant/affiliate/support/internal; staging tied to prod
data; mobile API; export/import/webhook/callback/debug endpoints.

Non-generic workflows to test: refund, payout, invite, approval,
export, webhook, role-change.

Skip as dupe-prone or covered: echidna/medusa (foundry covers),
Burp extensions Autorize/authMatrix/turbo-intruder/smuggler, aderyn
(slither covers), gitrob (trufflehog+gitleaks).
