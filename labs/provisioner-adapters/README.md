# Provisioner adapters lab

Local proof for `machine/provision_adapters.py`, the adapter library
that sits next to `machine/provision_accounts.py` for signup shapes
the standard provisioner does not cover. That file is untouched.

```bash
python3 labs/provisioner-adapters/run.py
```

The fixture app serves a signup form with invented field names, a
CSRF hidden field, a plan select, and a pre-checked terms box. The
custom-form adapter provisions through an explicit logical-to-field
mapping, matching one field by its label text. A second form sits
behind a CAPTCHA widget: the adapter stops with `manual_captcha` and
the server counts zero submissions. There is no solver here. The
OAuth authorize page is a consent screen: the adapter stops, the
server counts zero approvals, and the state value is redacted from
the report. Approving consent stays the operator's click.

The magic-link flow requests a link, drops the mail into the
account-provisioner IMAP fixture, reads it back over IMAP with the
password from an environment variable, picks the same-host sign-in
link over an off-host footer link, and opens it into a session. A
raw multipart message with a quoted-printable HTML part checks the
parser on its own. Everything binds 127.0.0.1, and the scope gate
refusal is checked at the end.
