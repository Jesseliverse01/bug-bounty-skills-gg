---
name: keycloak-hunting
description: Hunt Keycloak identity servers through realms, clients, and flows. Covers OIDC and SAML login, redirect URI and PKCE validation, token exchange and refresh token handling, identity brokering and LDAP federation, the admin REST API and fine-grained admin permissions, account console, themes and custom providers, and realm isolation. Use when scope includes a Keycloak deployment, a realm or client on it, or an application trusting its tokens.
---

# Keycloak hunting

Keycloak is the front door for everything behind it, so the
bugs that pay are the ones that hand you someone else's
identity or a token the relying application trusts too much.
Think in three layers and test each against the others: the
realm (tenant boundary, users, roles, flows), the client
(redirect URIs, grant types, scopes, mappers), and the token
(what claims land in it and who checks them). A flaw in any
layer that the other two fail to catch is the finding.

You need your own realm or a program-provided test realm, two
users, and one client you control. Never test token tricks
against real users' sessions; mint your own tokens and break
those. If scope is only the application behind Keycloak, the
same skill applies from the other side: what does the app
accept that Keycloak never issued.

## Fingerprint and version

- `/realms/<realm>/.well-known/openid-configuration` is
  public by design and lists endpoints, grant types, signing
  algorithms, and enabled features. The master realm answering
  the same way confirms a stock deployment.
- Welcome page, admin console and account console asset
  paths, and error page templates carry version hints.
  Resource paths under `/resources/<version>/` often state it
  outright.
- Response headers, the `AUTH_SESSION_ID` and related
  cookies, and the shape of error JSON separate Keycloak from
  other OIDC providers and Quarkus builds from the old
  WildFly ones.
- Version disclosure alone is noise. It matters as context:
  Keycloak security fixes land in named releases, and triage
  will ask which one you tested.

## Realm and tenant isolation

Realms are tenants. Cross-realm access is the cleanest
critical this product offers:

- A token from realm A accepted by the admin API, account
  API, or a client in realm B. Audience and issuer checks
  are the whole game; test them by replaying your own token
  across realms.
- Admin access scoped to one realm (the `realm-management`
  client roles) reaching users, clients, or keys in another
  realm, or the master realm. Fine-grained admin permissions
  (v2) narrow this further per resource; test whether a
  permission granted for one user or group can be stretched
  to neighbours through id substitution.
- Realm import, partial import, and client registration:
  who can create a realm or register a client, and whether a
  dynamically registered client can claim redirect URIs,
  scopes, or service account roles beyond the registration
  policy.
- User federation and identity provider links created in one
  realm resolving in another.

## OIDC login and token issuance

- Redirect URI validation: exact match is the safe setting.
  Wildcards, open patterns, and post-logout redirect URIs
  that accept attacker URLs turn login into a phishing and
  code-leak primitive. An open redirect alone is usually
  low; a redirect that carries a code or token to an
  attacker origin is account takeover and rates accordingly.
- Authorization code flow: PKCE required or optional, plain
  challenge accepted, code reuse, code lifetime, and whether
  the code binds to the client, redirect URI, and session
  that requested it. Mixing codes between your two clients
  is the test.
- Implicit and hybrid flows still enabled, response types
  the client never needed, and tokens delivered in fragments
  to pages that log URLs.
- Direct access grants (password grant) enabled on a public
  client, device flow user codes that can be brute forced or
  approved for a session the approver did not start, and
  CIBA or PAR endpoints accepting requests they should
  authenticate harder.
- Client authentication: confidential clients accepting no
  secret, secret comparison quirks, JWT client assertions
  with `none` or symmetric keys confusion, mTLS and DPoP
  binding checked at issuance but not at use.
- Scope and audience: requesting scopes the client was never
  granted, optional scopes carrying realm roles, protocol
  mappers writing claims from user attributes an attacker
  controls, and audience mappers that let a token minted for
  a low-value client open a high-value API.

## Tokens, sessions, and refresh

- Refresh token rotation and reuse detection: replaying a
  rotated token should kill the session family. Offline
  tokens that survive password change, user disable, and
  realm key rotation are session persistence bugs.
- Token exchange and impersonation: exchanging your token
  for another user's, a service account exchanging into a
  human, or impersonation available below admin. Subject
  token validation is where these break.
- Signing keys: realm keys exposed through JWKS are public
  by design, so the bug is an application or a Keycloak
  endpoint accepting `none`, an HMAC key built from the
  public key, or a key id that points at an attacker JWKS
  URL. SSRF through `x5u` or `jku` style headers belongs
  here too.
- Session limits, SSO session idle and max lifetimes, and
  logout that clears the browser cookie while the refresh
  token keeps working. Backchannel logout not reaching
  clients is usually configuration; a logout token an
  attacker can forge is not.
- Brute force detection, password policy, and required
  actions (update password, verify email, configure OTP)
  that can be skipped by calling the token endpoint or a
  later flow step directly. Authentication flow executions
  set to alternative where they should be required is a
  configuration finding; a flow step the server forgets to
  enforce is a product finding. Know which one you have.

## SAML, brokering, and federation

- SAML: signature validation on assertion and response,
  audience and recipient checks, NameID format mapping to
  the wrong local user, and XML parser behaviour (XXE,
  entity expansion, signature wrapping) on the ACS endpoint.
- Identity brokering: first broker login flow auto-linking
  an external identity to an existing local account by email
  when the external provider does not verify email. That is
  the standard Keycloak account takeover and it hides in
  flow configuration, so prove it with your own accounts on
  both sides.
- LDAP and Active Directory federation: bind credentials,
  user search filters built from login input, group and role
  mappers granting realm roles from directory attributes an
  attacker can set, and sync that resurrects disabled users.
- Custom providers and SPIs (authenticators, mappers, event
  listeners, themes) are Java code inside the server. A
  custom authenticator that skips a factor, a mapper that
  trusts a request parameter, or a theme template rendering
  user input unescaped in the login or account pages is
  in-scope surface when the program includes the deployment,
  not just stock Keycloak.

## Admin and account surface

- Admin REST API: every realm, user, client, role, group,
  and key endpoint tested with a token that holds one narrow
  `realm-management` role. View-only roles writing, user
  managers assigning realm-admin, client managers reading
  other clients' secrets, and composite roles quietly
  containing more than their name suggests.
- Account console and account REST API: a user editing
  attributes that mappers turn into roles or claims,
  linking and unlinking identity providers, credential
  management (OTP, WebAuthn, recovery codes) without
  re-authentication, and sessions or consents belonging to
  another user by id.
- Themes: FreeMarker templates for login, account, email,
  and admin. Template injection needs a path where user
  input becomes template, not just data; stored XSS through
  realm display names, client names, or user attributes
  rendered in admin console pages is the more common shape,
  and it fires for the most privileged viewer on the system.
- Events, logs, and metrics endpoints answering without the
  management role they assume, and health or metrics ports
  exposed next to the main listener.

## Payable versus noise

Payable shape: cross-realm or cross-tenant access, token
issuance to the wrong subject, broker or SAML account
takeover, refresh token reuse without detection, admin API
authorization gaps, client secret disclosure, and stored XSS
in the admin console.

Noise shape: version disclosure, missing headers on the
login page, open redirect on logout with no token or code
attached, username enumeration where registration already
reveals it, and password policy opinions.

Every report names the Keycloak version, the realm and client
configuration that matters (grant types, redirect URIs, flow
bindings), the exact token or request that crossed the
boundary, and a negative control showing the same request
refused where the check does hold. Severity in the program's
own language, dupe check separate. A known CVE against an
unpatched deployment is usually the operator's upgrade
problem; a fresh flow, mapper, or authorization break in
current code is the finding.
