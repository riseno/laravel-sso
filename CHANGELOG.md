# Changelog

## 0.2.0

Released on 2026-12-27, for `laravel-rust` 0.7.0 and laravel-organization 0.6.

For `laravel-rust` 0.7.0, skipping 0.6. 0.1.x stays the line for `laravel-rust` 0.5.0. No migrations, and the package's API is unchanged: it built on 0.7.0 as it was.

- Requires `laravel-rust` 0.7.0 and, with the `organization` feature, laravel-organization 0.6.

### Upgrading

Move the application to `laravel-rust` 0.7.0 with its upgrade guide, its 0.6.0 section first, and laravel-organization 0.6, and set `laravel-sso = "0.2"`.

## 0.1.0

Released on 2026-12-25, for `laravel-rust` 0.5.0 and laravel-organization 0.5.3.

The first version: single sign-on that each tenant sets up at runtime, on SQLite, PostgreSQL and MySQL. The [README](README.md) shows each part and [docs/api.md](docs/api.md) lists every item.

- Connections stored in the database, one identity provider each: `Connection::create` validates the settings, `check` tests the identity provider before `activate`, with a warning of what to do soon, and `update`, `rename`, `disable`, `delete`, `all()` and `active()` run the admin's pages. `disable` voids the sign-ins under way. Secrets are encrypted with `APP_KEY`, never serialized and redacted in `Debug`; an update keeps them when the form leaves them out, at the same issuer alone. An update to another identity provider deletes the connection's links to people.
- OpenID Connect (`Oidc`): the authorization code flow with discovery, PKCE (S256), a nonce and a state bound to the browser; the ID token verified against the issuer's JWKS (RS, PS and ES algorithms; `none`, HMAC and `crit` refused), with its issuer, audience, authorized party and times; RFC 9207's `iss`; Basic or form client authentication; groups from a list, an object or a name. Discovery and keys cached for an hour, a refetch on an unknown key at most once a minute.
- A SAML 2.0 service provider (`Saml`) on laravel-rust-saml2-core 0.4.0: an AuthnRequest over HTTP-Redirect, signed with a key the connection makes if asked; the response over HTTP-POST at the callback, verified for its signature, envelope, audience, recipient, times and `InResponseTo`, refusing XML signature wrapping, comments in a NameID or attribute, DOCTYPEs, SHA-1, encrypted assertions and unsolicited responses; each assertion once (`sso_replays`); identity provider metadata from XML or a guarded URL, the application's metadata from `sp_metadata` as `application/samlmetadata+xml`, an ACS on plain http refused off this machine, and certificate expiry in `check`. An email counts as verified with `trust_emails(true)` alone. 35 xmlsec1-signed attack vectors in `tests/fixtures/saml`.
- `Connection::logout_url`: OpenID Connect's RP-initiated logout through the discovery document's end-session endpoint, and back.
- `Connection::redirect` and `user` for both protocols, at an active connection as the database has it, the sign-in kept server-side in `sso_logins`: once, for 10 minutes, at its connection, in the browser that started it, and the page the guest was on, compared as a parsed origin. `with` refuses each protocol's own parameters. `SsoUser` is shaped like the framework's social login `User`.
- Every address a tenant types fetched over https from the public internet only, IPv4 inside IPv6 included, checked again as the host resolves, with no redirects or environment proxy, 10 seconds and 1 MiB at most, and refused without naming where a name points; `allow_local_idps` for development.
- Linked identities (`sso_identities`): `Identity::link`, which moves a link whose model is gone, `Identity::linked` with the model's own query, `Identity::find`, `identity.unlink()`, `connection.identities()` and `HasSsoIdentities::sso_identities()`, for any model with any key.
- Commands: `sso:prune`, hourly, and `sso:check`, daily, in every organization or the one `--organization` names; `sso:check` prints and counts each failure and warning, naming the organization and the connection.
- Events carrying IDs and codes alone: `ConnectionCreated`, `ConnectionActivated`, `ConnectionDisabled`, `ConnectionUpdated`, `ConnectionDeleted`, `LoginSucceeded` and `LoginFailed`.
- Refusals as `laravel_sso::Error`, each with its status, a short message, a stable `code()` and a developer's `hint()` that says what to do next, rendered as JSON by the provider, the hint while `APP_DEBUG` is on alone.
- The `organization` feature: connections, sign-ins, assertions and links per laravel-organization organization, failing closed outside one and refusing a connection held from another, behind its guard and row-level security (`TABLES`), with a database for each organization (`migrations()`), its exports and purges, and `MemberAuth` after a sign-in.
- Each application has its own HTTP client for identity providers, so tests in parallel, each with its own runtime, don't share connections.
- Many servers: a sign-in started at one finishes at another, and a callback, a SAML response or an assertion raced on three signs in once, tested on SQLite, PostgreSQL 16 and MySQL 8.4. Under laravel-organization's `row_level_security()` a claimed sign-in and a replay row stay when the request then fails (`rls::commit_even_on_error()`), so a callback works once whatever the handler does next.
