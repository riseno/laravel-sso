# Changelog

## 0.1.0

Unreleased, for `laravel-rust` 0.5.0 and laravel-organization 0.5.

The first version: single sign-on that each tenant sets up at runtime, on SQLite, PostgreSQL and MySQL. The [README](README.md) shows each part and [docs/api.md](docs/api.md) lists every item.

- Connections stored in the database, one identity provider each: `Connection::create` validates the settings, `check` tests the identity provider before `activate`, and `update`, `rename`, `disable`, `delete`, `all()` and `active()` run the admin's pages. Secrets are encrypted with `APP_KEY`, never serialized and redacted in `Debug`; an update keeps them when the form leaves them out.
- OpenID Connect (`Oidc`): the authorization code flow with discovery, PKCE (S256), a nonce and a state bound to the browser; the ID token verified against the issuer's JWKS (RS, PS and ES algorithms; `none`, HMAC and `crit` refused), with its issuer, audience, authorized party and times; RFC 9207's `iss`; Basic or form client authentication; groups from a list, an object or a name. Discovery and keys cached for an hour, a refetch on an unknown key at most once a minute.
- A SAML 2.0 service provider (`Saml`) on laravel-rust-saml2-core 0.4.0: an AuthnRequest over HTTP-Redirect, signed with a key the connection makes if asked; the response over HTTP-POST at the callback, verified for its signature, envelope, audience, recipient, times and `InResponseTo`, refusing XML signature wrapping, comments in a NameID or attribute, DOCTYPEs, SHA-1, encrypted assertions and unsolicited responses; each assertion once (`sso_replays`); identity provider metadata from XML or a guarded URL, the application's metadata from `sp_metadata`, and certificate expiry in `check`. 35 xmlsec1-signed attack vectors in `tests/fixtures/saml`.
- `Connection::redirect` and `user` for both protocols, the sign-in kept server-side in `sso_logins`: once, for 10 minutes, at its connection, in the browser that started it, and the page the guest was on, compared as a parsed origin. `SsoUser` is shaped like the framework's social login `User`.
- Every address a tenant types fetched over https from the public internet only, checked again as the host resolves, with no redirects, 10 seconds and 1 MiB at most; `allow_local_idps` for development.
- Linked identities (`sso_identities`): `Identity::link`, `Identity::linked` with the model's own query, `identity.unlink()` and `HasSsoIdentities::sso_identities()`, for any model with any key.
- Commands: `sso:prune`, hourly, and `sso:check`, daily, in every organization or the one `--organization` names.
- Events carrying IDs and codes alone: `ConnectionCreated`, `ConnectionActivated`, `ConnectionDisabled`, `ConnectionUpdated`, `ConnectionDeleted`, `LoginSucceeded` and `LoginFailed`.
- Refusals as `laravel_sso::Error`, each with its status, a short message, a stable `code()` and a developer's `hint()`, rendered as JSON by the provider, the hint while `APP_DEBUG` is on alone.
- The `organization` feature: connections, sign-ins, assertions and links per laravel-organization organization, failing closed outside one and refusing a connection held from another, behind its guard and row-level security (`TABLES`), with a database for each organization (`migrations()`), its exports and purges, and `MemberAuth` after a sign-in.
- Many servers: a sign-in started at one finishes at another, and a callback, a SAML response or an assertion raced on three signs in once, tested on SQLite, PostgreSQL 16 and MySQL 8.4.
