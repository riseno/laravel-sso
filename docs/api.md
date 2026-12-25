# laravel-sso API reference

Every public item, by type. `M` is any model that implements `HasSsoIdentities`. Async calls return `laravel::Result<..>`; the package's refusals are an [`Error`](#error) inside it. IDs are `laravel::str::Uuid`, instants `laravel::time::Timestamp`, requests `laravel::http::Request`.

## Setup

| Item | What it does |
| --- | --- |
| `SsoServiceProvider::new()` | Registers the `sso_*` migrations, `sso:prune` hourly and `sso:check` daily, and the JSON body of an [`Error`](#error) |
| `.allow_local_idps(bool)` | Lets identity providers be on `localhost`, a private network or plain http, for development; off by default |
| `.callback_path(path)` | The callback's path, `{connection}` its ID: `/sso/{connection}/callback` unless set. It's OpenID Connect's redirect URI and SAML's ACS, on the request's host |
| `migrations()` | The package's migrations, for `DatabasePerOrganization::new().migrations(tenant_migrations()).migrations(laravel_sso::migrations())` with the `organization` feature: each `.migrations(..)` adds to those before |
| `TABLES` | `["sso_connections", "sso_logins", "sso_replays", "sso_identities"]`, for a migration of yours, such as one that runs `laravel_organization::rls::enable` on each |
| `prelude::*` | `Connection`, `Error`, `HasSsoIdentities`, `Identity`, `Oidc`, `Saml`, `SsoServiceProvider`, `SsoUser` |

## `Connection`

One identity provider for one organization, stored in `sso_connections`. Fields: `id: Uuid` (UUIDv7), `organization_id: i64` (`0` without the feature), `name: String`, `status: Status`, `settings: Settings`, `tested_at`, `activated_at: Option<Timestamp>`, `created_at`, `updated_at`. It's `Clone`, `Debug` (secrets redacted) and `PartialEq`, and isn't serialized: a page shows the fields it needs.

| Method | Returns |
| --- | --- |
| `Connection::create(name, settings)` | The connection, a `Draft`, after the settings are validated: `Error::InvalidSettings` or `Error::UnsafeUrl` before anything is saved. A name is 1 to 255 characters. A SAML connection that signs requests makes its key and certificate now. `ConnectionCreated` |
| `Connection::find(id)` | `Option<Connection>` in the current organization, whatever its status: for the admin's pages |
| `Connection::find_or_fail(id)` | `Connection`, or `Error::ConnectionNotFound` (`404`) |
| `Connection::find_active(id)` | `Connection` if it's `Active`, or `Error::ConnectionNotFound`: where the sign-in routes start |
| `Connection::all()` | `Vec<Connection>` in the current organization, the oldest first |
| `Connection::active()` | The active ones, the oldest first: the sign-in page's buttons |
| `driver()` | `Driver` |
| `check()` | `Option<String>`: checks the identity provider can sign people in, and stamps `tested_at`. OpenID Connect: a fresh discovery document that names the issuer exactly, safe endpoints, and a published signing key. SAML: a certificate that hasn't expired. A warning of what to do soon when it passes, as when the last SAML certificate expires within 30 days, with what to do. `Error::CheckFailed { reason }` |
| `activate()` | `Draft` or `Disabled` to `Active`, stamping `activated_at`. `ConnectionActivated` |
| `disable()` | To `Disabled`, deleting its sign-ins under way, so they fail at the callback, once it's activated again too. `ConnectionDisabled` |
| `update(settings)` | New settings, validated as `create`'s, maybe another driver. An empty OpenID Connect secret keeps the stored one at the same issuer, and is `Error::InvalidSettings` at another; a SAML connection keeps its request-signing key and certificate. It keeps the status, sets `tested_at` to `None`, and reads the row back into `self`. It keeps the links to people while the subjects are the same identity provider's, and deletes them with another issuer or entity ID, another driver, or another SAML `subject_attribute`. A sign-in under way at an issuer or entity ID it no longer names fails at the callback. `ConnectionUpdated` |
| `rename(name)` | A new name, 1 to 255 characters. `ConnectionUpdated` |
| `delete(self)` | Deletes it, with its sign-ins under way, its SAML assertions and its links to people, by the tables' foreign keys. `ConnectionDeleted` |
| `redirect(&request)` | [`PendingRedirect`](#pendingredirect); await it for the `Redirect` to the identity provider |
| `user(&request)` | [`SsoUser`](#ssouser): the callback's user, checked against the sign-in this browser started and verified, once. `LoginSucceeded`, or `LoginFailed` with the refusal's code, which is also logged with `tracing::warn!` and its hint, on one line |
| `sp_metadata(&request)` | `Response`: the application's SAML metadata as `application/samlmetadata+xml`, its entity ID, its ACS and the certificate it signs requests with, for the identity provider's admin. `Error::WrongDriver` for OpenID Connect, and `Error::InvalidSettings { field: "acs" }` for an ACS on plain http off this machine (not `localhost` or a loopback address) unless `allow_local_idps`, as the SAML redirect refuses it too |
| `logout_url(&request, back)` | `String`: where to send the browser once the application has signed them out. OpenID Connect: the discovery document's `end_session_endpoint` with `client_id` and `post_logout_redirect_uri`, `back` made absolute on the request's host (RP-Initiated Logout 1.0). `back` itself for an identity provider without one, and for SAML. `Error::Provider` when discovery fails |
| `identities()` | `Vec<Identity>`: its links to people, the oldest first, whoever they're linked to, for the admin's pages |

Each call works in the current organization alone. A connection held from another, or outside any, is `Error::ConnectionNotFound` to `activate`, `disable`, `check`, `update`, `rename`, `delete`, `identities`, `redirect` and `user`. So is one that isn't active, as the database has it, to `redirect` and `user`, however it was read.

### `Settings`, `Driver` and `Status`

| Type | Values |
| --- | --- |
| `Settings` | `Oidc(Oidc)` or `Saml(Saml)`, `#[non_exhaustive]`; `From<Oidc>` and `From<Saml>`, so `create` and `update` take either; `driver()` |
| `Driver` | `Oidc` or `Saml`; serialized and displayed as `oidc` and `saml` |
| `Status` | `Draft`, `Active` or `Disabled`; serialized as `draft`, `active` and `disabled` |

### `PendingRedirect`

| Method | What it does |
| --- | --- |
| `.with([(name, value), ..])` | Adds parameters to the identity provider's sign-in URL, such as `login_hint`, `prompt` or `domain_hint`. It panics on a name the connection's flow sets: OpenID Connect's `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `nonce`, `code_challenge` and `code_challenge_method`, or SAML's `SAMLRequest`, `RelayState`, `SigAlg` and `Signature`. A SAML redirect has them after its signature, which doesn't cover them |
| `.await` | `Redirect` to the identity provider, with the `laravel_sso` cookie. OpenID Connect: the authorization code flow with PKCE (S256), a nonce and the state. SAML: an AuthnRequest over HTTP-Redirect, signed with RSA-SHA256 when `sign_requests`, with an `unspecified` NameIDPolicy and no RequestedAuthnContext, the state as its `RelayState`. An Inertia visit gets a `409` with `X-Inertia-Location` |

The sign-in, its state's SHA-256 as the key, is kept in `sso_logins` for 10 minutes with the page the guest was on, if it's on this site.

## `Oidc`

An OpenID Connect identity provider. Its endpoints and keys come from `{issuer}/.well-known/openid-configuration`, cached for an hour and shared by every connection to the same issuer. Fields: `issuer`, `client_id`, `scopes: Vec<String>`, `groups_claim` (`groups` by default), `client_auth: ClientAuth`; the client secret is private, stored encrypted in `secrets`, never serialized, `[redacted]` in `Debug`.

| Method | Sets |
| --- | --- |
| `Oidc::new(issuer, client_id, client_secret)` | The issuer exactly as its discovery document and ID tokens name it, and the client registered there |
| `.scopes([..])` | Scopes asked for beside `openid`, `email` and `profile`, each one word |
| `.groups_claim(claim)` | The ID token's claim with the user's groups: a list of names, an object whose keys are the names (ZITADEL's roles) or one name |
| `.client_auth(ClientAuth)` | `ClientSecretBasic` (the default), the ID and secret form-encoded in an `Authorization: Basic` header (RFC 6749 2.3.1), or `ClientSecretPost`, in the form |

`create` refuses an issuer that isn't https, has a user name or password, or is an IP address off the public internet (`UnsafeUrl`), one with a query or fragment, a client ID that's empty or over 255 characters, an empty secret, a scope with a space, and an empty groups claim (`InvalidSettings`). A host name is checked as it resolves, at each fetch, as names move: `https://localhost/realms/acme` saves, and `check()` fails on it (`CheckFailed`, "localhost isn't a name on the public internet"). The discovery document's endpoints, `end_session_endpoint` among them, are checked the same way.

## `Saml`

A SAML 2.0 identity provider, with the application as its service provider. Fields: `entity_id`, `sso_url` (its HTTP-Redirect `SingleSignOnService`), `certificates: Vec<String>` (PEM or base64), `sp_entity_id: Option<String>`, `sign_requests: bool`, `sp_certificate: Option<String>` (PEM, made on save), `subject_attribute`, `email_attribute`, `name_attribute`, `groups_attribute: Option<String>`, and `trust_emails: bool`. The request-signing key is private, stored encrypted in `secrets`, never serialized, `[redacted]` in `Debug`.

| Method | Returns or sets |
| --- | --- |
| `Saml::new(entity_id, sso_url, certificate)` | The identity provider by its entity ID, its sign-in URL and the certificate it signs with |
| `Saml::from_metadata_xml(xml)` | `Result<Saml, Error>`: the entity ID, the HTTP-Redirect sign-in URL, every signing certificate, and `sign_requests` from `WantAuthnRequestsSigned`. A DOCTYPE or a misplaced comment refuses it; so does a document with no HTTP-Redirect sign-in URL or no signing certificate (`InvalidSettings`) |
| `Saml::from_metadata_url(url)` | The same, fetched now through the package's guard: https on the public internet, no redirects or environment proxy, 10 seconds and 1 MiB at most |
| `.certificate(pem)` | Another certificate it signs with, as while it rolls one over |
| `.sp_entity_id(id)` | The application's entity ID, in place of `{origin}/sso/{connection}/metadata`: one registered at the identity provider already |
| `.sign_requests(bool)` | Signs AuthnRequests with an RSA-2048 key and a 10-year self-signed certificate the connection makes when it's saved |
| `.subject_attribute(name)` | The attribute that names the user, in place of the NameID; a sign-in without it is `MissingClaim` |
| `.email_attribute(name)` | The attribute with the email; a sign-in without it is `MissingClaim` |
| `.name_attribute(name)` | The attribute with the full name |
| `.groups_attribute(name)` | The attribute that lists the groups |
| `.trust_emails(bool)` | Counts its emails as verified, for an identity provider where people can't set their own address; `SsoUser::verified_email()` is `None` without it, as SAML can't say an address was checked |

Without an attribute named, the email comes from `email`, `mail`, `emailaddress`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` or `urn:oid:0.9.2342.19200300.100.1.3`, or an `emailAddress` NameID; the name from `displayName`, `name`, `fullName`, `cn` or `http://schemas.microsoft.com/identity/claims/displayname`; and the groups from `groups`, `http://schemas.xmlsoap.org/claims/Group` or Entra ID's `.../claims/groups` and `.../claims/role`. Names match `Name` or `FriendlyName` in any case. A transient NameID is `MissingClaim`, and a subject over 255 characters `InvalidResponse`.

A response must have exactly one assertion, signed or inside a signed response, by one of `certificates`, with SHA-256 or stronger, for the application's entity ID and ACS, from `entity_id`, in reply to the sign-in's AuthnRequest, within its times, with a status of success. An encrypted assertion or NameID is `InvalidResponse`, and the identity provider's own failure status `Provider`. Each assertion works once per connection, kept in `sso_replays` until its `NotOnOrAfter`.

## `SsoUser`

Who the identity provider signed in, shaped like the framework's social login `User`. `Clone` and `Debug`, `#[non_exhaustive]`.

| Field or method | What it is |
| --- | --- |
| `connection_id: Uuid`, `organization_id: i64`, `driver: Driver` | Where they signed in |
| `id: String` | Their subject: OpenID Connect's `sub`, or the SAML subject, 1 to 255 characters |
| `name: Option<String>` | Their full name, if sent |
| `email: Option<laravel::auth::social::Email>` | `{ address, verified }`: OpenID Connect's `email_verified` (`true` or `"true"`), or for SAML the connection's `trust_emails` |
| `groups: Vec<String>` | From the groups claim or attribute |
| `raw: serde_json::Value` | The ID token's claims, or `{"name_id", "name_id_format", "session_index", "attributes"}` for SAML |
| `token: Option<laravel::auth::social::Token>` | OpenID Connect's access token, refresh token, expiry and scopes; `None` for SAML |
| `intended_url: Option<String>` | The page on this site they were on before being sent to sign in |
| `verified_email()` | `Option<&str>`: the email if verified |
| `redirect_intended(fallback)` | `Redirect` to `intended_url`, or to `fallback` |

## `Identity` and `HasSsoIdentities`

A link in `sso_identities` from a connection's subject to one of the application's models, by its morph name and its key as text. Fields: `id: u64`, `organization_id`, `connection_id`, `subject`, `user_type` (the morph name), `user_id` (the key as text), `email` and `claims: Option<Value>` (from the last sign-in), `last_login_at`, `created_at`, `updated_at`.

| Item | Returns |
| --- | --- |
| `impl HasSsoIdentities for M {}` | Makes any `#[model]` linkable, with an `i64`, `u64`, `Uuid` or `String` key |
| `Identity::linked(&user, query)` | `Option<M>`: the model the user is linked to, read with `query`, `M::scoped()` for a `#[belongs_to_organization]` model or `M::query()` for another. It stamps `last_login_at`, `email` and `claims`. `None` when they aren't linked, or are linked to another kind of model, or to one that's gone or out of the query's reach. Only the model whose key is exactly `user_id` |
| `Identity::link(&user, &model)` | `Identity`: the link, made once on any server. Linking them to the same model again does nothing. A link to a model of the same kind that's gone, whose row is deleted, moves to `model`; one to another model that's there, out of `linked`'s query's reach or not, or to another kind of model, is `Error::IdentityTaken` (`409`); a user of another organization's connection is `Error::ConnectionNotFound` |
| `Identity::find(id)` | `Option<Identity>`: the link with this ID in the current organization |
| `identity.unlink()` | Deletes the link: their next sign-in finds no one |
| `model.sso_identities()` | `Vec<Identity>`: its links in the current organization, the oldest first |

## Events

In `laravel_sso::events`. Each is `Event + Queueable`, runs its listeners as it's dispatched (`#[event(at_dispatch)]`), so a queued listener with laravel-organization's `InOrganization` runs in the connection's organization, and carries IDs and codes only.

| Event | Fields | When |
| --- | --- | --- |
| `ConnectionCreated` | `organization_id`, `connection_id` | `create` |
| `ConnectionActivated` | `organization_id`, `connection_id` | `activate` |
| `ConnectionDisabled` | `organization_id`, `connection_id` | `disable` |
| `ConnectionUpdated` | `organization_id`, `connection_id` | `update` and `rename` |
| `ConnectionDeleted` | `organization_id`, `connection_id` | `delete` |
| `LoginSucceeded` | `organization_id`, `connection_id`, `driver`, `subject` | `user` signed someone in, before the application does |
| `LoginFailed` | `organization_id`, `connection_id`, `code` | `user` refused; a listener's failure is logged and doesn't mask the refusal |

## Commands

| Command | Schedule | What it does |
| --- | --- | --- |
| `sso:prune` | Hourly | Deletes the sign-ins past their 10 minutes and the assertions past their `NotOnOrAfter`, and prints `Sign-ins pruned: n. Assertions pruned: m.` |
| `sso:check [--connection <id>]` | Daily | Runs `Connection::check` on each active connection, or on the one named, whatever its status. Each failure and each warning goes to stderr, as `acme: Okta (01a2..): <reason>` (the organization's slug with the feature, the name and the ID), and to `tracing::warn!`, then `Connections checked: n. Failed: f. Warnings: w.`; any failure exits non-zero, for `ScheduledTaskFailed`, and a warning alone doesn't |

With the `organization` feature, both run in each organization through `Organization::execute`, in its own database when it has one, or in the one `--organization <slug>` names. Neither uses `on_one_runner`, which needs a shared cache store with locks: both are safe to run on every server.

## Error

`laravel_sso::Error`, `#[non_exhaustive]`, `Clone + PartialEq`. `Display` is a short message. A sign-in's refusal, which a visitor may see, never says which check failed. The admin's calls' errors say what to fix: `InvalidSettings` and `CheckFailed` carry their reason, the identity provider's answer among it (its status and OAuth `error`, never a secret), with `APP_DEBUG` off too, and `UnsafeUrl` says what an address needs: "Use the identity provider's https address on the public internet, without a user name or password."

| Variant | Status | Code | When |
| --- | --- | --- | --- |
| `ConnectionNotFound { connection }` | 404 | `sso.connection_not_found` | Not in the current organization, or not active to `find_active`, `redirect` and `user` |
| `WrongDriver { connection, driver }` | 404 | `sso.wrong_driver` | `sp_metadata` of an OpenID Connect connection |
| `InvalidSettings { field, reason }` | 422 | `sso.invalid_settings` | Settings or a name that can't be saved, or metadata that can't be read |
| `UnsafeUrl { url, reason }` | 422 | `sso.unsafe_url` | An address the package won't fetch |
| `CheckFailed { connection, reason }` | 422 | `sso.check_failed` | `check` found the identity provider unusable |
| `Denied { connection }` | 403 | `sso.denied` | The user cancelled at the identity provider |
| `InvalidState { connection, reason }` | 403 | `sso.invalid_state` | A callback this browser's sign-in at this connection didn't start in the last 10 minutes, one finished already, or one whose issuer or entity ID changed since |
| `Provider { connection, reason }` | 502 | `sso.provider` | The identity provider couldn't be reached, or answered with an error |
| `InvalidToken { connection, reason }` | 403 | `sso.invalid_token` | An ID token or callback that fails verification |
| `InvalidResponse { connection, reason }` | 403 | `sso.invalid_response` | A SAML response that fails verification |
| `Replayed { connection }` | 403 | `sso.replayed` | A SAML assertion used before |
| `MissingClaim { connection, claim }` | 403 | `sso.missing_claim` | No usable subject, or no required attribute |
| `IdentityTaken { connection, subject }` | 409 | `sso.identity_taken` | `link` of a subject linked to another model |

| Method | Returns |
| --- | --- |
| `Error::from_laravel(&error)` | `Option<&Error>` inside a `laravel::Error` |
| `code()` | `&'static str`, stable |
| `hint()` | `String`: which check failed and what to do next, for logs; in the JSON body as `"hint"` only while `APP_DEBUG` is on, and never on a page |

A JSON request gets `{"message", "code"}`, and `"hint"` in debug mode.

## The browser cookie

`laravel_sso` binds a sign-in to the browser that started it: 43 random characters, kept as a SHA-256, `HttpOnly`, for 10 minutes, and kept across sign-ins so two tabs both finish. Over https it's `SameSite=None; Secure`, so a SAML response the identity provider posts across sites carries it; over http, `SameSite=Lax`.

## Tables

Every table has `organization_id` (`0` without the feature). On MySQL the collation is `utf8mb4_0900_bin`, and on MariaDB `utf8mb4_nopad_bin`, so text compares exactly.

| Table | Columns |
| --- | --- |
| `sso_connections` | `id` (UUID), `organization_id`, `name`, `driver`, `status`, `config` (JSON: the settings that aren't secret), `secrets` (encrypted with `APP_KEY`), `tested_at`, `activated_at`, timestamps; index (`organization_id`, `status`) |
| `sso_logins` | `id` (the state's SHA-256), `organization_id`, `connection_id` (cascading), `browser` (the cookie's SHA-256), `payload` (encrypted: the nonce or AuthnRequest ID, the PKCE verifier, the callback URL and the issuer), `intended_url`, `expires_at`, `created_at` |
| `sso_replays` | `id` (the SHA-256 of the connection and assertion IDs), `organization_id`, `connection_id` (cascading), `expires_at`, `created_at` |
| `sso_identities` | `id`, `organization_id`, `connection_id` (cascading), `subject`, `user_type`, `user_id`, `email`, `claims` (JSON), `last_login_at`, timestamps; unique (`connection_id`, `subject`), index (`user_type`, `user_id`) |

## Features

- `default = []`: every connection is organization `0`.
- `organization`: laravel-organization 0.5.3 or newer. Every call needs a current organization (`NoCurrentOrganization` otherwise), every row is `#[belongs_to_organization]`, its export and purge take the package's rows (not `secrets` or `payload`), and `migrations()` serves `DatabasePerOrganization`. With `row_level_security()`, enable it on `TABLES`; a claimed sign-in and a replay row stay when the request then fails (`rls::commit_even_on_error()`).

## Testing the crate

```sh
cargo test --all-features --features laravel/database-sqlite          # everything on SQLite, inside an organization
cargo test --features laravel/database-sqlite                         # without the feature
```

On PostgreSQL 16 and MySQL 8.4, each test makes a database of its own on the server `TEST_DATABASE_URL` names. The PostgreSQL role must be able to create databases, and be neither a superuser nor `BYPASSRLS`, as an application's is, so row-level security holds it:

```sh
docker run -d --name sso-pg -e POSTGRES_PASSWORD=password -p 5432:5432 postgres:16
docker exec sso-pg psql -U postgres -c "CREATE ROLE sso LOGIN PASSWORD 'password' CREATEDB" -c "CREATE DATABASE sso OWNER sso"
TEST_DATABASE_URL=postgres://sso:password@127.0.0.1:5432/sso cargo test --all-features --features laravel/database-postgres --lib --tests

docker run -d --name sso-mysql -e MYSQL_ROOT_PASSWORD=password -e MYSQL_DATABASE=sso -p 3306:3306 mysql:8.4
TEST_DATABASE_URL=mysql://root:password@127.0.0.1:3306/sso cargo test --all-features --features laravel/database-mysql --lib --tests
```

Every instance's clock is pinned at Monday 4 January 2027, 09:00 UTC. The identity providers are fakes in `tests/common`: an OpenID provider on the HTTP client's fake, and a SAML one signing with an rcgen key. The SAML attack vectors in `tests/fixtures/saml`, made with `xmlsec1` by `make.py`, run as unit tests in `src/saml/response.rs`.
