# laravel-sso

Single sign-on for [Laravel Rust](https://github.com/laravel/rust-framework), set up by each tenant at runtime: an organization's admin adds their identity provider, the package checks it, and their people sign in through it. OpenID Connect with discovery, ID tokens verified against the issuer's signing keys, a nonce, PKCE and a state bound to the browser, and a SAML 2.0 service provider with signed assertions, replay protection and metadata both ways, for Okta, Entra ID, Google Workspace, ADFS, Keycloak, ZITADEL, Auth0 or any other provider. With the `organization` feature, each laravel-organization organization has connections of its own.

## At a glance

```rust,no_run
# use laravel::prelude::*;
# use laravel::str::Uuid;
# use laravel_sso::prelude::*;
# #[laravel::model::model] pub struct Member { pub id: i64 }
# impl HasSsoIdentities for Member {}
# async fn example(providers: &mut laravel::foundation::Providers, secret: String, metadata: String) -> laravel::Result<()> {
// Setup: src/app.rs
providers.add(SsoServiceProvider::new());           // the sso_* tables, sso:prune and sso:check, JSON errors

// An organization's admin adds their identity provider at runtime: OpenID Connect or SAML
let mut okta = Connection::create("Okta", Oidc::new("https://acme.okta.com", "0oa1b2c3d4", secret)).await?;
let entra = Connection::create("Entra ID", Saml::from_metadata_xml(&metadata)?).await?;
okta.check().await?;                                // discovery and signing keys, fetched now
okta.activate().await?;                             // a draft until then
# Ok(()) }

// GET /sso/{connection}/redirect: off to the identity provider
async fn redirect(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    Connection::find_active(id).await?.redirect(&request).await
}

// GET (OpenID Connect) or POST (SAML) /sso/{connection}/callback: back, verified
async fn callback(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    let user = Connection::find_active(id).await?.user(&request).await?;
    let member = Identity::linked(&user, Member::query()).await?; // who they are here, once linked
    Ok(user.redirect_intended("/dashboard"))
}
```

Every type, method, event, command, error and table is in the [reference](docs/api.md).

## Contents

- [Install](#install)
- [Add an OpenID Connect connection](#add-an-openid-connect-connection)
- [Add a SAML connection](#add-a-saml-connection)
- [Sign people in](#sign-people-in)
- [Link people](#link-people)
- [Change or delete a connection](#change-or-delete-a-connection)
- [What's checked](#whats-checked)
- [Events](#events)
- [Commands](#commands)
- [When a call is refused](#when-a-call-is-refused)
- [Organizations](#organizations)
- [Many servers](#many-servers)
- [Identity providers in development](#identity-providers-in-development)
- [Not supported yet](#not-supported-yet)
- [Testing the crate](#testing-the-crate)

## Install

```toml
[dependencies]
laravel-sso = { git = "https://github.com/riseno/laravel-sso" }
# laravel-sso = { git = "https://github.com/riseno/laravel-sso", features = ["organization"] }   # laravel-organization 0.5
```

laravel-sso is for laravel-rust 0.5.0 and, with the feature, laravel-organization 0.5. It needs Rust 1.99 or newer. Nothing is on crates.io yet.

```rust,no_run
# use laravel::Application;
// src/app.rs
Application::configure().with_providers(|providers| {
    providers.add(laravel_sso::SsoServiceProvider::new());
});
```

Then `cargo run -- migrate`: the package keeps four tables, `sso_connections`, `sso_logins`, `sso_replays` and `sso_identities`, on SQLite, PostgreSQL or MySQL.

## Add an OpenID Connect connection

A connection is one identity provider for one organization. Register the application at the identity provider with the redirect URI `https://{your host}/sso/{connection}/callback`, then save what it gives you:

```rust,no_run
# use laravel_sso::prelude::*;
# use laravel_sso::ClientAuth;
# async fn example(client_secret: String) -> laravel::Result<()> {
let mut connection = Connection::create(
    "Entra ID",
    Oidc::new("https://login.microsoftonline.com/{tenant}/v2.0", "app-id", client_secret)
        .scopes(["offline_access"])                 // beside openid, email and profile
        .groups_claim("groups")                     // where the user's groups are
        .client_auth(ClientAuth::ClientSecretPost), // Basic by default
)
.await?;
connection.check().await?;                          // Error::CheckFailed says what's wrong
connection.activate().await?;                       // a draft until then
# Ok(()) }
```

The client secret is encrypted with the application's key, and never serialized or in `Debug` output. The issuer must be the one the provider's discovery document names, exactly.

## Add a SAML connection

The application is the service provider. Read the identity provider's metadata, from its XML or its URL, or give its entity ID, sign-in URL and certificate with `Saml::new`:

```rust,no_run
# use laravel_sso::prelude::*;
# async fn example() -> laravel::Result<()> {
let saml = Saml::from_metadata_url(
    "https://login.microsoftonline.com/{tenant}/federationmetadata/2007-06/federationmetadata.xml?appid={app}",
)
.await?                                             // fetched as every tenant-typed address is
.subject_attribute("http://schemas.microsoft.com/identity/claims/objectidentifier")
.groups_attribute("http://schemas.microsoft.com/ws/2008/06/identity/claims/groups")
.sign_requests(true);                               // a key and certificate, made as it's saved
let mut connection = Connection::create("Entra ID", saml).await?;
connection.check().await?;                          // a certificate that hasn't expired
connection.activate().await?;
# Ok(()) }
```

The identity provider needs the application's side: its entity ID, `https://{your host}/sso/{connection}/metadata` unless `.sp_entity_id(..)` names one, its ACS, which is the callback, and the certificate it signs requests with. Serve them as metadata for its admin to import, as `application/samlmetadata+xml`:

```rust,no_run
# use laravel::prelude::*;
# use laravel::str::Uuid;
# use laravel_sso::Connection;
// GET /sso/{connection}/metadata
async fn metadata(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Response> {
    Connection::find_or_fail(id).await?.sp_metadata(&request)
}
```

The identity provider posts the assertion to the ACS, so the metadata and the sign-in refuse an ACS on plain http, unless it's on this machine, as `localhost` is, or `allow_local_idps` is on (`InvalidSettings`): serve the application over https, or `trust_proxies` the proxy that ends TLS.

The identity provider posts its answer to the callback from its own site, with no CSRF token, so take the callback's path out of the framework's CSRF check, and route the POST:

```rust,no_run
# use laravel::Application;
# use laravel::http::middleware::PreventRequestForgery;
// src/app.rs
Application::configure().with_middleware(|middleware, _| {
    middleware.replace(PreventRequestForgery::new().except(["sso/*/callback"]));
});
```

- **The subject** is the attribute `subject_attribute` names, or else the NameID. A transient NameID changes at every sign-in, so it signs no one in (`MissingClaim`): have the identity provider send a persistent one, or name an attribute that stays the same.
- **The email, name and groups** come from the attributes `email_attribute`, `name_attribute` and `groups_attribute` name, or else from those identity providers usually send, such as `email`, `mail` and `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, matched by `Name` or `FriendlyName` in any case. An `emailAddress` NameID is the email too. A named subject or email attribute is required.
- **The email counts as verified** only with `.trust_emails(true)`, for an identity provider where people can't set their own address, as in a company directory. SAML can't say an address was checked, and one that lets people sign up, such as Keycloak or Auth0, asserts whatever they typed, so otherwise `verified_email()` is `None` and the address is in `user.email` alone.
- `user.raw` has the NameID, its format, the session index and every attribute; `user.token` is `None`.
- **Certificates roll over** with `.certificate(..)` beside the first, which `Connection::update` saves.

## Sign people in

`redirect` sends the browser to the identity provider, and `user` takes it back, refusing anything it can't verify. Each sign-in works once, for 10 minutes, at its connection, in the browser that started it.

```rust,no_run
# use laravel::prelude::*;
# use laravel::str::Uuid;
# use laravel_sso::Connection;
use laravel::http::middleware::Throttle;

pub fn routes(route: &mut Router) {
    // Each redirect keeps a sign-in for 10 minutes, so a guest's are throttled...
    route.get("/sso/{connection}/redirect", redirect).middleware(Throttle::per_minute(30));
    route.get("/sso/{connection}/callback", callback);   // OpenID Connect
    route.post("/sso/{connection}/callback", callback);  // SAML's ACS
}

async fn redirect(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    let connection = Connection::find_active(id).await?;    // a draft or disabled one is a 404
    connection.redirect(&request).with([("login_hint", "dana@acme.com")]).await
}

async fn callback(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    let user = Connection::find_active(id).await?.user(&request).await?;
    // user.id, user.verified_email(), user.groups: sign them in your way
    Ok(user.redirect_intended("/dashboard"))
}
```

- `SsoUser` has the subject `id`, `name`, `email`, `verified_email()`, `groups`, OpenID Connect's `token`, everything the identity provider said in `raw`, and the page the guest was on, if it's on this site, for `redirect_intended`.
- Find your user by `connection_id` and `id`, never by email alone, as [Link people](#link-people) does.
- The callback path is `/sso/{connection}/callback` unless `SsoServiceProvider::new().callback_path(..)` sets another. Its URL is on the host the sign-in started at.
- An Inertia visit gets a `409` with `X-Inertia-Location`, so the browser leaves the single-page app.

Signing someone out of the application leaves them signed in at the identity provider, which would sign them in again without asking. `logout_url` sends them through its end-session endpoint (OpenID Connect's RP-initiated logout), and back to the path you give, which you register at the identity provider as a post-logout redirect URI:

```rust,no_run
# use laravel::prelude::*;
# use laravel_sso::Connection;
# async fn logout(connection: Connection, request: Request) -> laravel::Result<Redirect> {
// POST /logout, once you've signed them out of the application
Ok(Redirect::to(connection.logout_url(&request, "/login").await?))
# }
```

An identity provider without one, as SAML's are here, gives the path back at once. An Inertia app answers with `inertia::location(url)`, as the URL is another site's.

## Link people

`user.id` is who signed in at that connection, which stays the same when their email changes. Link it to your own model, of any kind and with any key, and find the model again at the next sign-in:

```rust,no_run
# use laravel::model::model;
# use laravel_sso::prelude::*;
#[model]
pub struct Member {
    pub id: i64,
    pub email: String,
}

impl HasSsoIdentities for Member {}

# async fn find_or_create(user: &SsoUser) -> laravel::Result<Member> { todo!() }
# async fn example(user: SsoUser) -> laravel::Result<()> {
let member = match Identity::linked(&user, Member::query()).await? {
    Some(member) => member,                         // the link has this sign-in's time, email and claims
    None => {
        let member = find_or_create(&user).await?;  // just in time, by your own rules
        Identity::link(&user, &member).await?;      // Error::IdentityTaken if they're someone else's
        member
    }
};
// Sign the member in your way, such as laravel-organization's `auth.login(&member)`
# Ok(()) }
```

- `linked` reads the model with the query it's given: `Member::scoped()` for a laravel-organization `#[belongs_to_organization]` model, `User::query()` for one that isn't. A link to a model out of the query's reach, such as a suspended member's, finds no one, and linking that person to another model is `IdentityTaken`.
- **A model deleted since** finds no one too, but its link doesn't hold the person: `link` moves it to the model you make for them, as someone who left and comes back is a new member.
- Find a member by email only by `verified_email()`, and only in the organization's own domains: another organization's admin could send any address.
- `member.sso_identities()` lists a model's links, with the email and claims of each one's last sign-in, for an account page, and `identity.unlink()` removes one. For the admin's pages, `connection.identities()` lists a connection's links whoever they're to, and `Identity::find(id)` finds one.

## Change or delete a connection

```rust,no_run
# use laravel_sso::prelude::*;
# async fn example(mut connection: Connection) -> laravel::Result<()> {
connection.update(Oidc::new("https://acme.okta.com/oauth2/default", "0oa1b2c3d4", "")).await?;
connection.check().await?;                          // untested again after an update
connection.rename("Okta (EU)").await?;
connection.disable().await?;                        // no one signs in with it until it's activated, and its sign-ins under way are void
let buttons = Connection::active().await?;          // the sign-in page's; Connection::all() for the admin's
connection.delete().await?;                         // with its sign-ins under way and its links to people
# Ok(()) }
```

- **An edit form doesn't show what's secret,** so `update` keeps the stored client secret when the new one is empty, at the same issuer: another issuer needs it again (`InvalidSettings`), as the next sign-in would send it there. A SAML connection keeps its request-signing key and certificate, which the identity provider has.
- **A sign-in under way** at an issuer or entity ID the connection no longer names fails at its callback, as does one at a connection disabled since, however the application read the connection, and once it's active again too.
- **Links to people stay** while the subjects are the same identity provider's: a new client, certificate or attribute for their names keeps them. Another issuer or entity ID, another protocol, or a SAML subject read from another attribute deletes them, since `dana` there needn't be `dana` here, and people link again as they sign in.

## What's checked

- The callback's state, OpenID Connect's `state` or SAML's `RelayState`, works once, for 10 minutes, at its connection, in the browser that started it (a cookie of its own), so a link made in another browser can't sign someone in.
- Only a connection that's active as the database has it starts or finishes a sign-in, whether the application read it with `find_active`, `find_or_fail` or before it was disabled.
- OpenID Connect:
  - PKCE (S256), and the ID token's nonce, compared in constant time.
  - The ID token's signature against the issuer's published keys: RS256, RS384, RS512, PS256, PS384, PS512, ES256 and ES384. `none`, HMAC and `crit` are refused. A key the cache hasn't seen is fetched once a minute at most.
  - Its issuer, audience, authorized party, expiry, issue time and not-before, with 60 seconds of clock leeway, and its subject.
  - RFC 9207's `iss` in the callback, so another identity provider's answer can't pass for this one's.
- SAML, on [laravel-rust-saml2-core](https://crates.io/crates/laravel-rust-saml2-core):
  - Strict XML: no DOCTYPE or entities, and no comment inside a NameID or an attribute value.
  - Exactly one assertion, signed, or inside a signed response, by a certificate the connection trusts, with SHA-256 or stronger, and read from what was signed (XML signature wrapping).
  - Its issuer, audience, recipient, destination and times, a status of success, and `InResponseTo` the sign-in's own request, so an unsolicited response signs no one in.
  - Each assertion once (`sso_replays`), on any server.
- Every address a tenant types, before it's fetched: https, no user or password, and nothing on a private network, an IPv4 one inside IPv6 among them, checked again as the host resolves, which a name on the private network fails in the words a name with no address does. No redirects, no `HTTPS_PROXY` from the environment, which would resolve the host itself, 10 seconds and 1 MiB at most.
- The page to go back to is on this site, compared parsed, not as a prefix.

## Events

`ConnectionCreated`, `ConnectionActivated`, `ConnectionDisabled`, `ConnectionUpdated`, `ConnectionDeleted`, `LoginSucceeded` and `LoginFailed`, in `laravel_sso::events`. Each carries IDs and codes only, never a token, a claim or an attribute, and may be queued.

## Commands

The provider schedules two commands, so run the scheduler: `schedule:run` every minute from cron.

```sh
cargo run -- sso:prune                              # hourly: sign-ins never finished, assertions past their time
cargo run -- sso:check [--connection <id>]          # daily: every active connection's check
```

- `sso:check` runs `Connection::check` on each active connection, or on the one `--connection` names whatever its status. It prints each failure, and each warning, as a SAML certificate's expiry 30 days ahead, naming the organization, the connection and its ID, as `acme: Okta (01a2..): its signing certificate expires on 2027-01-14: ..`, then `Connections checked: 3. Failed: 0. Warnings: 1.`, and logs them with `tracing::warn!`. It fails when any check did, so the scheduler's `ScheduledTaskFailed` can alert you.
- With the `organization` feature, both run in each organization, in its own database when it has one, or in the one `--organization <slug>` names.

## When a call is refused

A refusal is a `laravel_sso::Error` inside the `laravel::Error` the call returns, so a handler that returns it with `?` answers its status, and `Error::from_laravel` gets it back to match on. To a JSON request, `SsoServiceProvider` renders it with a short message and a code:

```json
{ "message": "The sign-in has expired. Please try again.", "code": "sso.invalid_state" }
```

With `APP_DEBUG` on, the body also has a `"hint"` that says which check failed and what to do; `error.hint()` gives it too, and `LoginFailed` is dispatched with the code. A page never shows it, in debug mode either. The message of a sign-in's refusal never says why, as a visitor may see it; those of the admin's calls do, as the admin has to fix it: `InvalidSettings` and `CheckFailed` say which setting or check, with the identity provider's answer, and `UnsafeUrl` what an address needs.

A sign-in page usually answers a refusal itself, sending the visitor back to try again:

```rust,no_run
# use laravel::prelude::*;
# use laravel::str::Uuid;
# use laravel_sso::prelude::*;
async fn callback(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    match Connection::find_active(id).await?.user(&request).await {
        Ok(user) => Ok(user.redirect_intended("/dashboard")), // once you've signed them in
        Err(error) => match Error::from_laravel(&error) {
            Some(refused) => Ok(Redirect::to(format!("/login?sso={}", refused.code()))),
            None => Err(error),
        },
    }
}
```

With laravel-organization's `row_level_security()`, answer it so: each request runs in a transaction there, which a handler's error rolls back, and with it the callback's use of its sign-in and of its SAML assertion, and whatever `LoginFailed`'s listeners wrote, so the same callback works again in that browser for the rest of its 10 minutes. That's so of an error after `user` signed someone in too, as a failed `Identity::link` returned with `?`: answer it with a response as well. A response, whatever its status, commits.

| Error | Status | Code |
| --- | --- | --- |
| `ConnectionNotFound` | 404 | `sso.connection_not_found` |
| `WrongDriver` | 404 | `sso.wrong_driver` |
| `InvalidSettings` | 422 | `sso.invalid_settings` |
| `UnsafeUrl` | 422 | `sso.unsafe_url` |
| `CheckFailed` | 422 | `sso.check_failed` |
| `Denied` | 403 | `sso.denied` |
| `InvalidState` | 403 | `sso.invalid_state` |
| `InvalidToken` | 403 | `sso.invalid_token` |
| `InvalidResponse` | 403 | `sso.invalid_response` |
| `Replayed` | 403 | `sso.replayed` |
| `MissingClaim` | 403 | `sso.missing_claim` |
| `IdentityTaken` | 409 | `sso.identity_taken` |
| `Provider` | 502 | `sso.provider` |

## Organizations

With the `organization` feature, each laravel-organization organization has connections of its own. The sign-in routes come before anyone signs in, so they take `IdentifyOrganization::guests()`, which finds the organization by its domain, subdomain, path or header:

```rust,no_run
# use laravel::prelude::*;
# use laravel::str::Uuid;
# use laravel_sso::prelude::*;
# #[cfg(feature = "organization")]
pub fn routes(route: &mut Router) {
    route.middleware(laravel_organization::IdentifyOrganization::guests()).group(|route| {
        route.get("/sso/{connection}/redirect", redirect);
        route.get("/sso/{connection}/callback", callback);
        route.post("/sso/{connection}/callback", callback);
    });
}
# async fn redirect(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> { Connection::find_active(id).await?.redirect(&request).await }
# async fn callback() {}
```

- **Connections live in an organization:** a request behind `IdentifyOrganization`, a job with `InOrganization`, or `organization.execute(..)`. Outside one, every call fails with `NoCurrentOrganization`, so nothing is read or written without one.
- **Another organization's connection is out of reach.** `find` doesn't find it, and held from before, as one read in another organization or kept by the application, it's `ConnectionNotFound` to `activate`, `disable`, `check`, `update`, `redirect` and `user`. A sign-in started at Acme doesn't finish at Globex, at either's callback, and `Identity::link` refuses another organization's `SsoUser`.
- **Each tenant's host gets its own callback:** its URL is on the host the sign-in started at, as `https://acme.example.com/sso/{connection}/callback`, so register that one at the identity provider. The framework's `TrustHosts` refuses a host the application isn't served at, which would otherwise name the URL: it trusts `APP_URL`'s host and its subdomains, so add custom domains with `middleware.trust_hosts([..])`. Behind a load balancer, `trust_proxies` it, or its `X-Forwarded-Host` and `X-Forwarded-Proto` are dropped.
- **Members sign in with laravel-organization's `MemberAuth`** once the identity provider says who they are: `Identity::linked(&user, Member::scoped())`, or else find the member by their verified email in the organization's own domains, or make them, and link them; then `auth.login(&member)?`. The session is bound to the organization, so it's refused at another's member routes.
- **Row-level security** on PostgreSQL: the tables are scoped models', so turn it on for them in a migration of yours, as `laravel_sso::TABLES` shows, and put `row_level_security()` on laravel-organization's provider. Answer a refused sign-in with a response, as [When a call is refused](#when-a-call-is-refused) shows.
- **A database for each organization:** add `laravel_sso::migrations()` to `DatabasePerOrganization`'s, beside your own, and each organization's connections and sign-ins are in its own database. Each `.migrations(..)` adds to those before. The provider makes the tables in the central database too, where they stay empty.

  ```rust,no_run
  # #[cfg(feature = "organization")]
  # fn example(tenant_migrations: fn() -> laravel::db::Migrations) {
  let isolation = laravel_organization::DatabasePerOrganization::new()
      .migrations(tenant_migrations())                // your members and the rest
      .migrations(laravel_sso::migrations());         // and the sso_* tables
  # }
  ```
- **Exports and purges** need nothing of yours: `acme.export()` has Acme's rows of the package's tables, the settings that aren't secret among them, and not the client secrets, the signing keys or what a sign-in under way is checked against; `acme.purge()` deletes them.

## Many servers

- **A sign-in is kept in the database,** not in a server's memory or the session, so one started at one server finishes at another, and the same callback or SAML response sent to several at once signs in once: the first to delete its row has it, and the rest are `InvalidState`. One SAML assertion answering several sign-ins at once signs in once too, by its row in `sso_replays`, and the rest are `Replayed`. The browser's cookie is encrypted with `APP_KEY`, the same on every server.
- **Discovery documents and signing keys are cached** in the default cache store for an hour, and a token naming a key the cache hasn't seen fetches the keys again at most once a minute. With a store the servers share, as `database` or `redis`, they fetch once between them; with each one's own `memory` store, each server fetches its own.
- **`tests/distributed.rs`** races these on two and three servers, on SQLite, PostgreSQL 16 (as a role without `BYPASSRLS`) and MySQL 8.4, as CI does.

## Identity providers in development

`SsoServiceProvider::new().allow_local_idps(cfg!(debug_assertions))` lets an identity provider be on `localhost`, a private network or plain http, as Keycloak in Docker is. Keep it off in production.

## Not supported yet

- Single logout beyond `logout_url`: OpenID Connect's front- and back-channel logout and SAML's SLO. The session is the application's.
- SCIM provisioning: people are made just in time, at their first sign-in.
- IdP-initiated SAML: an unsolicited response has no sign-in to answer, so it's refused.
- Encrypted SAML assertions and NameIDs, refused with `InvalidResponse`: turn encryption off for the application at the identity provider. AuthnRequests go over HTTP-Redirect alone, and responses come over HTTP-POST alone.
- OpenID Connect's `private_key_jwt` client authentication, the implicit and hybrid flows, and the userinfo endpoint: the ID token's claims are what's read.
- Finding an organization by an email's domain, before anyone signs in: keep that table in your application, with its DNS proof.

## Testing the crate

`cargo test --all-features` runs everything on SQLite. [docs/api.md](docs/api.md#testing-the-crate) says how to run it on PostgreSQL and MySQL, as CI does.

## License

MIT
