# laravel-sso

Single sign-on for [Laravel Rust](https://github.com/laravel/rust-framework), set up by each tenant at runtime: an organization's admin adds their identity provider, the package checks it, and their people sign in through it. OpenID Connect with discovery, ID tokens verified against the issuer's signing keys, a nonce, PKCE and a state bound to the browser, for Okta, Entra ID, Google Workspace, Keycloak, ZITADEL, Auth0 or any other provider. With the `organization` feature, each laravel-organization organization has connections of its own.

> **0.1 in progress.** OpenID Connect, linked identities and the `sso:prune` and `sso:check` commands work today; the SAML 2.0 service provider comes next. Nothing is on crates.io yet.

## At a glance

```rust,no_run
# use laravel::prelude::*;
# use laravel::str::Uuid;
# use laravel_sso::prelude::*;
# async fn example(providers: &mut laravel::foundation::Providers, client_secret: String) -> laravel::Result<()> {
// Setup: src/app.rs
providers.add(SsoServiceProvider::new());           // the sso_* tables, JSON errors

// An organization's admin adds their identity provider, at runtime
let mut connection = Connection::create(
    "Okta",
    Oidc::new("https://acme.okta.com", "0oa1b2c3d4", client_secret),
)
.await?;
connection.check().await?;                          // discovery and signing keys, fetched now
connection.activate().await?;
# Ok(()) }

// GET /sso/{connection}/redirect: off to the identity provider
async fn redirect(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    Connection::find_active(id).await?.redirect(&request).await
}

// GET /sso/{connection}/callback: back, verified
async fn callback(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    let user = Connection::find_active(id).await?.user(&request).await?;
    // user.id, user.verified_email(), user.groups: sign them in your way
    Ok(user.redirect_intended("/dashboard"))
}
```

## Contents

- [Install](#install)
- [Add a connection](#add-a-connection)
- [Sign people in](#sign-people-in)
- [Link people](#link-people)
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

laravel-sso is for laravel-rust 0.5.0 and, with the feature, laravel-organization 0.5. It needs Rust 1.99 or newer.

```rust,no_run
# use laravel::Application;
// src/app.rs
Application::configure().with_providers(|providers| {
    providers.add(laravel_sso::SsoServiceProvider::new());
});
```

Then `cargo run -- migrate`: the package keeps four tables, `sso_connections`, `sso_logins`, `sso_replays` and `sso_identities`, on SQLite, PostgreSQL or MySQL.

## Add a connection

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

The client secret is encrypted with the application's key, and never serialized. The issuer must be the one the provider's discovery document names, exactly.

The admin's edit form saves with `update`. A form doesn't show the stored secret, so an empty one keeps it. The connection keeps its status but is untested again, `tested_at` `None` until `check` passes, and a sign-in under way at an issuer it no longer names fails at its callback:

```rust,no_run
# use laravel_sso::prelude::*;
# async fn example(mut connection: Connection) -> laravel::Result<()> {
connection.update(Oidc::new("https://acme.okta.com/oauth2/default", "0oa1b2c3d4", "")).await?;
connection.check().await?;
connection.rename("Okta (EU)").await?;
let buttons = Connection::active().await?;          // the sign-in page's; Connection::all() for the admin's
connection.delete().await?;                         // with its sign-ins under way and its links to people
# Ok(()) }
```

Links to people stay through an update, as an identity provider's subjects do when it moves to a new address. For another identity provider, whose subjects could name other people, delete the connection and make a new one.

## Sign people in

`redirect` sends the browser to the identity provider, and `user` takes it back, refusing anything it can't verify. Extra sign-in parameters go on the redirect, such as `connection.redirect(&request).with([("prompt", "login")])`. `SsoUser` has the subject `id`, `name`, `email`, `verified_email()`, `groups`, the provider's `token`, every claim in `raw`, and the page the guest was on, if it's on this site, for `redirect_intended`. An Inertia visit gets a `409` with `X-Inertia-Location`, so the browser leaves the single-page app.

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
- Find a member by email only by `verified_email()`, and only in the organization's own domains: another organization's admin could send any address.
- `member.sso_identities()` lists a model's links, with the email and claims of each one's last sign-in, for an account page, and `identity.unlink()` removes one.

## What's checked

- The callback's `state` works once, for 10 minutes, at its connection, in the browser that started it (a cookie of its own), so a link made in another browser can't sign someone in.
- PKCE (S256), and the ID token's nonce, compared in constant time.
- The ID token's signature against the issuer's published keys: RS256, RS384, RS512, PS256, PS384, PS512, ES256 and ES384. `none`, HMAC and `crit` are refused. A key the cache hasn't seen is fetched once a minute at most.
- Its issuer, audience, authorized party, expiry, issue time and not-before, with 60 seconds of clock leeway, and its subject.
- RFC 9207's `iss` in the callback, so another identity provider's answer can't pass for this one's.
- Every address a tenant types, before it's fetched: https, no user or password, and nothing on a private network, checked again as the host resolves. No redirects, 10 seconds and 1 MiB at most.
- The page to go back to is on this site, compared parsed, not as a prefix.

## Events

`ConnectionCreated`, `ConnectionActivated`, `ConnectionDisabled`, `ConnectionUpdated`, `ConnectionDeleted`, `LoginSucceeded` and `LoginFailed`, in `laravel_sso::events`. Each carries IDs and codes only, never a token or a claim, and may be queued.

## Commands

The provider schedules two commands, so run the scheduler: `schedule:run` every minute from cron.

```sh
cargo run -- sso:prune                              # hourly: sign-ins never finished, assertions past their time
cargo run -- sso:check [--connection <id>]          # daily: every active connection's check
```

- `sso:check` runs `Connection::check` on each active connection, or on the one `--connection` names whatever its status. It logs each failure with `tracing::warn!` and fails when any did, so the scheduler's `ScheduledTaskFailed` can alert you.
- With the `organization` feature, both run in each organization, in its own database when it has one, or in the one `--organization <slug>` names.

## When a call is refused

A refusal is a `laravel_sso::Error` inside the `laravel::Error` the call returns, so a handler that returns it with `?` answers its status, and `Error::from_laravel` gets it back to match on. To a JSON request, `SsoServiceProvider` renders it with a short message and a code:

```json
{ "message": "The sign-in has expired. Please try again.", "code": "sso.invalid_state" }
```

With `APP_DEBUG` on, the body also has a `"hint"` that says which check failed and what to do; `error.hint()` gives it too, and `LoginFailed` is dispatched with the code. A page never shows it, in debug mode either.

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

With laravel-organization's `row_level_security()`, answer it so: each request runs in a transaction there, which a handler's error rolls back, and with it the callback's use of its sign-in and whatever `LoginFailed`'s listeners wrote. A response, whatever its status, commits.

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
    });
}
# async fn redirect(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> { Connection::find_active(id).await?.redirect(&request).await }
# async fn callback() {}
```

- **Connections live in an organization:** a request behind `IdentifyOrganization`, a job with `InOrganization`, or `organization.execute(..)`. Outside one, every call fails with `NoCurrentOrganization`, so nothing is read or written without one.
- **Another organization's connection is out of reach.** `find` doesn't find it, and held from before, as one read in another organization or kept by the application, it's `ConnectionNotFound` to `activate`, `disable`, `redirect` and `user`. A sign-in started at Acme doesn't finish at Globex, at either's callback.
- **Each tenant's host gets its own callback:** its URL is on the host the sign-in started at, as `https://acme.example.com/sso/{connection}/callback`, so register that one at the identity provider. The framework's `TrustHosts` refuses a host the application isn't served at, which would otherwise name the URL: it trusts `APP_URL`'s host and its subdomains, so add custom domains with `middleware.trust_hosts([..])`. Behind a load balancer, `trust_proxies` it, or its `X-Forwarded-Host` and `X-Forwarded-Proto` are dropped.
- **Members sign in with laravel-organization's `MemberAuth`** once the identity provider says who they are: find the member, by their link or their verified email in the organization's own domains, or make them, then `auth.login(&member)?`. The session is bound to the organization, so it's refused at another's member routes.
- **Row-level security** on PostgreSQL: the tables are scoped models', so turn it on for them in a migration of yours, as `laravel_sso::TABLES` shows, and put `row_level_security()` on laravel-organization's provider. Answer a refused sign-in with a response, as [When a call is refused](#when-a-call-is-refused) shows.
- **A database for each organization:** add `laravel_sso::migrations()` to `DatabasePerOrganization`'s, and each organization's connections and sign-ins are in its own database. The provider makes the tables in the central database too, where they stay empty.
- **Exports and purges** need nothing of yours: `acme.export()` has Acme's rows of the package's tables, the settings that aren't secret among them, and not the client secrets or what a sign-in under way is checked against; `acme.purge()` deletes them.

## Many servers

- **A sign-in is kept in the database,** not in a server's memory or the session, so one started at one server finishes at another, and the same callback sent to several at once signs in once: the first to delete its row has it, and the rest are `InvalidState`. The browser's cookie is encrypted with `APP_KEY`, the same on every server.
- **Discovery documents and signing keys are cached** in the default cache store for an hour, and a token naming a key the cache hasn't seen fetches the keys again at most once a minute. With a store the servers share, as `database` or `redis`, they fetch once between them; with each one's own `memory` store, each server fetches its own.
- **`tests/distributed.rs`** races these on two and three servers, on SQLite, PostgreSQL 16 (as a role without `BYPASSRLS`) and MySQL 8.4, as CI does.

## Identity providers in development

`SsoServiceProvider::new().allow_local_idps(cfg!(debug_assertions))` lets an identity provider be on `localhost`, a private network or plain http, as Keycloak in Docker is. Keep it off in production.

## Not supported yet

- SAML 2.0 (next, on laravel-rust-saml2-core).
- Front-channel and back-channel logout, and SCIM provisioning.

## Testing the crate

`cargo test --all-features` runs everything on SQLite. With `TEST_DATABASE_URL` set to a PostgreSQL or MySQL server and the driver's feature, as CI does, each test makes a database of its own there:

```sh
TEST_DATABASE_URL=postgres://sso:password@127.0.0.1:5432/sso cargo test --features laravel/database-postgres --lib --tests
```

## License

MIT
