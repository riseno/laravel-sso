//! A cluster of application instances in one process, sharing one database the way separate
//! servers do, after laravel-rota's: each `Application` has its own connection pool, container
//! and clock, and the database is the only thing they share. Every test gets a database of its
//! own: SQLite in a file, or one on the server `TEST_DATABASE_URL` names, as CI's PostgreSQL and
//! MySQL jobs do.
//!
//! With the `organization` feature, connections live in an organization, so each cluster makes
//! Acme, runs `on` inside it, and sends each request with `X-Organization: acme` through
//! `IdentifyOrganization::guests()`: the same tests prove both modes.
//!
//! [`Idp`] is an OpenID Connect identity provider answering through the HTTP client's fake, with
//! RSA keys of its own. Every instance's clock stands at [`NOW`].

#![allow(dead_code, reason = "each test file uses some of these")]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, KeyPair, RsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::auth::{Authenticatable, RememberToken};
use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::client::{self, HttpFake, Request as Sent};
use laravel::model::{create, model};
use laravel::prelude::*;
use laravel::str::Uuid;
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use laravel::time::Timestamp;
use laravel_sso::prelude::*;
use serde_json::{Value, json};

laravel::db::migrations!(fn migrations = "tests/migrations");

/// Where every instance's clock stands: Monday 4 January 2027, 09:00 UTC.
pub const NOW: &str = "2027-01-04T09:00:00Z";

/// The host requests go to, with the organization's header under the feature.
pub const ORIGIN: &str = "http://localhost";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: u64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[cfg(feature = "organization")]
impl laravel_organization::HasOrganizations for User {}

/// Several instances of one application on one database.
pub struct Cluster {
    pub apps: Vec<Application>,
    /// The organization `on` runs in and requests name, with the `organization` feature.
    #[cfg(feature = "organization")]
    pub organization: laravel_organization::Organization,
    database: Database,
}

/// Where a test's database lives, to delete it afterwards.
enum Database {
    File(String),
    /// The server's URL and the database's name.
    Server(String, String),
}

impl Cluster {
    /// The first instance, for work that any instance could do.
    pub fn app(&self) -> &Application {
        &self.apps[0]
    }

    /// Every instance's clock to `at`, such as `"2027-01-04T09:11:00Z"`.
    pub fn travel_to(&self, at: &str) {
        let at: Timestamp = at.parse().expect("an instant");
        for app in &self.apps {
            app.travel_to(at);
        }
    }

    /// Run `work` on instance `i`, as a command on that server would, in the cluster's
    /// organization with the `organization` feature.
    pub async fn on<T>(
        &self,
        i: usize,
        work: impl AsyncFnOnce() -> laravel::Result<T>,
    ) -> laravel::Result<T> {
        #[cfg(feature = "organization")]
        let organization = self.organization.clone();
        self.apps[i % self.apps.len()]
            .scope(async move || {
                #[cfg(feature = "organization")]
                return organization.execute(|| work()).await;
                #[cfg(not(feature = "organization"))]
                work().await
            })
            .await
    }

    /// An active connection to `idp`, made on the first instance.
    pub async fn connection(&self, idp: &Idp) -> Connection {
        self.connection_with(idp.oidc()).await
    }

    /// An active connection with these settings.
    pub async fn connection_with(&self, oidc: Oidc) -> Connection {
        self.on(0, async || {
            let mut connection = Connection::create("Acme IdP", oidc).await?;
            connection.activate().await?;
            Ok(connection)
        })
        .await
        .unwrap()
    }

    /// A GET request to instance `i`, naming the organization under the feature.
    pub fn get(&self, i: usize, path: impl Into<String>) -> TestRequest {
        let request = self.apps[i % self.apps.len()].get(path.into());
        #[cfg(feature = "organization")]
        let request = request.header("x-organization", "acme");
        request
    }

    /// The redirect to the identity provider, as a browser with `cookies` follows a link to it.
    pub async fn redirect(
        &self,
        connection: &Connection,
        cookies: Option<&TestResponse>,
    ) -> TestResponse {
        let request = self.get(0, format!("/sso/{}/redirect", connection.id));
        match cookies {
            Some(response) => request.with_cookies_from(response).await,
            None => request.await,
        }
    }

    /// A whole sign-in at `idp`: the redirect, the identity provider's approval, and the
    /// callback, in one browser.
    pub async fn sign_in(&self, connection: &Connection, idp: &Idp) -> TestResponse {
        let redirect = self.redirect(connection, None).await;
        let callback = idp.approve(&redirect);
        self.get(0, callback).with_cookies_from(&redirect).await
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        match &self.database {
            Database::File(file) => {
                for suffix in ["", "-wal", "-shm"] {
                    let _ = std::fs::remove_file(format!("{file}{suffix}"));
                }
            }
            // A runtime of its own, as `Drop` can't await, connected to the server's own
            // database, as a database can't be dropped from inside it...
            Database::Server(server, name) => {
                let (server, name) = (server.clone(), name.clone());
                let dropped = std::thread::spawn(move || {
                    let (maintenance, sql) = if server.starts_with("postgres") {
                        (
                            "postgres",
                            format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"),
                        )
                    } else {
                        ("mysql", format!("DROP DATABASE IF EXISTS `{name}`"))
                    };
                    let app = Application::configure()
                        .for_testing(env!("CARGO_MANIFEST_DIR"))
                        .with_env("DATABASE_URL", format!("{server}/{maintenance}"))
                        .create();
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a runtime to drop the database");
                    runtime.block_on(app.scope(async || {
                        db::default_connection()?
                            .query(db::AssertSqlSafe(sql))
                            .statement()
                            .await
                    }))
                });
                if let Ok(Err(error)) = dropped.join() {
                    eprintln!("couldn't drop the test database: {error}");
                }
            }
        }
    }
}

static DATABASES: AtomicU64 = AtomicU64::new(0);

/// A new database's URL: a file for SQLite, or a database on `TEST_DATABASE_URL`'s server.
fn new_database() -> (String, Database) {
    let name = format!(
        "sso_{}_{}",
        std::process::id(),
        DATABASES.fetch_add(1, Ordering::Relaxed)
    );
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) => {
            let (server, _) = url
                .rsplit_once('/')
                .expect("TEST_DATABASE_URL names a database");
            (
                format!("{server}/{name}"),
                Database::Server(server.to_owned(), name),
            )
        }
        Err(_) => {
            let file = std::env::temp_dir().join(format!("{name}.sqlite"));
            let file = file.to_string_lossy().into_owned();
            (
                format!("sqlite://{file}?mode=rwc&journal_mode=wal&busy_timeout=20000"),
                Database::File(file),
            )
        }
    }
}

/// An instance's settings and the tests' own migrations, with no provider.
pub fn base(url: &str) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", url),
            ("DB_MAX_CONNECTIONS", "4"),
            ("APP_URL", ORIGIN),
            (
                "APP_KEY",
                "base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            ),
        ])
        .with_migrations(migrations())
}

/// [`base`], with laravel-organization's provider under the feature, the package's provider
/// `sso`, and the sign-in routes.
pub fn application(url: &str, sso: SsoServiceProvider) -> ApplicationBuilder {
    let builder = base(url);
    #[cfg(feature = "organization")]
    let builder = builder.with_providers(|providers| {
        providers.add(laravel_organization::OrganizationServiceProvider::<User>::new());
    });
    builder
        .with_providers(move |providers| {
            providers.add(sso.clone());
        })
        .with_routing(|routing, _| {
            routing.web(routes);
        })
}

fn routes(route: &mut Router) {
    #[cfg(feature = "organization")]
    route
        .middleware(laravel_organization::IdentifyOrganization::guests())
        .group(sign_in_routes);
    #[cfg(not(feature = "organization"))]
    sign_in_routes(route);
}

fn sign_in_routes(route: &mut Router) {
    route.get("/sso/{connection}/redirect", redirect);
    route.get("/sso/{connection}/callback", callback);
    route.get("/remember", remember);
}

/// The redirect, with the request's query as extra sign-in parameters.
async fn redirect(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    let extra: Vec<(String, String)> =
        url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
            .into_owned()
            .collect();
    Connection::find_active(id)
        .await?
        .redirect(&request)
        .with(extra)
        .await
}

async fn callback(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Json<Value>> {
    let user = Connection::find_active(id).await?.user(&request).await?;
    Ok(Json(json!({
        "connection": user.connection_id,
        "organization": user.organization_id,
        "id": user.id,
        "name": user.name,
        "email": user.email.as_ref().map(|email| &email.address),
        "verified_email": user.verified_email(),
        "groups": user.groups,
        "access_token": user.token.as_ref().map(|token| &token.access),
        "intended": user.intended_url,
        "raw": user.raw,
    })))
}

/// Keeps a page in the session as the one the guest was on, as `Authenticate` does.
async fn remember(session: Session, request: Request) -> &'static str {
    let url = request
        .uri()
        .query()
        .unwrap_or_default()
        .trim_start_matches("url=")
        .to_owned();
    session.put("url.intended", url);
    "remembered"
}

/// One instance on a new, migrated database, with the package's provider as it comes.
pub async fn cluster() -> Cluster {
    cluster_with(1, |url, _| application(url, SsoServiceProvider::new())).await
}

/// `n` instances on a new, migrated database, each made by `make` from the database's URL and
/// the instance's number, their clocks at [`NOW`].
pub async fn cluster_with(n: usize, make: impl Fn(&str, usize) -> ApplicationBuilder) -> Cluster {
    let (url, database) = new_database();
    let apps: Vec<Application> = (0..n).map(|i| make(&url, i).create()).collect();
    apps[0]
        .command("migrate:fresh --force")
        .await
        .assert_successful();
    #[cfg(feature = "organization")]
    let organization = apps[0].scope(async || organization("Acme").await).await;
    let cluster = Cluster {
        apps,
        #[cfg(feature = "organization")]
        organization,
        database,
    };
    cluster.travel_to(NOW);
    cluster
}

/// A new organization, owned by a new user.
#[cfg(feature = "organization")]
pub async fn organization(name: &str) -> laravel_organization::Organization {
    use laravel_organization::{HasOrganizations, Organization};

    let owner = user(&format!("{name} owner")).await;
    create!(Organization {
        name,
        owner_id: owner.user_id(),
    })
    .await
    .unwrap()
}

static USERS: AtomicU64 = AtomicU64::new(0);

pub async fn user(name: &str) -> User {
    let n = USERS.fetch_add(1, Ordering::Relaxed);
    create!(User {
        name,
        email: format!("{}{n}@example.com", name.to_lowercase().replace(' ', ".")),
        password: "password",
    })
    .await
    .unwrap()
}

/// The package's error inside a `laravel::Error`, or a panic naming the error that isn't one.
pub fn error<T: std::fmt::Debug>(result: laravel::Result<T>) -> Error {
    let error = result.expect_err("refused");
    Error::from_laravel(&error)
        .cloned()
        .unwrap_or_else(|| panic!("not the package's error: {error}"))
}

/// The query parameters of a URL.
pub fn query(url: &str) -> HashMap<String, String> {
    url::Url::parse(url)
        .expect("a URL")
        .query_pairs()
        .into_owned()
        .collect()
}

/// A sign-in the identity provider approved: what its code stands for.
struct Grant {
    nonce: String,
    challenge: String,
    redirect_uri: String,
}

/// A fake OpenID Connect identity provider at `https://idp.example.com`, answering discovery, its
/// signing keys and its token endpoint through the HTTP client's fake, with ID tokens signed by
/// its own RSA keys.
#[derive(Clone)]
pub struct Idp {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    state: Arc<Mutex<State>>,
}

struct State {
    /// Its keys by `kid`: the first signs, and those published are in its JWKS.
    keys: Vec<(String, Arc<RsaKeyPair>)>,
    published: Vec<String>,
    grants: HashMap<String, Grant>,
    /// Changes to every ID token's claims (`null` removes one) and header.
    claims: Value,
    header: Value,
    /// Changes to its discovery document.
    discovery: Value,
    /// An answer of the token endpoint in place of its tokens.
    token_answer: Option<(u16, Value)>,
    /// The signature in place of the right one.
    signature: Option<String>,
}

impl Idp {
    pub fn new() -> Self {
        let idp = Self {
            issuer: "https://idp.example.com".to_owned(),
            client_id: "acme-app".to_owned(),
            // Characters RFC 6749's Basic encoding changes...
            client_secret: "s3cr3t+/=:%".to_owned(),
            state: Arc::new(Mutex::new(State {
                keys: Vec::new(),
                published: Vec::new(),
                grants: HashMap::new(),
                claims: json!({}),
                header: json!({}),
                discovery: json!({}),
                token_answer: None,
                signature: None,
            })),
        };
        idp.rotate("key-1");
        idp
    }

    pub fn oidc(&self) -> Oidc {
        Oidc::new(&self.issuer, &self.client_id, &self.client_secret).scopes(["groups"])
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// A new signing key `kid`, published beside the others.
    pub fn rotate(&self, kid: &str) {
        let pair = Arc::new(RsaKeyPair::generate(KeySize::Rsa2048).unwrap());
        let mut state = self.state();
        state.keys.insert(0, (kid.to_owned(), pair));
        state.published.push(kid.to_owned());
    }

    /// A new signing key `kid` that isn't in its JWKS.
    pub fn sign_with_unpublished(&self, kid: &str) {
        let pair = Arc::new(RsaKeyPair::generate(KeySize::Rsa2048).unwrap());
        self.state().keys.insert(0, (kid.to_owned(), pair));
    }

    /// Publishes the keys it has, whichever sign.
    pub fn publish_all(&self) {
        let mut state = self.state();
        state.published = state.keys.iter().map(|(kid, _)| kid.clone()).collect();
    }

    /// Undoes every change to its tokens, discovery document and token endpoint, keeping its
    /// keys.
    pub fn reset(&self) {
        let mut state = self.state();
        state.claims = json!({});
        state.header = json!({});
        state.discovery = json!({});
        state.token_answer = None;
        state.signature = None;
    }

    /// Changes every ID token's claims from now on: `null` removes one.
    pub fn claims(&self, changes: Value) {
        extend(&mut self.state().claims, changes);
    }

    /// Changes every ID token's header from now on.
    pub fn header(&self, changes: Value) {
        extend(&mut self.state().header, changes);
    }

    /// Changes its discovery document.
    pub fn discovery(&self, changes: Value) {
        extend(&mut self.state().discovery, changes);
    }

    /// Answers the token endpoint with this status and body.
    pub fn token_answer(&self, status: u16, body: Value) {
        self.state().token_answer = Some((status, body));
    }

    /// Signs ID tokens with this signature, base64url.
    pub fn signature(&self, signature: &str) {
        self.state().signature = Some(signature.to_owned());
    }

    /// Its discovery document.
    pub fn document(&self) -> Value {
        let mut document = json!({
            "issuer": self.issuer,
            "authorization_endpoint": format!("{}/authorize", self.issuer),
            "token_endpoint": format!("{}/token", self.issuer),
            "jwks_uri": format!("{}/jwks", self.issuer),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        });
        merge(&mut document, self.state().discovery.clone());
        document
    }

    fn jwks(&self) -> Value {
        let state = self.state();
        let keys: Vec<Value> = state
            .keys
            .iter()
            .filter(|(kid, _)| state.published.contains(kid))
            .map(|(kid, pair)| {
                let public = pair.public_key();
                json!({
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": kid,
                    "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
                    "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
                })
            })
            .collect();
        json!({ "keys": keys })
    }

    /// Answers this application's requests to the identity provider for as long as the fake
    /// is held. Call it inside the application, as in `app.scope(async || idp.fake()).await`.
    pub fn fake(&self) -> HttpFake {
        let (discovery, jwks, token) = (self.clone(), self.clone(), self.clone());
        client::fake()
            .prevent_stray_requests()
            .with(
                "https://idp.example.com/.well-known/openid-configuration",
                move |_: &Sent| discovery.document(),
            )
            .with("https://idp.example.com/jwks", move |_: &Sent| jwks.jwks())
            .with("https://idp.example.com/token", move |sent: &Sent| {
                token.token(sent)
            })
    }

    /// The token endpoint: the code's ID token, for the client whose credentials and PKCE
    /// verifier match.
    fn token(&self, sent: &Sent) -> client::FakeResponse {
        let refuse = |error: &str| {
            client::response()
                .status(400)
                .json(json!({ "error": error }))
        };
        if let Some((status, body)) = self.state().token_answer.clone() {
            return client::response().status(status).json(body);
        }
        let form: HashMap<String, String> = url::form_urlencoded::parse(sent.body())
            .into_owned()
            .collect();
        let field = |name: &str| form.get(name).cloned().unwrap_or_default();
        // The client's credentials, in the header or the form...
        let (id, secret) = match sent
            .header("authorization")
            .and_then(|value| value.strip_prefix("Basic "))
        {
            Some(basic) => {
                let decoded = String::from_utf8(STANDARD.decode(basic).unwrap()).unwrap();
                let (id, secret) = decoded.split_once(':').unwrap();
                let decode = |value: &str| {
                    url::form_urlencoded::parse(format!("v={value}").as_bytes())
                        .next()
                        .unwrap()
                        .1
                        .into_owned()
                };
                (decode(id), decode(secret))
            }
            None => (field("client_id"), field("client_secret")),
        };
        if id != self.client_id || secret != self.client_secret {
            return refuse("invalid_client");
        }
        let Some(grant) = self.state().grants.remove(&field("code")) else {
            return refuse("invalid_grant");
        };
        if field("grant_type") != "authorization_code"
            || field("redirect_uri") != grant.redirect_uri
            || URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA256,
                field("code_verifier").as_bytes(),
            )) != grant.challenge
        {
            return refuse("invalid_grant");
        }
        client::response().json(json!({
            "access_token": "access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "openid email profile groups",
            "id_token": self.id_token(&grant.nonce),
        }))
    }

    /// An ID token for the sign-in with this nonce, signed by its first key.
    pub fn id_token(&self, nonce: &str) -> String {
        let now = Timestamp::from(laravel::now()).as_second();
        let state = self.state();
        let (kid, pair) = &state.keys[0];
        let mut claims = json!({
            "iss": self.issuer,
            "aud": self.client_id,
            "sub": "00u-dana",
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
            "email": "dana@acme.test",
            "email_verified": true,
            "name": "Dana Scully",
            "groups": ["approvers", "requesters"],
        });
        merge(&mut claims, state.claims.clone());
        let mut header = json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
        merge(&mut header, state.header.clone());
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = state.signature.clone().unwrap_or_else(|| {
            let mut signature = vec![0; pair.public_modulus_len()];
            pair.sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut signature,
            )
            .unwrap();
            URL_SAFE_NO_PAD.encode(signature)
        });
        format!("{input}.{signature}")
    }

    /// The identity provider's side of a sign-in: it reads the redirect's sign-in URL, as the
    /// browser takes it there, and approves it with a new code. Returns the callback's path and
    /// query, as the browser is sent back.
    pub fn approve(&self, redirect: &TestResponse) -> String {
        self.answer(redirect, |code, state| format!("code={code}&state={state}"))
    }

    /// The callback the identity provider sends for the redirect, with the query `make` writes
    /// from a new code and the redirect's state.
    pub fn answer(&self, redirect: &TestResponse, make: impl Fn(&str, &str) -> String) -> String {
        let location = redirect
            .header("location")
            .expect("a redirect to the identity provider");
        assert!(
            location.starts_with("https://idp.example.com/authorize?"),
            "{location}"
        );
        let parameters = query(location);
        let code = laravel::str::random(20);
        let redirect_uri = parameters["redirect_uri"].clone();
        self.state().grants.insert(
            code.clone(),
            Grant {
                nonce: parameters["nonce"].clone(),
                challenge: parameters["code_challenge"].clone(),
                redirect_uri: redirect_uri.clone(),
            },
        );
        let path = redirect_uri
            .strip_prefix(ORIGIN)
            .expect("a callback on this site");
        format!("{path}?{}", make(&code, &urlencode(&parameters["state"])))
    }
}

pub fn urlencode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// `changes` added to the changes kept in `value`, their `null`s kept to remove keys later.
fn extend(value: &mut Value, changes: Value) {
    let Value::Object(changes) = changes else {
        panic!("changes are an object")
    };
    value.as_object_mut().unwrap().extend(changes);
}

/// `changes` over `value`: objects merged, `null` removing a key, anything else replacing.
fn merge(value: &mut Value, changes: Value) {
    match changes {
        Value::Object(changes) => {
            for (key, change) in changes {
                if change.is_null() {
                    value.as_object_mut().unwrap().remove(&key);
                } else {
                    merge(&mut value[key], change);
                }
            }
        }
        change => *value = change,
    }
}

/// [`application`], with the callback at `/sso/{connection}/signed-in`, which keeps who signed in
/// for [`Cluster::sso_user`], so a test can link them.
pub fn identity_application(url: &str) -> ApplicationBuilder {
    application(
        url,
        SsoServiceProvider::new().callback_path("/sso/{connection}/signed-in"),
    )
    .with_routing(|routing, _| {
        routing.web(signed_in_routes);
    })
}

fn signed_in_routes(route: &mut Router) {
    #[cfg(feature = "organization")]
    route
        .middleware(laravel_organization::IdentifyOrganization::guests())
        .group(signed_in_route);
    #[cfg(not(feature = "organization"))]
    signed_in_route(route);
}

fn signed_in_route(route: &mut Router) {
    route.get("/sso/{connection}/signed-in", signed_in);
}

/// Who signed in at [`identity_application`]'s callback, until a test takes them.
static SIGNED_IN: Mutex<Vec<SsoUser>> = Mutex::new(Vec::new());

async fn signed_in(Params(id): Params<Uuid>, request: Request) -> laravel::Result<&'static str> {
    let user = Connection::find_active(id).await?.user(&request).await?;
    SIGNED_IN.lock().unwrap().push(user);
    Ok("signed in")
}

/// One instance with [`identity_application`]'s callback, on a new, migrated database.
pub async fn identity_cluster() -> Cluster {
    cluster_with(1, |url, _| identity_application(url)).await
}

impl Cluster {
    /// Who `idp` signs in at `connection`: a whole sign-in, through [`identity_application`]'s
    /// callback.
    pub async fn sso_user(&self, connection: &Connection, idp: &Idp) -> SsoUser {
        self.sign_in(connection, idp).await.assert_ok();
        let mut users = SIGNED_IN.lock().unwrap();
        let at = users
            .iter()
            .position(|user| user.connection_id == connection.id)
            .expect("a sign-in at the connection");
        users.remove(at)
    }
}

/// How many rows `table` has, in every organization.
pub async fn rows(table: &str) -> i64 {
    let sql = format!("select count(*) from {table} where organization_id is not null");
    db::default_connection()
        .unwrap()
        .query(db::AssertSqlSafe(sql))
        .scalar()
        .await
        .unwrap()
        .unwrap()
}

/// A SAML assertion that a sign-in at `connection` used, kept until `expires_at`, as the ACS
/// writes it.
pub async fn replay(connection: &Connection, expires_at: &str) {
    let (id, organization, connection) = (
        laravel::str::random(64),
        connection.organization_id,
        connection.id,
    );
    let (expires_at, now) = (
        expires_at.parse::<Timestamp>().unwrap(),
        Timestamp::from(laravel::now()),
    );
    db::query!(
        "insert into sso_replays (id, organization_id, connection_id, expires_at, created_at) values ({id}, {organization}, {connection}, {expires_at}, {now})"
    )
    .statement()
    .await
    .unwrap();
}
