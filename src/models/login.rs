//! Sign-ins between the redirect to the identity provider and its callback, kept server-side:
//! SAML's callback is a cross-site POST, which carries no `SameSite=Lax` session cookie, so the
//! session can't hold them. Each row is keyed by the hash of its state (OpenID Connect's `state`,
//! SAML's `RelayState`), and bound to its connection and to the browser that started it by a
//! cookie of its own, so a callback link made in another browser is refused (login CSRF). A row
//! works once and for 10 minutes.

use laravel::cookie::{Cookie, SameSite};
use laravel::crypt::Encrypted;
use laravel::db;
use laravel::http::Request;
use laravel::model::{create, model};
use laravel::str::Uuid;
use laravel::time::{Timestamp, ToSpan};
use serde::{Deserialize, Serialize};

use crate::integrations;
use crate::models::connection::ConnectionRow;
use crate::support::token;
use crate::{Connection, Error, Status};

/// The cookie that binds a sign-in to the browser that started it.
pub(crate) const BROWSER_COOKIE: &str = "laravel_sso";

/// How long a sign-in may take, from the redirect to the callback.
const LIFETIME_MINUTES: i64 = 10;

/// A row of `sso_logins`.
#[cfg_attr(
    feature = "organization",
    laravel_organization::belongs_to_organization
)]
#[model(table = "sso_logins")]
pub(crate) struct LoginRow {
    /// The SHA-256 of the state, as hex.
    pub id: String,
    #[default]
    pub organization_id: i64,
    pub connection_id: Uuid,
    /// The SHA-256 of the browser's cookie, as hex.
    pub browser: String,
    #[serde(skip)]
    pub payload: Encrypted<Payload>,
    pub intended_url: Option<String>,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
}

/// What the callback checks the identity provider's answer against.
#[derive(Clone, Serialize, Deserialize, db::Json)]
pub(crate) struct Payload {
    /// OpenID Connect's nonce, or the SAML AuthnRequest's ID, its `InResponseTo`.
    pub nonce: String,
    /// The PKCE verifier, for OpenID Connect.
    pub verifier: Option<String>,
    /// The callback URL the identity provider was given: OpenID Connect's `redirect_uri`, the
    /// SAML ACS URL.
    pub redirect_uri: String,
    /// The identity provider the sign-in started at, its issuer or entity ID: a connection whose
    /// settings changed since doesn't finish it.
    pub issuer: String,
}

/// A sign-in the callback claimed.
pub(crate) struct Login {
    pub(crate) payload: Payload,
    pub(crate) intended_url: Option<String>,
}

/// Starts a sign-in at the connection and returns its state, for the identity provider to send
/// back, with the cookie that binds it to this browser, for the redirect. A browser that has the
/// cookie keeps it, so its sign-ins in other tabs go on.
pub(crate) async fn begin(
    connection: &Connection,
    request: &Request,
    payload: Payload,
) -> laravel::Result<(String, Cookie)> {
    active(connection).await?;
    let browser = request
        .cookie(BROWSER_COOKIE)
        .filter(|value| value.len() == 43 && value.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or_else(token::random);
    let state = token::random();
    create!(LoginRow {
        id: token::hash(&state),
        connection_id: connection.id,
        browser: token::hash(&browser),
        payload,
        intended_url: intended(request),
        expires_at: Timestamp::from(laravel::now()) + LIFETIME_MINUTES.minutes(),
    })
    .await?;
    // A SAML callback is a cross-site POST, which a browser sends `SameSite=None` cookies with,
    // over https alone...
    let secure = request.is_secure();
    let cookie = Cookie::new(BROWSER_COOKIE, browser)
        .max_age(LIFETIME_MINUTES.minutes())
        .http_only(true)
        .secure(secure)
        .same_site(if secure {
            SameSite::None
        } else {
            SameSite::Lax
        });
    Ok((state, cookie))
}

/// The sign-in the callback's state names, once: it must have started at this connection, in
/// this browser, less than 10 minutes ago. Claiming it deletes it, so a second callback with the
/// same state, on any server, is refused.
pub(crate) async fn claim(
    connection: &Connection,
    request: &Request,
    state: Option<&str>,
) -> laravel::Result<Login> {
    active(connection).await?;
    let refuse = |reason| Error::InvalidState {
        connection: connection.id,
        reason,
    };
    let Some(state) = state.filter(|state| !state.is_empty()) else {
        return Err(refuse("the callback has no state").into());
    };
    let id = token::hash(state);
    let Some(row) = LoginRow::in_organization()?
        .filter(LoginRow::id.eq(&id))
        .first()
        .await?
    else {
        return Err(
            refuse("no sign-in has its state: it finished, expired, or never started").into(),
        );
    };
    if row.connection_id != connection.id {
        return Err(refuse("the sign-in started at another connection").into());
    }
    let browser = request.cookie(BROWSER_COOKIE).unwrap_or_default();
    if !token::same(&token::hash(&browser), &row.browser) {
        return Err(refuse("the sign-in started in another browser").into());
    }
    if row.expires_at <= Timestamp::from(laravel::now()) {
        return Err(refuse("the sign-in started over 10 minutes ago").into());
    }
    let claimed = LoginRow::in_organization()?
        .filter(LoginRow::id.eq(&id))
        .delete()
        .await?;
    if claimed == 0 {
        return Err(refuse("another request finished the sign-in first").into());
    }
    integrations::organization::keep_writes();
    Ok(Login {
        payload: (*row.payload).clone(),
        intended_url: row.intended_url,
    })
}

/// Whether the connection is the current organization's and, as stored now, active: one held from
/// another organization, or disabled since the application read it, with `find_or_fail` or
/// before, starts and finishes no sign-in.
async fn active(connection: &Connection) -> laravel::Result<()> {
    let active = ConnectionRow::in_organization()?
        .filter(ConnectionRow::id.eq(connection.id) & ConnectionRow::status.eq(Status::Active))
        .exists()
        .await?;
    if !active {
        return Err(Error::ConnectionNotFound {
            connection: connection.id,
        }
        .into());
    }
    Ok(())
}

/// The page the guest was on before being sent to sign in, which the framework's `Authenticate`
/// keeps in the session, if it's on this site: kept in the sign-in, since a SAML callback has no
/// session.
fn intended(request: &Request) -> Option<String> {
    let url: String = request
        .extension::<laravel::session::Session>()?
        .pull("url.intended")?;
    same_origin(&url, &request.origin()).then_some(url)
}

/// Whether `url` is on `origin`: the same scheme, host and port, compared parsed, as
/// `https://acme.example.com.evil.test` starts with `https://acme.example.com`.
pub(crate) fn same_origin(url: &str, origin: &str) -> bool {
    match (url::Url::parse(url), url::Url::parse(origin)) {
        (Ok(url), Ok(origin)) => {
            url.origin() == origin.origin() && url.scheme().starts_with("http")
        }
        _ => false,
    }
}
