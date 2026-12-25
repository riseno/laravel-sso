use laravel::errors::Status;
use laravel::str::Uuid;

use crate::Driver;

/// The claim a transient NameID lacks, as [`Error::MissingClaim`] names it.
pub(crate) const TRANSIENT_NAME_ID: &str = "persistent NameID";

/// Why a single sign-on call was refused. Its `Display` is a short message: a sign-in's refusal,
/// which a visitor may see, never says what failed verification, and the admin's calls' errors,
/// `InvalidSettings`, `UnsafeUrl` and `CheckFailed`, say what to fix. [`code`](Self::code) is a
/// stable name to match on, and [`hint`](Self::hint) says what went wrong and what to do, for the
/// developer and the logs.
///
/// The package's async calls return a `laravel::Error` that carries it, so a handler that returns
/// it with `?` answers its status: `403` for a sign-in that can't be trusted, `404` for a
/// connection that isn't there or isn't active, `422` for settings that can't be used, and `502`
/// for an identity provider that can't be reached. A JSON request gets
/// `{"message": "The sign-in has expired. Please try again.", "code": "sso.invalid_state"}`, and
/// the hint as `"hint"` while `APP_DEBUG` is on. [`Error::from_laravel`] gets it back to match on:
///
/// ```no_run
/// use laravel::http::Redirect;
/// use laravel_sso::prelude::*;
///
/// # async fn example(connection: Connection, request: laravel::http::Request) -> laravel::Result<Redirect> {
/// match connection.user(&request).await {
///     Ok(user) => { /* sign them in */ }
///     Err(error) if matches!(Error::from_laravel(&error), Some(Error::Denied { .. })) => {
///         return Ok(Redirect::to("/login"));
///     }
///     Err(error) => return Err(error),
/// }
/// # Ok(Redirect::to("/")) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Status)]
#[non_exhaustive]
pub enum Error {
    /// No connection has the ID in the current organization, or, looked up with
    /// [`Connection::find_active`](crate::Connection::find_active), it isn't active.
    #[error("Single sign-on isn't set up here")]
    #[status(404)]
    ConnectionNotFound { connection: Uuid },

    /// The connection is another protocol, such as SAML metadata asked of an OpenID Connect
    /// connection.
    #[error("Not Found")]
    #[status(404)]
    WrongDriver { connection: Uuid, driver: Driver },

    /// The settings can't be used: `field` is the one, or `acs` for a SAML callback on plain
    /// http, and `reason` says why and what to do.
    #[error("These single sign-on settings can't be used: {reason}")]
    #[status(422)]
    InvalidSettings { field: &'static str, reason: String },

    /// The package won't send requests to the address: it isn't https, has a user name or
    /// password, or is on a private network, which `SsoServiceProvider::allow_local_idps` allows
    /// in development. The message says what an address needs, not which it lacks.
    #[error(
        "Use the identity provider's https address on the public internet, without a user name or password."
    )]
    #[status(422)]
    UnsafeUrl { url: String, reason: String },

    /// [`Connection::check`](crate::Connection::check) found the identity provider unusable.
    #[error("The identity provider isn't ready: {reason}")]
    #[status(422)]
    CheckFailed { connection: Uuid, reason: String },

    /// The user cancelled at the identity provider.
    #[error("The sign-in was cancelled.")]
    #[status(403)]
    Denied { connection: Uuid },

    /// The callback isn't for a sign-in that this browser started at this connection in the last
    /// 10 minutes and hasn't finished: it expired, was used already, came to another connection,
    /// or came from another browser, as a forged link does.
    #[error("The sign-in has expired. Please try again.")]
    #[status(403)]
    InvalidState {
        connection: Uuid,
        reason: &'static str,
    },

    /// The identity provider couldn't be reached, or answered with an error.
    #[error("The identity provider couldn't sign you in. Please try again later.")]
    #[status(502)]
    Provider { connection: Uuid, reason: String },

    /// The ID token failed verification: its signature, issuer, audience, nonce or times.
    #[error("The sign-in couldn't be verified. Please try again or contact your administrator.")]
    #[status(403)]
    InvalidToken { connection: Uuid, reason: String },

    /// The SAML response failed verification: its signature, audience, recipient, times or shape.
    #[error("The sign-in couldn't be verified. Please try again or contact your administrator.")]
    #[status(403)]
    InvalidResponse { connection: Uuid, reason: String },

    /// The SAML assertion was used for a sign-in before.
    #[error("The sign-in couldn't be verified. Please try again or contact your administrator.")]
    #[status(403)]
    Replayed { connection: Uuid },

    /// The identity provider didn't send something a sign-in needs, such as who the user is.
    #[error(
        "Your account at the identity provider is missing {claim}. Please contact your administrator."
    )]
    #[status(403)]
    MissingClaim { connection: Uuid, claim: String },

    /// The identity provider's user is linked to another of the application's users already.
    #[error("This sign-in is linked to another account")]
    #[status(409)]
    IdentityTaken { connection: Uuid, subject: String },
}

impl Error {
    /// The package's error inside a `laravel::Error`, as the async calls return it.
    ///
    /// ```
    /// use laravel::str::Uuid;
    /// use laravel_sso::Error;
    ///
    /// let error: laravel::Error = Error::Denied { connection: Uuid::nil() }.into();
    ///
    /// assert_eq!(Error::from_laravel(&error), Some(&Error::Denied { connection: Uuid::nil() }));
    /// ```
    #[must_use]
    pub fn from_laravel(error: &laravel::Error) -> Option<&Self> {
        error.downcast_ref::<Self>()
    }

    /// A stable name for clients to match on, such as `sso.invalid_state`.
    ///
    /// ```
    /// # use laravel::str::Uuid;
    /// assert_eq!(laravel_sso::Error::Denied { connection: Uuid::nil() }.code(), "sso.denied");
    /// ```
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::ConnectionNotFound { .. } => "sso.connection_not_found",
            Self::WrongDriver { .. } => "sso.wrong_driver",
            Self::InvalidSettings { .. } => "sso.invalid_settings",
            Self::UnsafeUrl { .. } => "sso.unsafe_url",
            Self::CheckFailed { .. } => "sso.check_failed",
            Self::Denied { .. } => "sso.denied",
            Self::InvalidState { .. } => "sso.invalid_state",
            Self::Provider { .. } => "sso.provider",
            Self::InvalidToken { .. } => "sso.invalid_token",
            Self::InvalidResponse { .. } => "sso.invalid_response",
            Self::Replayed { .. } => "sso.replayed",
            Self::MissingClaim { .. } => "sso.missing_claim",
            Self::IdentityTaken { .. } => "sso.identity_taken",
        }
    }

    /// What went wrong and what to do next, for the developer and the logs: never in a response
    /// while `APP_DEBUG` is off, as it says which check failed.
    ///
    /// ```
    /// # use laravel::str::Uuid;
    /// let hint = laravel_sso::Error::Replayed { connection: Uuid::nil() }.hint();
    ///
    /// assert!(hint.contains("used before"));
    /// ```
    #[must_use]
    pub fn hint(&self) -> String {
        match self {
            Self::ConnectionNotFound { connection } => format!(
                "No connection {connection} is in reach: it isn't in the current organization, or it isn't active. Check the ID and the organization the request is in, or activate the connection"
            ),
            Self::WrongDriver { connection, driver } => format!(
                "Connection {connection} signs in with {driver}, which doesn't have this: call it on a connection of the other protocol, as `driver()` tells"
            ),
            Self::InvalidSettings { field, reason } => {
                format!("The `{field}` setting can't be used: {reason}")
            }
            Self::UnsafeUrl { url, reason } => format!(
                "The package won't send requests to {url}: {reason}. An identity provider in development may be allowed with SsoServiceProvider::new().allow_local_idps(true)"
            ),
            Self::CheckFailed { connection, reason } => {
                format!("Connection {connection} failed its check: {reason}")
            }
            Self::Denied { connection } => format!(
                "The user cancelled at connection {connection}'s identity provider: nothing needs fixing, and they may start the sign-in again"
            ),
            Self::InvalidState { connection, reason } => format!(
                "The callback to connection {connection} doesn't match a sign-in this browser started: {reason}. Start the sign-in again from the redirect route"
            ),
            Self::Provider { connection, reason } => {
                format!("Connection {connection}'s identity provider: {reason}")
            }
            Self::InvalidToken { connection, reason } => {
                format!("Connection {connection}'s ID token was refused: {reason}")
            }
            Self::InvalidResponse { connection, reason } => {
                format!("Connection {connection}'s SAML response was refused: {reason}")
            }
            Self::Replayed { connection } => format!(
                "Connection {connection} was sent an assertion used before: a replay, or the browser posted the same response twice. Start the sign-in again from the redirect route"
            ),
            Self::MissingClaim { connection, claim } if claim == TRANSIENT_NAME_ID => format!(
                "Connection {connection}'s identity provider sent a transient NameID, which changes at every sign-in: have it send a persistent NameID, or read the subject from an attribute that stays the same with Saml::subject_attribute(..)"
            ),
            Self::MissingClaim { connection, claim } => format!(
                "Connection {connection}'s identity provider sent no {claim}: add it to what the identity provider releases to this application"
            ),
            Self::IdentityTaken {
                connection,
                subject,
            } => format!(
                "{subject} at connection {connection} is linked to another user already: unlink it first, finding the link with connection.identities() or Identity::find"
            ),
        }
    }
}
