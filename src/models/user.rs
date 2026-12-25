use laravel::auth::social::{Email, Token};
use laravel::http::Redirect;
use laravel::str::Uuid;
use serde_json::Value;

use crate::Driver;

/// Who the identity provider signed in, verified: what [`Connection::user`](crate::Connection::user)
/// returns on the callback, shaped like the framework's social login `User`.
///
/// Find the application's user by [`connection_id`](Self::connection_id) and [`id`](Self::id),
/// never by email alone: the identity provider's admin decides which addresses it sends, and
/// marks verified.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SsoUser {
    /// The connection they signed in with.
    pub connection_id: Uuid,
    /// The organization the connection belongs to, `0` without the `organization` feature.
    pub organization_id: i64,
    pub driver: Driver,
    /// Their ID at the identity provider, which doesn't change when their email does: OpenID
    /// Connect's `sub`, or the SAML subject.
    pub id: String,
    /// Their full name, if the identity provider sent it.
    pub name: Option<String>,
    /// Their email address, and whether the identity provider says it verified it: OpenID
    /// Connect's `email_verified`, or for SAML, which can't say, the connection's
    /// [`trust_emails`](crate::Saml::trust_emails).
    pub email: Option<Email>,
    /// The groups or roles the identity provider says they're in, from the connection's groups
    /// claim or attribute, for mapping to the application's roles.
    pub groups: Vec<String>,
    /// Everything the identity provider said about them: the ID token's claims for OpenID
    /// Connect, and for SAML `{"name_id", "name_id_format", "session_index", "attributes"}`, the
    /// attributes by name, each a list of values.
    pub raw: Value,
    /// OpenID Connect's tokens, for calling the identity provider's APIs as them, `None` for
    /// SAML. Encrypt them before storing them.
    pub token: Option<Token>,
    /// The page on this site they were on before being sent to sign in.
    pub intended_url: Option<String>,
}

impl SsoUser {
    /// Their email address, if the identity provider says it verified it.
    ///
    /// Only link an existing account by it within the organization whose identity provider this
    /// is, and for its own domains: another organization's admin could send any address.
    #[must_use]
    pub fn verified_email(&self) -> Option<&str> {
        self.email
            .as_ref()
            .filter(|email| email.verified)
            .map(|email| email.address.as_str())
    }

    /// A redirect to the page they were on before signing in, or to `fallback`, such as `/`. It
    /// works on SAML's callback too, which has no session to keep the page in.
    ///
    /// ```no_run
    /// # fn example(user: laravel_sso::SsoUser) -> laravel::http::Redirect {
    /// user.redirect_intended("/dashboard")
    /// # }
    /// ```
    pub fn redirect_intended(&self, fallback: impl Into<String>) -> Redirect {
        Redirect::to(self.intended_url.clone().unwrap_or_else(|| fallback.into()))
    }
}
