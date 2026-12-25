use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::support::fetch;

/// An OpenID Connect identity provider, such as Okta, Microsoft Entra ID, Google Workspace,
/// Keycloak or ZITADEL: its issuer, and the client the tenant registered there.
///
/// ```
/// use laravel_sso::{ClientAuth, Oidc};
///
/// let okta = Oidc::new("https://acme.okta.com", "0oa1c9xk2", "client-secret")
///     .scopes(["groups"])                          // beyond openid, email and profile
///     .groups_claim("groups")                      // the default
///     .client_auth(ClientAuth::ClientSecretPost);  // when the client sends its secret in the form
/// ```
///
/// The endpoints and signing keys come from the issuer's discovery document,
/// `{issuer}/.well-known/openid-configuration`, which must name the same issuer. The secret is
/// stored encrypted with the application's key, and never in `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Oidc {
    /// The issuer exactly as the identity provider names itself in its discovery document and ID
    /// tokens, such as `https://acme.okta.com` or `https://login.microsoftonline.com/{tenant}/v2.0`.
    pub issuer: String,
    /// The client ID the identity provider gave the application.
    pub client_id: String,
    #[serde(skip)]
    pub(crate) client_secret: String,
    /// Scopes asked for beyond `openid`, `email` and `profile`, such as `groups`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// The ID token's claim that lists the user's groups: `groups` unless set.
    #[serde(default = "groups")]
    pub groups_claim: String,
    /// How the client sends its secret to the token endpoint.
    #[serde(default)]
    pub client_auth: ClientAuth,
}

fn groups() -> String {
    "groups".to_owned()
}

/// How the client authenticates at the token endpoint (OpenID Connect Core 9). Each identity
/// provider's client is registered with one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    /// The client ID and secret in an `Authorization: Basic` header, as most identity providers
    /// expect by default.
    #[default]
    ClientSecretBasic,
    /// The client ID and secret in the form body.
    ClientSecretPost,
}

impl Oidc {
    /// An identity provider by its issuer, with the client ID and secret registered there.
    ///
    /// ```
    /// let google = laravel_sso::Oidc::new("https://accounts.google.com", "1234.apps.googleusercontent.com", "secret");
    /// ```
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            scopes: Vec::new(),
            groups_claim: groups(),
            client_auth: ClientAuth::default(),
        }
    }

    /// Asks for these scopes as well as `openid`, `email` and `profile`.
    ///
    /// ```
    /// let okta = laravel_sso::Oidc::new("https://acme.okta.com", "id", "secret").scopes(["groups"]);
    /// ```
    #[must_use]
    pub fn scopes<S: Into<String>>(mut self, scopes: impl IntoIterator<Item = S>) -> Self {
        self.scopes.extend(scopes.into_iter().map(Into::into));
        self
    }

    /// Reads the user's groups from this claim of the ID token, such as `roles` for Entra ID's
    /// app roles, or ZITADEL's `urn:zitadel:iam:org:project:roles`, whose keys are the roles.
    ///
    /// ```
    /// let entra = laravel_sso::Oidc::new("https://login.microsoftonline.com/tenant/v2.0", "id", "secret").groups_claim("roles");
    /// ```
    #[must_use]
    pub fn groups_claim(mut self, claim: impl Into<String>) -> Self {
        self.groups_claim = claim.into();
        self
    }

    /// Sends the client's secret this way, as the identity provider's client is registered.
    ///
    /// ```
    /// use laravel_sso::{ClientAuth, Oidc};
    ///
    /// let keycloak = Oidc::new("https://id.example.com/realms/acme", "app", "secret").client_auth(ClientAuth::ClientSecretPost);
    /// ```
    #[must_use]
    pub fn client_auth(mut self, auth: ClientAuth) -> Self {
        self.client_auth = auth;
        self
    }

    /// Every scope a sign-in asks for.
    pub(crate) fn scope(&self) -> String {
        let mut scopes = vec!["openid", "email", "profile"];
        for scope in &self.scopes {
            if !scopes.contains(&scope.as_str()) {
                scopes.push(scope);
            }
        }
        scopes.join(" ")
    }

    /// Refuses settings that can't sign anyone in, before they're saved.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let invalid = |field, reason: &str| Error::InvalidSettings {
            field,
            reason: reason.to_owned(),
        };
        fetch::check(&self.issuer)?;
        if self.issuer.contains(['?', '#']) {
            return Err(invalid(
                "issuer",
                "an issuer has no query or fragment: take it from the discovery document's `issuer`",
            ));
        }
        if self.client_id.trim().is_empty() || self.client_id.len() > 255 {
            return Err(invalid("client_id", "it must be 1 to 255 characters"));
        }
        if self.client_secret.is_empty() {
            return Err(invalid(
                "client_secret",
                "it's empty: give the secret the identity provider made for the client",
            ));
        }
        if self
            .scopes
            .iter()
            .any(|scope| scope.is_empty() || scope.contains(char::is_whitespace))
        {
            return Err(invalid(
                "scopes",
                "a scope is one word: give each on its own, as `.scopes([\"groups\", \"offline_access\"])`",
            ));
        }
        if self.groups_claim.trim().is_empty() {
            return Err(invalid(
                "groups_claim",
                "it's empty: name the claim, or leave it out for `groups`",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for Oidc {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Oidc")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("scopes", &self.scopes)
            .field("groups_claim", &self.groups_claim)
            .field("client_auth", &self.client_auth)
            .finish()
    }
}
