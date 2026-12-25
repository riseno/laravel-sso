use std::fmt;
use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::Enum;
use laravel::crypt::Encrypted;
use laravel::db;
use laravel::http::{Redirect, Request};
use laravel::model::{create, model, update};
use laravel::str::Uuid;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events::{
    ConnectionActivated, ConnectionCreated, ConnectionDisabled, LoginFailed, LoginSucceeded,
};
use crate::integrations::organization::{in_reach, organization};
use crate::models::login::LoginRow;
use crate::{Error, Oidc, Saml, SsoUser, oidc, saml};

/// The protocol a connection signs people in with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Driver {
    /// OpenID Connect: the authorization code flow, with PKCE.
    Oidc,
    /// A SAML 2.0 service provider: an AuthnRequest out, a signed assertion posted back.
    Saml,
}

impl fmt::Display for Driver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Oidc => "oidc",
            Self::Saml => "saml",
        })
    }
}

/// Where a connection stands. Only an active one signs people in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Being set up: [`check`](Connection::check) it, then [`activate`](Connection::activate) it.
    Draft,
    /// Signing people in.
    Active,
    /// Turned off: no one signs in with it until it's activated again.
    Disabled,
}

/// What a connection signs in with, and how. Each protocol's settings convert into it, so
/// `Connection::create` takes them as they are.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Settings {
    Oidc(Oidc),
    Saml(Saml),
}

impl From<Oidc> for Settings {
    fn from(oidc: Oidc) -> Self {
        Self::Oidc(oidc)
    }
}

impl From<Saml> for Settings {
    fn from(saml: Saml) -> Self {
        Self::Saml(saml)
    }
}

impl Settings {
    /// The protocol.
    #[must_use]
    pub fn driver(&self) -> Driver {
        match self {
            Self::Oidc(_) => Driver::Oidc,
            Self::Saml(_) => Driver::Saml,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Oidc(oidc) => oidc.validate(),
            Self::Saml(saml) => saml.validate(),
        }
    }

    /// The settings as stored: the JSON of those that aren't secret, and the secrets.
    pub(crate) fn split(&self) -> laravel::Result<(Value, Secrets)> {
        match self {
            Self::Oidc(oidc) => Ok((
                serde_json::to_value(oidc)?,
                Secrets {
                    client_secret: Some(oidc.client_secret.clone()),
                    ..Secrets::default()
                },
            )),
            Self::Saml(saml) => {
                let saml = saml.with_signing_key()?;
                Ok((
                    serde_json::to_value(&saml)?,
                    Secrets {
                        sp_private_key: saml.sp_private_key,
                        ..Secrets::default()
                    },
                ))
            }
        }
    }

    fn join(driver: Driver, config: &Value, secrets: Option<&Secrets>) -> laravel::Result<Self> {
        match driver {
            Driver::Oidc => {
                let mut oidc: Oidc = serde_json::from_value(config.clone())?;
                oidc.client_secret = secrets
                    .and_then(|secrets| secrets.client_secret.clone())
                    .unwrap_or_default();
                Ok(Self::Oidc(oidc))
            }
            Driver::Saml => {
                let mut saml: Saml = serde_json::from_value(config.clone())?;
                saml.sp_private_key = secrets.and_then(|secrets| secrets.sp_private_key.clone());
                Ok(Self::Saml(saml))
            }
        }
    }
}

/// The settings that are secret, stored encrypted with the application's key.
#[derive(Clone, Default, Serialize, Deserialize, db::Json)]
pub(crate) struct Secrets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// The PEM of the key a SAML connection signs its requests with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sp_private_key: Option<String>,
}

impl fmt::Debug for Secrets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secrets([redacted])")
    }
}

/// A row of `sso_connections`, which [`Connection`] reads.
#[cfg_attr(
    feature = "organization",
    laravel_organization::belongs_to_organization
)]
#[model(table = "sso_connections")]
pub(crate) struct ConnectionRow {
    pub id: Uuid,
    #[default]
    pub organization_id: i64,
    pub name: String,
    pub driver: Driver,
    pub status: Status,
    /// The settings that aren't secret.
    pub config: Value,
    #[serde(skip)]
    pub secrets: Option<Encrypted<Secrets>>,
    pub tested_at: Option<Timestamp>,
    pub activated_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// An identity provider that people sign in with: one organization's Okta, say, set up by its
/// admin at runtime and stored in the database. With the `organization` feature, a connection
/// belongs to the organization that was current when it was made, and the package's calls find
/// only the current organization's.
///
/// ```no_run
/// use laravel_sso::prelude::*;
///
/// # async fn example() -> laravel::Result<()> {
/// let mut okta = Connection::create("Okta", Oidc::new("https://acme.okta.com", "0oa1c9xk2", "secret")).await?;
/// okta.check().await?;      // discovery and signing keys, before anyone signs in
/// okta.activate().await?;
/// # Ok(()) }
/// ```
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Connection {
    pub id: Uuid,
    pub organization_id: i64,
    /// What the sign-in page calls it, such as `Okta`.
    pub name: String,
    pub status: Status,
    pub settings: Settings,
    /// When [`check`](Self::check) last passed.
    pub tested_at: Option<Timestamp>,
    pub activated_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Connection {
    pub(crate) fn from_row(row: ConnectionRow) -> laravel::Result<Self> {
        let settings = Settings::join(row.driver, &row.config, row.secrets.as_deref())?;
        Ok(Self {
            id: row.id,
            organization_id: row.organization_id,
            name: row.name,
            status: row.status,
            settings,
            tested_at: row.tested_at,
            activated_at: row.activated_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    /// Sets up an identity provider, as a draft: no one signs in with it until it's
    /// [activated](Self::activate).
    ///
    /// ```no_run
    /// # async fn example() -> laravel::Result<()> {
    /// use laravel_sso::{Connection, Oidc};
    ///
    /// let okta = Connection::create("Okta", Oidc::new("https://acme.okta.com", "0oa1c9xk2", "secret")).await?;
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSettings`] or [`Error::UnsafeUrl`] for settings that can't sign anyone
    /// in, such as an issuer that isn't https; laravel-organization's `NoCurrentOrganization`
    /// outside an organization, with the feature; and the database's.
    pub async fn create(
        name: impl Into<String>,
        settings: impl Into<Settings>,
    ) -> laravel::Result<Self> {
        organization()?;
        let name = super::lifecycle::valid_name(name.into())?;
        let settings = settings.into();
        settings.validate()?;
        let (config, secrets) = settings.split()?;
        let row = create!(ConnectionRow {
            id: laravel::str::uuid7(),
            name,
            driver: settings.driver(),
            status: Status::Draft,
            config,
            secrets,
        })
        .await?;
        ConnectionCreated {
            organization_id: row.organization_id,
            connection_id: row.id,
        }
        .dispatch()
        .await?;
        Self::from_row(row)
    }

    /// The connection with this ID in the current organization, whatever its status: for the
    /// admin's pages.
    ///
    /// # Errors
    ///
    /// laravel-organization's `NoCurrentOrganization` outside an organization, with the feature,
    /// and the database's.
    pub async fn find(id: Uuid) -> laravel::Result<Option<Self>> {
        let row = ConnectionRow::in_organization()?
            .filter(ConnectionRow::id.eq(id))
            .first()
            .await?;
        row.map(Self::from_row).transpose()
    }

    /// The connection with this ID in the current organization, or a `404`.
    ///
    /// # Errors
    ///
    /// [`Error::ConnectionNotFound`], and [`find`](Self::find)'s.
    pub async fn find_or_fail(id: Uuid) -> laravel::Result<Self> {
        Self::find(id)
            .await?
            .ok_or_else(|| Error::ConnectionNotFound { connection: id }.into())
    }

    /// The active connection with this ID in the current organization, or a `404`: for the
    /// sign-in routes, so a draft or disabled one signs no one in.
    ///
    /// ```no_run
    /// use laravel::prelude::*;
    /// use laravel::str::Uuid;
    /// use laravel_sso::Connection;
    ///
    /// pub async fn redirect(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    ///     Connection::find_active(id).await?.redirect(&request).await
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::ConnectionNotFound`], and [`find`](Self::find)'s.
    pub async fn find_active(id: Uuid) -> laravel::Result<Self> {
        Self::find(id)
            .await?
            .filter(|connection| connection.status == Status::Active)
            .ok_or_else(|| Error::ConnectionNotFound { connection: id }.into())
    }

    /// The protocol.
    #[must_use]
    pub fn driver(&self) -> Driver {
        self.settings.driver()
    }

    /// Lets people sign in with it.
    ///
    /// # Errors
    ///
    /// [`Error::ConnectionNotFound`] once it's deleted, and the database's.
    pub async fn activate(&mut self) -> laravel::Result<()> {
        self.set_status(Status::Active).await?;
        ConnectionActivated {
            organization_id: self.organization_id,
            connection_id: self.id,
        }
        .dispatch()
        .await
    }

    /// Stops people signing in with it. Their sign-ins under way fail at the callback, once it's
    /// activated again too.
    ///
    /// # Errors
    ///
    /// [`Error::ConnectionNotFound`] once it's deleted, and the database's.
    pub async fn disable(&mut self) -> laravel::Result<()> {
        self.set_status(Status::Disabled).await?;
        LoginRow::in_organization()?
            .filter(LoginRow::connection_id.eq(self.id))
            .delete()
            .await?;
        ConnectionDisabled {
            organization_id: self.organization_id,
            connection_id: self.id,
        }
        .dispatch()
        .await
    }

    async fn set_status(&mut self, status: Status) -> laravel::Result<()> {
        let now = Timestamp::from(laravel::now());
        let activated_at = if status == Status::Active {
            Some(now)
        } else {
            self.activated_at
        };
        let changed =
            update!(ConnectionRow::in_organization()?.filter(ConnectionRow::id.eq(self.id)) {
                status,
                activated_at,
            })
            .await?;
        if changed == 0 {
            return Err(Error::ConnectionNotFound {
                connection: self.id,
            }
            .into());
        }
        self.status = status;
        self.activated_at = activated_at;
        Ok(())
    }

    /// Checks that the identity provider can sign people in, as a "Test connection" button
    /// does: for OpenID Connect, its discovery document names the issuer and its endpoints are
    /// safe to call, and it publishes a signing key, fetched afresh; for SAML, one of its
    /// certificates hasn't expired. One that passes is kept as [`tested_at`](Self::tested_at),
    /// with a warning of what to do soon: a SAML connection's last certificate expiring within
    /// 30 days.
    ///
    /// ```no_run
    /// # async fn example(mut connection: laravel_sso::Connection) -> laravel::Result<()> {
    /// if let Some(warning) = connection.check().await? {
    ///     println!("It works, but {warning}");
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::CheckFailed`] saying what's wrong, [`Error::ConnectionNotFound`] for another
    /// organization's, and the database's.
    pub async fn check(&mut self) -> laravel::Result<Option<String>> {
        in_reach(self)?;
        let checked = match &self.settings {
            Settings::Oidc(settings) => oidc::check(settings).await?.map(|()| None),
            Settings::Saml(settings) => saml::check(settings),
        };
        let warning = checked.map_err(|reason| Error::CheckFailed {
            connection: self.id,
            reason,
        })?;
        let now = Timestamp::from(laravel::now());
        update!(ConnectionRow::in_organization()?.filter(ConnectionRow::id.eq(self.id)) {
            tested_at: Some(now),
        })
        .await?;
        self.tested_at = Some(now);
        Ok(warning)
    }

    /// Where to send the browser once the application has signed them out, so they're signed out
    /// at the identity provider too: OpenID Connect's end-session endpoint (RP-initiated logout),
    /// which sends them on to `back`, or `back` itself where the identity provider has none, as
    /// for SAML. `back` is a path on this site, such as `/login`, or a URL: register it at the
    /// identity provider as a post-logout redirect URI.
    ///
    /// ```no_run
    /// use laravel::http::{Redirect, Request};
    ///
    /// # async fn example(connection: laravel_sso::Connection, request: Request) -> laravel::Result<Redirect> {
    /// // Signed out of the application, then of the identity provider...
    /// Ok(Redirect::to(connection.logout_url(&request, "/login").await?))
    /// # }
    /// ```
    ///
    /// An Inertia visit can't follow a redirect to another site, so answer one with
    /// `inertia::location(url)`.
    ///
    /// # Errors
    ///
    /// [`Error::Provider`] when the identity provider's discovery document can't be fetched.
    pub async fn logout_url(&self, request: &Request, back: &str) -> laravel::Result<String> {
        let back = url::Url::parse(&request.origin())?.join(back)?.to_string();
        match &self.settings {
            Settings::Oidc(settings) => oidc::logout_url(self, settings, back).await,
            Settings::Saml(_) => Ok(back),
        }
    }

    /// Sends the browser to the identity provider to sign in, from the redirect route. The
    /// identity provider sends it back to `/sso/{connection}/callback` on the request's host,
    /// which `SsoServiceProvider::callback_path` changes. A connection that isn't active now is
    /// [`Error::ConnectionNotFound`], however it was read.
    ///
    /// ```no_run
    /// # async fn example(connection: laravel_sso::Connection, request: laravel::http::Request) -> laravel::Result<()> {
    /// let redirect = connection.redirect(&request).with([("login_hint", "dana@acme.com")]).await?;
    /// # Ok(()) }
    /// ```
    pub fn redirect<'a>(&'a self, request: &'a Request) -> PendingRedirect<'a> {
        PendingRedirect {
            connection: self,
            request,
            parameters: Vec::new(),
        }
    }

    /// The user the identity provider signed in, on the callback route: checked against the
    /// sign-in this browser started, and verified. Each sign-in's callback works once.
    ///
    /// ```no_run
    /// use laravel::prelude::*;
    /// use laravel::str::Uuid;
    /// use laravel_sso::Connection;
    ///
    /// pub async fn callback(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    ///     let user = Connection::find_active(id).await?.user(&request).await?;
    ///     // Find the member by user.connection_id and user.id, sign them in...
    ///     Ok(user.redirect_intended("/"))
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::ConnectionNotFound`] for a connection that isn't active now, however it was read,
    /// [`Error::InvalidState`] for a callback this browser's sign-in didn't start,
    /// [`Error::Denied`] when the user cancelled, [`Error::Provider`] when the identity provider
    /// fails, [`Error::InvalidToken`] for an ID token that fails verification,
    /// [`Error::InvalidResponse`] for a SAML response that does, [`Error::Replayed`] for a SAML
    /// assertion used before, and [`Error::MissingClaim`] when the identity provider doesn't say
    /// who the user is. Each dispatches [`LoginFailed`].
    pub async fn user(&self, request: &Request) -> laravel::Result<SsoUser> {
        let signed_in = match &self.settings {
            Settings::Oidc(settings) => oidc::user(self, settings, request).await,
            Settings::Saml(settings) => saml::user(self, settings, request).await,
        };
        match signed_in {
            Ok(user) => {
                LoginSucceeded {
                    organization_id: self.organization_id,
                    connection_id: self.id,
                    driver: self.driver(),
                    subject: user.id.clone(),
                }
                .dispatch()
                .await?;
                Ok(user)
            }
            Err(error) => {
                if let Some(refused) = Error::from_laravel(&error) {
                    // On one line: the hint has what the callback and the identity provider sent...
                    let hint = refused.hint().replace(char::is_control, " ");
                    tracing::warn!(connection = %self.id, code = refused.code(), "single sign-on refused: {hint}");
                    let failed = LoginFailed {
                        organization_id: self.organization_id,
                        connection_id: self.id,
                        code: refused.code().to_owned(),
                    };
                    if let Err(listener) = failed.dispatch().await {
                        tracing::error!("a LoginFailed listener failed: {listener}");
                    }
                }
                Err(error)
            }
        }
    }
}

/// A redirect to the identity provider, which [`Connection::redirect`] starts. Await it for the
/// `Redirect`.
#[must_use = "a pending redirect does nothing until it's awaited"]
pub struct PendingRedirect<'a> {
    pub(crate) connection: &'a Connection,
    pub(crate) request: &'a Request,
    pub(crate) parameters: Vec<(String, String)>,
}

impl PendingRedirect<'_> {
    /// Adds parameters to the identity provider's sign-in URL, such as OpenID Connect's
    /// `login_hint`, `prompt` or `domain_hint`. A SAML redirect has them after its signature,
    /// which doesn't cover them.
    ///
    /// # Panics
    ///
    /// Panics on a parameter the package sets itself: OpenID Connect's `client_id`,
    /// `redirect_uri`, `response_type`, `scope`, `state`, `nonce`, `code_challenge` and
    /// `code_challenge_method`, or SAML's `SAMLRequest`, `RelayState`, `SigAlg` and `Signature`.
    #[track_caller]
    pub fn with<K: Into<String>, V: Into<String>>(
        mut self,
        parameters: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        let reserved: &[&str] = match self.connection.settings {
            Settings::Oidc(_) => &oidc::RESERVED,
            Settings::Saml(_) => &saml::RESERVED,
        };
        for (name, value) in parameters {
            let name = name.into();
            assert!(
                !reserved.contains(&name.as_str()),
                "single sign-on sets the `{name}` parameter itself"
            );
            self.parameters.push((name, value.into()));
        }
        self
    }
}

impl<'a> IntoFuture for PendingRedirect<'a> {
    type Output = laravel::Result<Redirect>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            match &self.connection.settings {
                Settings::Oidc(settings) => oidc::redirect(&self, settings).await,
                Settings::Saml(settings) => saml::redirect(&self, settings).await,
            }
        })
    }
}

/// A redirect away from the application. An Inertia visit fetches in the background and can't
/// follow one to another site, so it gets a `409` with `X-Inertia-Location`, which Inertia's
/// client answers with a full page load.
pub(crate) fn leave_for(request: &Request, url: String) -> Redirect {
    if request.header("x-inertia").is_some() {
        return Redirect::to(url.clone())
            .status(409)
            .with_header("x-inertia-location", url);
    }
    Redirect::to(url)
}
