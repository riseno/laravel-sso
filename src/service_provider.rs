use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::Json;
use serde_json::json;

use crate::Error;
use crate::support::fetch::IdpClient;

laravel::db::migrations!(fn package_migrations = "database/migrations");

/// The package's migrations, the `sso_*` tables, which the provider registers. With
/// laravel-organization's database for each organization, add them to each organization's too,
/// where its connections are, beside the application's own: each `.migrations(..)` adds to those
/// before.
///
/// ```no_run
/// # #[cfg(feature = "organization")]
/// # fn example(tenant_migrations: fn() -> laravel::db::Migrations) {
/// let isolation = laravel_organization::DatabasePerOrganization::new()
///     .migrations(tenant_migrations())
///     .migrations(laravel_sso::migrations());
/// # }
/// ```
#[must_use]
pub fn migrations() -> laravel::db::Migrations {
    package_migrations()
}

/// Registers single sign-on: the `sso_*` migrations, a JSON body for the package's [`Error`]s,
/// and the commands `sso:prune`, scheduled hourly, and `sso:check`, daily.
///
/// ```no_run
/// use laravel::Application;
/// use laravel_sso::SsoServiceProvider;
///
/// let app = Application::configure().with_providers(|providers| {
///     providers.add(SsoServiceProvider::new());
/// });
/// # let _ = app;
/// ```
#[derive(Clone, Debug, Default)]
pub struct SsoServiceProvider {
    settings: Settings,
}

impl SsoServiceProvider {
    /// The provider. Identity providers must be on the public internet, over https.
    ///
    /// ```
    /// let provider = laravel_sso::SsoServiceProvider::new();
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Lets identity providers be on `localhost`, a private network or plain http, as one in
    /// Docker is in development. Keep it off in production: each tenant's admin types the
    /// addresses the server then fetches, and could point them at its own network.
    ///
    /// ```
    /// let provider = laravel_sso::SsoServiceProvider::new().allow_local_idps(cfg!(debug_assertions));
    /// ```
    #[must_use]
    pub fn allow_local_idps(mut self, allow: bool) -> Self {
        self.settings.allow_local_idps = allow;
        self
    }

    /// The path of the route the identity provider sends people back to, on the host they
    /// started at: `/sso/{connection}/callback` unless set, `{connection}` the connection's ID.
    /// Register this URL at the identity provider as the redirect URI, or the ACS URL for SAML.
    ///
    /// ```
    /// let provider = laravel_sso::SsoServiceProvider::new().callback_path("/auth/sso/{connection}/callback");
    /// ```
    #[must_use]
    pub fn callback_path(mut self, path: impl Into<String>) -> Self {
        self.settings.callback_path = path.into();
        self
    }
}

impl ServiceProvider for SsoServiceProvider {
    fn config(&self, config: &mut Config, _env: &Env) {
        config.set(self.settings.clone());
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(package_migrations());
        app.instance(IdpClient::new(self.settings.allow_local_idps));
        crate::console::register(app);
        // The short message and the code for a client, the hint for the developer alone...
        app.errors().render(|error: &Error, request, status| {
            if !request.expects_json() {
                return None;
            }
            let mut body = json!({ "message": error.to_string(), "code": error.code() });
            if laravel::config().app.debug {
                body["hint"] = json!(error.hint());
            }
            Some((status, Json(body)))
        });
    }
}

/// What the provider was given.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub(crate) allow_local_idps: bool,
    pub(crate) callback_path: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            allow_local_idps: false,
            callback_path: "/sso/{connection}/callback".to_owned(),
        }
    }
}

/// The provider's settings, or the defaults when it isn't registered.
pub(crate) fn settings() -> Settings {
    laravel::config()
        .get::<Settings>()
        .cloned()
        .unwrap_or_default()
}
