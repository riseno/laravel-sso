//! A connection after it's made: its lists, its changes and its deletion.

use std::future::IntoFuture;

use laravel::db;
use laravel::model::update;
use laravel::time::Timestamp;

use crate::events::{ConnectionDeleted, ConnectionUpdated};
use crate::models::connection::ConnectionRow;
use crate::models::identity::IdentityRow;
use crate::{Connection, Driver, Error, Settings, Status};

impl Connection {
    /// Every connection in the current organization, whatever its status, the oldest first: for
    /// the admin's pages.
    ///
    /// # Errors
    ///
    /// laravel-organization's `NoCurrentOrganization` outside an organization, with the feature,
    /// and the database's.
    pub async fn all() -> laravel::Result<Vec<Self>> {
        list(ConnectionRow::in_organization()?).await
    }

    /// The active connections in the current organization, the oldest first: the sign-in page's
    /// buttons.
    ///
    /// ```no_run
    /// # async fn example() -> laravel::Result<()> {
    /// for connection in laravel_sso::Connection::active().await? {
    ///     println!("Sign in with {}: /sso/{}/redirect", connection.name, connection.id);
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`all`](Self::all)'s.
    pub async fn active() -> laravel::Result<Vec<Self>> {
        list(ConnectionRow::in_organization()?.filter(ConnectionRow::status.eq(Status::Active)))
            .await
    }

    /// Changes its settings, as the admin's edit form does. A form doesn't show the stored
    /// secret, so an empty one keeps it, at the same issuer: another issuer needs it again, as
    /// the next sign-in would send it there. The connection keeps its status, and is untested
    /// again: [`tested_at`](Self::tested_at) is `None` until [`check`](Self::check) passes. A
    /// sign-in under way at an issuer it no longer names fails at the callback.
    ///
    /// ```no_run
    /// # use laravel_sso::{Connection, Oidc};
    /// # async fn example(mut connection: Connection) -> laravel::Result<()> {
    /// connection.update(Oidc::new("https://acme.okta.com", "0oa1c9xk2", "")).await?; // the same secret
    /// connection.check().await?;
    /// # Ok(()) }
    /// ```
    ///
    /// Its links to people stay while its subjects are the same identity provider's: a new
    /// client, certificate or attribute for their names keeps them. Another issuer or entity ID,
    /// another protocol, or a SAML subject read from elsewhere deletes them, as `dana` there
    /// needn't be `dana` here, and people link again as they sign in.
    ///
    /// # Errors
    ///
    /// [`Connection::create`]'s for the settings, [`Error::InvalidSettings`] for an empty secret
    /// at another issuer, [`Error::ConnectionNotFound`] once it's deleted, and the database's.
    pub async fn update(&mut self, settings: impl Into<Settings>) -> laravel::Result<()> {
        let mut settings = settings.into();
        let mut secret_moves = false;
        match &mut settings {
            Settings::Oidc(oidc) => {
                if let Settings::Oidc(stored) = &self.settings
                    && oidc.client_secret.is_empty()
                {
                    secret_moves = oidc.issuer != stored.issuer;
                    oidc.client_secret.clone_from(&stored.client_secret);
                }
            }
            // The key it signs requests with stays, as the identity provider has its certificate...
            Settings::Saml(saml) => {
                if let Settings::Saml(stored) = &self.settings
                    && saml.sp_private_key.is_none()
                {
                    saml.sp_private_key.clone_from(&stored.sp_private_key);
                    saml.sp_certificate.clone_from(&stored.sp_certificate);
                }
            }
        }
        settings.validate()?;
        if secret_moves {
            return Err(Error::InvalidSettings {
                field: "client_secret",
                reason: "another issuer needs the client secret again: give it with the new issuer"
                    .to_owned(),
            }
            .into());
        }
        let (config, secrets) = settings.split()?;
        let (id, moved) = (self.id, subjects(&self.settings) != subjects(&settings));
        self.save(db::transaction(async |_| {
            let updated =
                update!(ConnectionRow::in_organization()?.filter(ConnectionRow::id.eq(id)) {
                    driver: settings.driver(),
                    config,
                    secrets,
                    tested_at: None::<Timestamp>,
                })
                .await?;
            if moved {
                IdentityRow::in_organization()?
                    .filter(IdentityRow::connection_id.eq(id))
                    .delete()
                    .await?;
            }
            Ok(updated)
        }))
        .await
    }

    /// Changes what the sign-in page calls it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSettings`] for a name that's empty or over 255 characters,
    /// [`Error::ConnectionNotFound`] once it's deleted, and the database's.
    pub async fn rename(&mut self, name: impl Into<String>) -> laravel::Result<()> {
        let name = valid_name(name.into())?;
        self.save(
            update!(ConnectionRow::in_organization()?.filter(ConnectionRow::id.eq(self.id)) {
                name,
            }),
        )
        .await
    }

    /// Deletes it, with its sign-ins under way, the SAML assertions it has seen and the links to
    /// its users: an identity provider set up again is a new connection, which no one is linked
    /// to yet.
    ///
    /// # Errors
    ///
    /// [`Error::ConnectionNotFound`] once it's deleted, and the database's.
    pub async fn delete(self) -> laravel::Result<()> {
        let deleted = ConnectionRow::in_organization()?
            .filter(ConnectionRow::id.eq(self.id))
            .delete()
            .await?;
        if deleted == 0 {
            return Err(Error::ConnectionNotFound {
                connection: self.id,
            }
            .into());
        }
        ConnectionDeleted {
            organization_id: self.organization_id,
            connection_id: self.id,
        }
        .dispatch()
        .await
    }

    /// Runs the update of its row, reads it back as stored, and tells the listeners.
    async fn save(
        &mut self,
        update: impl IntoFuture<Output = laravel::Result<u64>>,
    ) -> laravel::Result<()> {
        if update.await? == 0 {
            return Err(Error::ConnectionNotFound {
                connection: self.id,
            }
            .into());
        }
        *self = Self::find_or_fail(self.id).await?;
        ConnectionUpdated {
            organization_id: self.organization_id,
            connection_id: self.id,
        }
        .dispatch()
        .await
    }
}

/// Whose subjects the settings sign people in by: the protocol, the identity provider, and for
/// SAML the attribute read in place of the NameID.
fn subjects(settings: &Settings) -> (Driver, &str, Option<&str>) {
    match settings {
        Settings::Oidc(oidc) => (Driver::Oidc, &oidc.issuer, None),
        Settings::Saml(saml) => (
            Driver::Saml,
            &saml.entity_id,
            saml.subject_attribute.as_deref(),
        ),
    }
}

async fn list(query: db::Builder<ConnectionRow>) -> laravel::Result<Vec<Connection>> {
    let rows = query.order_by(ConnectionRow::id).get().await?;
    rows.into_iter().map(Connection::from_row).collect()
}

/// What the sign-in page calls a connection: 1 to 255 characters.
pub(super) fn valid_name(name: String) -> Result<String, Error> {
    if name.trim().is_empty() || name.len() > 255 {
        return Err(Error::InvalidSettings {
            field: "name",
            reason: "it must be 1 to 255 characters".to_owned(),
        });
    }
    Ok(name)
}
