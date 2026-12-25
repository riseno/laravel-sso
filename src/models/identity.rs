//! Who each identity provider's user is in the application: `sso_identities` links a connection's
//! subject to any model, by its morph name and its key as text, so the next sign-in finds them
//! however their email has changed.

use std::future::Future;

use laravel::db;
use laravel::model::{Model, create, model, update};
use laravel::str::Uuid;
use laravel::time::Timestamp;
use serde_json::Value;

use crate::integrations::organization::{in_reach, organization};
use crate::{Connection, Error, SsoUser};

/// A row of `sso_identities`.
#[cfg_attr(
    feature = "organization",
    laravel_organization::belongs_to_organization
)]
#[model(table = "sso_identities")]
pub(crate) struct IdentityRow {
    pub id: u64,
    #[default]
    pub organization_id: i64,
    pub connection_id: Uuid,
    pub subject: String,
    pub user_type: String,
    pub user_id: String,
    pub email: Option<String>,
    pub claims: Option<Value>,
    pub last_login_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A link from an identity provider's user to one of the application's: the connection and its
/// subject, and the model's morph name and key.
///
/// ```no_run
/// use laravel::model::model;
/// use laravel_sso::prelude::*;
///
/// #[model]
/// pub struct Member {
///     pub id: i64,
///     pub email: String,
/// }
///
/// impl HasSsoIdentities for Member {}
///
/// # async fn find_or_create(user: &SsoUser) -> laravel::Result<Member> { todo!() }
/// # async fn example(user: SsoUser) -> laravel::Result<()> {
/// let member = match Identity::linked(&user, Member::query()).await? {
///     Some(member) => member,
///     None => {
///         let member = find_or_create(&user).await?; // by verified email, or a new one
///         Identity::link(&user, &member).await?;
///         member
///     }
/// };
/// # Ok(()) }
/// ```
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Identity {
    pub id: u64,
    pub organization_id: i64,
    pub connection_id: Uuid,
    /// Their ID at the identity provider: OpenID Connect's `sub`, or the SAML subject.
    pub subject: String,
    /// The model's morph name, such as `member`.
    pub user_type: String,
    /// The model's key, as text.
    pub user_id: String,
    /// The email address the identity provider sent at the last sign-in.
    pub email: Option<String>,
    /// Everything the identity provider said about them at the last sign-in:
    /// [`SsoUser::raw`].
    pub claims: Option<Value>,
    /// When they last signed in through the link.
    pub last_login_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl From<IdentityRow> for Identity {
    fn from(row: IdentityRow) -> Self {
        Self {
            id: row.id,
            organization_id: row.organization_id,
            connection_id: row.connection_id,
            subject: row.subject,
            user_type: row.user_type,
            user_id: row.user_id,
            email: row.email,
            claims: row.claims,
            last_login_at: row.last_login_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

impl Identity {
    /// The model the identity provider's user is linked to, read with `query`, the one the
    /// application reads that model with: `Member::scoped()` for a model that belongs to a
    /// laravel-organization organization, `User::query()` for one that doesn't. It stamps the
    /// link with the sign-in's time, email and claims. `None` when they aren't linked, or are
    /// linked to another kind of model, or to one that's gone or out of the query's reach.
    ///
    /// # Errors
    ///
    /// The query's, laravel-organization's `NoCurrentOrganization` outside an organization, with
    /// the feature, and the database's.
    pub async fn linked<M: HasSsoIdentities>(
        user: &SsoUser,
        query: db::Builder<M>,
    ) -> laravel::Result<Option<M>> {
        let Some(row) = IdentityRow::in_organization()?
            .filter(
                IdentityRow::connection_id.eq(user.connection_id)
                    & IdentityRow::subject.eq(&user.id),
            )
            .first()
            .await?
        else {
            return Ok(None);
        };
        let Some(model) = find(&row, query).await? else {
            return Ok(None);
        };
        update!(IdentityRow::in_organization()?.filter(IdentityRow::id.eq(row.id)) {
            email: email(user),
            claims: Some(user.raw.clone()),
            last_login_at: Some(Timestamp::from(laravel::now())),
        })
        .await?;
        Ok(Some(model))
    }

    /// Links the identity provider's user to `model`, so [`linked`](Self::linked) finds it at
    /// their next sign-in. Linking them to the model they're linked to already does nothing. A
    /// link to a model of the same kind that's gone, as one deleted since, moves to `model`: the
    /// person is back, as a new member.
    ///
    /// # Errors
    ///
    /// [`Error::IdentityTaken`] when they're linked to another model that's there, out of
    /// `linked`'s query's reach or not, or to another kind of model,
    /// [`Error::ConnectionNotFound`] for a user who signed in at another organization's
    /// connection, laravel-organization's `NoCurrentOrganization` outside an organization, with
    /// the feature, and the database's.
    pub async fn link<M: HasSsoIdentities>(user: &SsoUser, model: &M) -> laravel::Result<Self> {
        let organization_id = organization()?;
        if user.organization_id != organization_id {
            return Err(Error::ConnectionNotFound {
                connection: user.connection_id,
            }
            .into());
        }
        let (user_type, user_id) = key(model);
        // The row that wins a race of two links, whichever it is, on any server...
        let row = IdentityRow::first_or_create(
            IdentityRow::organization_id.eq(organization_id)
                & IdentityRow::connection_id.eq(user.connection_id)
                & IdentityRow::subject.eq(&user.id),
            create!(IdentityRow {
                connection_id: user.connection_id,
                subject: &user.id,
                user_type: &user_type,
                user_id: &user_id,
                email: email(user),
                claims: Some(user.raw.clone()),
                last_login_at: Some(Timestamp::from(laravel::now())),
            }),
        )
        .await?;
        if row.user_type == user_type && row.user_id == user_id {
            return Ok(row.into());
        }
        let taken = || Error::IdentityTaken {
            connection: user.connection_id,
            subject: user.id.clone(),
        };
        if row.user_type != user_type || exists::<M>(&row.user_id).await? {
            return Err(taken().into());
        }
        // Unless another request moved it first...
        let moved = update!(IdentityRow::in_organization()?.filter(IdentityRow::id.eq(row.id) & IdentityRow::user_id.eq(&row.user_id)) {
            user_id: &user_id,
            email: email(user),
            claims: Some(user.raw.clone()),
            last_login_at: Some(Timestamp::from(laravel::now())),
        })
        .await?;
        match Self::find(row.id).await? {
            Some(identity) if moved == 1 => Ok(identity),
            _ => Err(taken().into()),
        }
    }

    /// The link with this ID in the current organization, as an admin's page names it.
    ///
    /// ```no_run
    /// # async fn example(id: u64) -> laravel::Result<()> {
    /// if let Some(identity) = laravel_sso::Identity::find(id).await? {
    ///     identity.unlink().await?;
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// laravel-organization's `NoCurrentOrganization` outside an organization, with the feature,
    /// and the database's.
    pub async fn find(id: u64) -> laravel::Result<Option<Self>> {
        let row = IdentityRow::in_organization()?
            .filter(IdentityRow::id.eq(id))
            .first()
            .await?;
        Ok(row.map(Self::from))
    }

    /// Removes the link, as an account page's "Disconnect" button does: their next sign-in finds
    /// no one linked.
    ///
    /// ```no_run
    /// # use laravel_sso::HasSsoIdentities;
    /// # async fn example(member: impl HasSsoIdentities, id: u64) -> laravel::Result<()> {
    /// if let Some(identity) = member.sso_identities().await?.into_iter().find(|identity| identity.id == id) {
    ///     identity.unlink().await?;
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// laravel-organization's `NoCurrentOrganization` outside an organization, with the feature,
    /// and the database's.
    pub async fn unlink(self) -> laravel::Result<()> {
        IdentityRow::in_organization()?
            .filter(IdentityRow::id.eq(self.id))
            .delete()
            .await?;
        Ok(())
    }
}

/// A model the application signs people in as, such as a member or a user, with any key: `i64`,
/// `u64`, `Uuid` or `String`. Implement it with an empty `impl`:
///
/// ```no_run
/// use laravel::model::model;
/// use laravel_sso::HasSsoIdentities;
///
/// #[model]
/// pub struct Member {
///     pub id: i64,
///     pub email: String,
/// }
///
/// impl HasSsoIdentities for Member {}
/// ```
pub trait HasSsoIdentities: Model {
    /// Its links to identity providers' users in the current organization, the oldest first, for
    /// an account page.
    ///
    /// ```no_run
    /// # async fn example(member: impl laravel_sso::HasSsoIdentities) -> laravel::Result<()> {
    /// for identity in member.sso_identities().await? {
    ///     println!("{} at {}", identity.subject, identity.connection_id);
    /// }
    /// # Ok(()) }
    /// ```
    fn sso_identities(&self) -> impl Future<Output = laravel::Result<Vec<Identity>>> + Send {
        let (user_type, user_id) = key(self);
        async move {
            let rows = IdentityRow::in_organization()?
                .filter(IdentityRow::user_type.eq(user_type) & IdentityRow::user_id.eq(user_id))
                .order_by(IdentityRow::id)
                .get()
                .await?;
            Ok(rows.into_iter().map(Identity::from).collect())
        }
    }
}

impl Connection {
    /// Its links to people, the oldest first, for the admin's page: whoever they're linked to,
    /// so one to a model that's gone can be found and unlinked too.
    ///
    /// ```no_run
    /// # async fn example(connection: laravel_sso::Connection) -> laravel::Result<()> {
    /// for identity in connection.identities().await? {
    ///     println!("{} is {} {}", identity.subject, identity.user_type, identity.user_id);
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::ConnectionNotFound`] for another organization's, and the database's.
    pub async fn identities(&self) -> laravel::Result<Vec<Identity>> {
        in_reach(self)?;
        let rows = IdentityRow::in_organization()?
            .filter(IdentityRow::connection_id.eq(self.id))
            .order_by(IdentityRow::id)
            .get()
            .await?;
        Ok(rows.into_iter().map(Identity::from).collect())
    }
}

/// The model's morph name and key, as a link names it.
fn key<M: Model>(model: &M) -> (String, String) {
    (M::META.morph.to_owned(), M::META.key.get(model).to_string())
}

/// The model the link names, read with `query`.
async fn find<M: Model>(row: &IdentityRow, query: db::Builder<M>) -> laravel::Result<Option<M>> {
    if row.user_type != M::META.morph {
        return Ok(None);
    }
    let Some(id) = parse_key::<M>(&row.user_id) else {
        return Ok(None);
    };
    let found = query.find(id).await?;
    // Only the model whose key is `user_id` as written, whatever the model's table's collation
    // matched...
    Ok(found.filter(|model| key(model).1 == row.user_id))
}

/// Whether the model of kind `M` with the key `user_id` is there, in any organization, whatever
/// the application reads it with: a link's model is gone once its row is.
async fn exists<M: Model>(user_id: &str) -> laravel::Result<bool> {
    let Some(id) = parse_key::<M>(user_id) else {
        return Ok(false);
    };
    // `M::query()`, which laravel-rust 0.5.0 has no public name for in code generic over `M`...
    let query = laravel::model::__query::<M>().find(id);
    #[cfg(feature = "organization")]
    let found = laravel_organization::without_organization_scope(query).await?;
    #[cfg(not(feature = "organization"))]
    let found = query.await?;
    Ok(found.is_some())
}

/// A link's `user_id` as `M`'s key: a UUID or a string as it is, and a number as JSON.
fn parse_key<M: Model>(user_id: &str) -> Option<M::Key> {
    serde_json::from_value(Value::String(user_id.to_owned()))
        .or_else(|_| serde_json::from_str(user_id))
        .ok()
}

fn email(user: &SsoUser) -> Option<String> {
    user.email.as_ref().map(|email| email.address.clone())
}
