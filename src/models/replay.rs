//! SAML assertions used for a sign-in, kept while they could still be accepted, so each works
//! once, on any server.

use laravel::model::{create, model};
use laravel::str::Uuid;
use laravel::time::Timestamp;

use crate::Error;
use crate::integrations;
use crate::support::token;

/// A row of `sso_replays`.
#[cfg_attr(
    feature = "organization",
    laravel_organization::belongs_to_organization
)]
#[model(table = "sso_replays")]
pub(crate) struct ReplayRow {
    /// The SHA-256 of the connection's ID and the assertion's, as hex.
    pub id: String,
    #[default]
    pub organization_id: i64,
    pub connection_id: Uuid,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
}

/// Uses the connection's assertion with this ID for a sign-in, until `expires_at`: only one
/// sign-in does, on any server, and the rest are [`Error::Replayed`].
pub(crate) async fn claim(
    connection: Uuid,
    assertion: &str,
    expires_at: Timestamp,
) -> laravel::Result<()> {
    let id = token::hash(&format!("{connection}:{assertion}"));
    // In a savepoint inside a transaction, as a request's is under row-level security, which the
    // failed insert would otherwise abort on PostgreSQL...
    let used = laravel::db::transaction(async |_| {
        create!(ReplayRow {
            id,
            connection_id: connection,
            expires_at,
        })
        .await
    })
    .await;
    match used {
        Ok(_) => {
            integrations::organization::keep_writes();
            Ok(())
        }
        Err(error) if laravel::db::is_unique_violation(&error) => {
            Err(Error::Replayed { connection }.into())
        }
        Err(error) => Err(error),
    }
}
