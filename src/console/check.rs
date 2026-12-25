//! `sso:check`, scheduled daily.

use laravel::console::{Console, clap};
use laravel::str::Uuid;

use super::Organizations;
use crate::{Connection, Error};

/// Check every active connection's identity provider, as `Connection::check` does, and report the
/// ones that fail, so a rotated secret, a moved issuer or an expiring certificate is found before
/// people can't sign in.
#[derive(clap::Parser)]
#[command(name = "sso:check")]
pub(crate) struct Check {
    /// Only the connection with this ID, whatever its status.
    #[arg(long)]
    connection: Option<Uuid>,
    #[command(flatten)]
    organizations: Organizations,
}

#[laravel::console::command]
impl Check {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let only = self.connection;
        let checked = self.organizations.each(|| check(only)).await?;
        let total: usize = checked.iter().map(|(count, _)| count).sum();
        let failed: Vec<String> = checked.into_iter().flat_map(|(_, failed)| failed).collect();
        if let Some(id) = only
            && total == 0
        {
            return Err(laravel::Error::msg(format!(
                "No connection has the ID {id}."
            )));
        }
        for failure in &failed {
            console.error(failure);
        }
        console.info(format!(
            "Connections checked: {total}. Failed: {}.",
            failed.len()
        ));
        if failed.is_empty() {
            return Ok(());
        }
        Err(laravel::Error::msg(format!(
            "{} of {total} connections failed their check.",
            failed.len()
        )))
    }
}

/// Checks the current organization's active connections, or the one with the ID `only`: how many
/// it checked, and what failed.
async fn check(only: Option<Uuid>) -> laravel::Result<(usize, Vec<String>)> {
    let connections = match only {
        Some(id) => Connection::find(id).await?.into_iter().collect(),
        None => Connection::active().await?,
    };
    let total = connections.len();
    let mut failed = Vec::new();
    for mut connection in connections {
        if let Err(error) = connection.check().await {
            // On one line: the hint has what the identity provider answered...
            let reason = Error::from_laravel(&error)
                .map_or_else(|| error.to_string(), Error::hint)
                .replace(char::is_control, " ");
            tracing::warn!(connection = %connection.id, organization = connection.organization_id, "single sign-on check failed: {reason}");
            failed.push(format!("{}: {reason}", connection.name));
        }
    }
    Ok((total, failed))
}
