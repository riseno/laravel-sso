//! `sso:check`, scheduled daily.

use laravel::console::{Console, clap};
use laravel::str::Uuid;

use super::Organizations;
use crate::integrations::organization::slug;
use crate::{Connection, Error};

/// Check every active connection's identity provider, as `Connection::check` does, and report the
/// ones that fail, and the warnings of those that pass, so a rotated secret, a moved issuer or an
/// expiring certificate is found before people can't sign in.
#[derive(clap::Parser)]
#[command(name = "sso:check")]
pub(crate) struct Check {
    /// Only the connection with this ID, whatever its status.
    #[arg(long)]
    connection: Option<Uuid>,
    #[command(flatten)]
    organizations: Organizations,
}

/// What a check of one organization's connections found: how many it checked, what failed, and
/// what warned.
type Checked = (usize, Vec<String>, Vec<String>);

#[laravel::console::command]
impl Check {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let only = self.connection;
        let (mut total, mut failed, mut warned) = (0, Vec::new(), Vec::new());
        for (count, failures, warnings) in self.organizations.each(|| check(only)).await? {
            total += count;
            failed.extend(failures);
            warned.extend(warnings);
        }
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
        for warning in &warned {
            console.warn(warning);
        }
        console.info(format!(
            "Connections checked: {total}. Failed: {}. Warnings: {}.",
            failed.len(),
            warned.len()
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

/// Checks the current organization's active connections, or the one with the ID `only`.
async fn check(only: Option<Uuid>) -> laravel::Result<Checked> {
    let connections = match only {
        Some(id) => Connection::find(id).await?.into_iter().collect(),
        None => Connection::active().await?,
    };
    let total = connections.len();
    let (mut failed, mut warned) = (Vec::new(), Vec::new());
    for mut connection in connections {
        let (id, organization) = (connection.id, connection.organization_id);
        match connection.check().await {
            Ok(None) => {}
            Ok(Some(warning)) => {
                tracing::warn!(connection = %id, organization, "single sign-on check warned: {warning}");
                warned.push(format!("{}: {warning}", named(&connection)));
            }
            Err(error) => {
                // On one line: the reason has what the identity provider answered...
                let reason = match Error::from_laravel(&error) {
                    Some(Error::CheckFailed { reason, .. }) => reason.clone(),
                    Some(refused) => refused.hint(),
                    None => error.to_string(),
                }
                .replace(char::is_control, " ");
                tracing::warn!(connection = %id, organization, "single sign-on check failed: {reason}");
                failed.push(format!("{}: {reason}", named(&connection)));
            }
        }
    }
    Ok((total, failed, warned))
}

/// Whose connection a line is about: the organization's slug, with the feature, the connection's
/// name and its ID, such as `acme: Okta (01a2...)`.
fn named(connection: &Connection) -> String {
    let named = format!("{} ({})", connection.name, connection.id);
    match slug() {
        Some(slug) => format!("{slug}: {named}"),
        None => named,
    }
}
