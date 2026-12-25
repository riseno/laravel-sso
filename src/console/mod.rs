//! The commands: `sso:prune`, scheduled hourly, and `sso:check`, daily.

mod check;
mod prune;

use std::future::IntoFuture;

use laravel::console::clap;
use laravel::container::Registrar;

/// Register the commands and their schedule.
pub(crate) fn register(app: &mut Registrar) {
    app.commands().add::<prune::Prune>();
    app.commands().add::<check::Check>();
    app.schedule().command("sso:prune").hourly();
    app.schedule().command("sso:check").daily();
}

/// The organizations a command runs in: every one, or with the `organization` feature, the one
/// `--organization` names.
#[derive(clap::Args)]
struct Organizations {
    /// Only the organization with this slug.
    #[cfg(feature = "organization")]
    #[arg(long)]
    organization: Option<String>,
}

impl Organizations {
    /// What `work` returns in each organization, run in it as `execute` does, so its rows are in
    /// reach, in its own database when it has one.
    #[cfg(feature = "organization")]
    async fn each<T, F>(&self, work: impl Fn() -> F) -> laravel::Result<Vec<T>>
    where
        F: IntoFuture<Output = laravel::Result<T>>,
    {
        use laravel_organization::Organization;

        let slug = self.organization.as_deref();
        let organizations = Organization::query()
            .when_some(slug, |query, slug| {
                query.filter(Organization::slug.eq(slug))
            })
            .order_by(Organization::id)
            .get()
            .await?;
        if let Some(slug) = slug
            && organizations.is_empty()
        {
            return Err(laravel::Error::msg(format!(
                "No organization has the slug `{slug}`."
            )));
        }
        let mut done = Vec::with_capacity(organizations.len());
        for organization in organizations {
            done.push(organization.execute(&work).await?);
        }
        Ok(done)
    }

    #[cfg(not(feature = "organization"))]
    async fn each<T, F>(&self, work: impl Fn() -> F) -> laravel::Result<Vec<T>>
    where
        F: IntoFuture<Output = laravel::Result<T>>,
    {
        Ok(vec![work().await?])
    }
}
