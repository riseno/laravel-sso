use laravel::db::Transaction;

// What an application's own migration does, as `laravel_sso::TABLES` shows, for the tables of
// the package's scoped models.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    for table in ["sso_connections", "sso_logins"] {
        laravel_organization::rls::enable(tx, table).await?;
    }
    Ok(())
}
