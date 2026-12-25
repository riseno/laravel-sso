use laravel::db::Transaction;

// What an application's own migration does, as `laravel_sso::TABLES` shows.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    for table in laravel_sso::TABLES {
        laravel_organization::rls::enable(tx, table).await?;
    }
    Ok(())
}
