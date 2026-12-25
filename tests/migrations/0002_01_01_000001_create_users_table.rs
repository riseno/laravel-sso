use laravel::db::Transaction;

// The application's users, with `laravel new`'s `u64` keys: laravel-organization's provider needs
// a user model, for the `organization` feature's tests.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("email").unique();
            table.timestamp("email_verified_at").nullable();
            table.string("password");
            table.remember_token();
            table.timestamps();
        })
        .await
}
