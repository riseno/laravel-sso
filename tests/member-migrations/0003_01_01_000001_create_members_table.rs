use laravel::db::Transaction;

// Each organization's members in the shared database, who sign in with laravel-organization's
// `MemberAuth` once single sign-on says who they are.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("members", |table| {
            table.id();
            table.big_integer("organization_id");
            table.string("email");
            table.string("password");
            table.remember_token();
            table.unique(["organization_id", "email"]);
        })
        .await
}
