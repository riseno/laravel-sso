use laravel::db::schema::Blueprint;
use laravel::db::{Driver, Transaction};

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    // `organization_id` is 0 outside an organization. With a database for each organization,
    // these tables are in each organization's, and reference only each other.
    let exact_collation = match tx.driver() {
        Driver::MySql => Some("utf8mb4_0900_bin"),
        Driver::MariaDb => Some("utf8mb4_nopad_bin"),
        _ => None,
    };
    // Each organization's identity providers, the secrets encrypted with the application's key.
    tx.schema()
        .create("sso_connections", |table| {
            exact(table, exact_collation);
            table.uuid("id").primary();
            table.big_integer("organization_id").default(0);
            table.string("name");
            table.string("driver").length(10);
            table.string("status").length(20);
            table.json("config");
            table.text("secrets").nullable();
            table.timestamp("tested_at").nullable();
            table.timestamp("activated_at").nullable();
            table.timestamps();
            table.index(["organization_id", "status"]);
        })
        .await?;
    // Sign-ins between the redirect and the callback, by the SHA-256 of their state.
    tx.schema()
        .create("sso_logins", |table| {
            exact(table, exact_collation);
            table.string("id").length(64).primary();
            table.big_integer("organization_id").default(0);
            table
                .foreign_uuid("connection_id")
                .references("sso_connections")
                .cascade_on_delete();
            table.string("browser").length(64);
            table.text("payload");
            table.text("intended_url").nullable();
            table.timestamp("expires_at");
            table.timestamp("created_at");
            table.index("expires_at");
        })
        .await?;
    // SAML assertions used for a sign-in, by the SHA-256 of their connection and ID, kept while
    // they could still be accepted.
    tx.schema()
        .create("sso_replays", |table| {
            exact(table, exact_collation);
            table.string("id").length(64).primary();
            table.big_integer("organization_id").default(0);
            table
                .foreign_uuid("connection_id")
                .references("sso_connections")
                .cascade_on_delete();
            table.timestamp("expires_at");
            table.timestamp("created_at");
            table.index("expires_at");
        })
        .await?;
    // Who each identity provider's user is in the application: any model, by its morph name and
    // its key as text.
    tx.schema()
        .create("sso_identities", |table| {
            exact(table, exact_collation);
            table.id();
            table.big_integer("organization_id").default(0);
            table
                .foreign_uuid("connection_id")
                .references("sso_connections")
                .cascade_on_delete();
            table.string("subject");
            table.string("user_type").length(100);
            table.string("user_id");
            table.string("email").nullable();
            table.json("claims").nullable();
            table.timestamp("last_login_at").nullable();
            table.timestamps();
            // Named, as MySQL takes at most 64 characters...
            table
                .unique(["connection_id", "subject"])
                .name("sso_identities_subject_unique");
            table
                .index(["user_type", "user_id"])
                .name("sso_identities_user_index");
        })
        .await
}

/// Text compares as it's written: MySQL's default collation ignores case and accents, which would
/// make the subjects `Dana` and `dana`, two people at an identity provider, one. Every table, as a
/// foreign key's column has the collation of the one it references.
fn exact(table: &mut Blueprint, collation: Option<&str>) {
    if let Some(collation) = collation {
        table.charset("utf8mb4");
        table.collation(collation);
    }
}
