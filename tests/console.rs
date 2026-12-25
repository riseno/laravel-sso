//! The commands: `sso:prune` deleting the sign-ins and assertions that expired, in every
//! organization, and `sso:check` checking every active connection and reporting the failures.

mod common;

use common::*;
use laravel::testing::prelude::*;
use laravel_sso::prelude::*;

/// How `sso:check` names a connection: in its organization, with the feature.
fn named(name: &str, connection: &Connection) -> String {
    #[cfg(feature = "organization")]
    return format!("acme: {name} ({})", connection.id);
    #[cfg(not(feature = "organization"))]
    format!("{name} ({})", connection.id)
}

#[tokio::test]
async fn sso_prune_deletes_what_expired_in_every_organization() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;

    // A sign-in left at 09:00, an assertion that expired at 09:05 and one good until 10:00, and,
    // at 09:11, a sign-in under way...
    cluster.redirect(&connection, None).await.assert_redirect();
    cluster
        .app()
        .scope(async || {
            replay(&connection, "2027-01-04T09:05:00Z").await;
            replay(&connection, "2027-01-04T10:00:00Z").await;
        })
        .await;
    cluster.travel_to("2027-01-04T09:11:00Z");
    cluster.redirect(&connection, None).await.assert_redirect();
    // ...and in another organization, an assertion that expired too.
    #[cfg(feature = "organization")]
    let elsewhere = cluster
        .app()
        .scope(async || {
            let globex = organization("Globex").await;
            let elsewhere = globex
                .execute(async || Connection::create("Globex IdP", idp.oidc()).await)
                .await
                .unwrap();
            replay(&elsewhere, "2027-01-04T09:05:00Z").await;
            elsewhere
        })
        .await;
    #[cfg(feature = "organization")]
    let pruned = "Sign-ins pruned: 1. Assertions pruned: 2.";
    #[cfg(not(feature = "organization"))]
    let pruned = "Sign-ins pruned: 1. Assertions pruned: 1.";

    cluster
        .app()
        .command("sso:prune")
        .await
        .assert_successful()
        .assert_error_output_contains(pruned);
    let left = async || {
        cluster
            .app()
            .scope(async || [rows("sso_logins").await, rows("sso_replays").await])
            .await
    };
    assert_eq!(left().await, [1, 1]);
    cluster
        .app()
        .command("sso:prune")
        .await
        .assert_error_output_contains("Sign-ins pruned: 0. Assertions pruned: 0.");

    // One organization alone...
    #[cfg(feature = "organization")]
    {
        cluster
            .app()
            .scope(async || {
                replay(&connection, "2027-01-04T09:10:00Z").await;
                replay(&elsewhere, "2027-01-04T09:10:00Z").await;
            })
            .await;
        cluster
            .app()
            .command("sso:prune --organization globex")
            .await
            .assert_successful()
            .assert_error_output_contains("Assertions pruned: 1.");
        assert_eq!(left().await, [1, 2], "Acme's are left");
        cluster
            .app()
            .command("sso:prune --organization nowhere")
            .await
            .assert_failed()
            .assert_error_output_contains("No organization has the slug `nowhere`.");
    }
}

#[tokio::test]
async fn sso_check_checks_every_active_connection_and_reports_the_failures() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let working = cluster.connection(&idp).await;
    let (gone, draft) = cluster
        .on(0, async || {
            let gone = Oidc::new("https://gone.example.com", "acme-app", "secret");
            let mut connection = Connection::create("Gone IdP", gone.clone()).await?;
            connection.activate().await?;
            Ok((connection, Connection::create("Draft IdP", gone).await?))
        })
        .await
        .unwrap();
    let tested_at = async |connection: &Connection| {
        cluster
            .on(0, async || Connection::find_or_fail(connection.id).await)
            .await
            .unwrap()
            .tested_at
    };

    cluster
        .app()
        .command("sso:check")
        .await
        .assert_failed()
        .assert_error_output_contains(&format!(
            "{}: its discovery document at https://gone.example.com/.well-known/openid-configuration",
            named("Gone IdP", &gone)
        ))
        .assert_error_output_contains("check the issuer")
        .assert_error_output_contains("Connections checked: 2. Failed: 1. Warnings: 0.")
        .assert_error_output_contains("1 of 2 connections failed their check.")
        .assert_error_output_missing("Draft IdP");
    assert_eq!(tested_at(&working).await, Some(NOW.parse().unwrap()));
    assert_eq!(tested_at(&gone).await, None);
    assert_eq!(tested_at(&draft).await, None);

    // One connection, whatever its status...
    cluster
        .app()
        .command(&format!("sso:check --connection {}", working.id))
        .await
        .assert_successful()
        .assert_error_output_contains("Connections checked: 1. Failed: 0. Warnings: 0.");
    cluster
        .app()
        .command(&format!("sso:check --connection {}", draft.id))
        .await
        .assert_failed()
        .assert_error_output_contains(&named("Draft IdP", &draft));
    let unknown = laravel::str::uuid7();
    cluster
        .app()
        .command(&format!("sso:check --connection {unknown}"))
        .await
        .assert_failed()
        .assert_error_output_contains(&format!("No connection has the ID {unknown}."));
}

#[tokio::test]
async fn the_commands_are_scheduled() {
    let cluster = cluster().await;

    let list = cluster.app().command("schedule:list").await;
    list.assert_successful();
    for (task, every) in [("sso:prune", "0 * * * *"), ("sso:check", "0 0 * * *")] {
        assert!(
            list.output()
                .lines()
                .any(|line| line.starts_with(task) && line.contains(every)),
            "{}",
            list.output()
        );
    }
}

#[tokio::test]
async fn sso_check_checks_saml_and_openid_connect_connections_alike() {
    let cluster = saml_cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let oidc = cluster.connection(&idp).await;
    let saml = cluster.saml_connection(SamlIdp::new().saml()).await;
    let expired = cluster
        .saml_connection(SamlIdp::valid_until(2027, 1, 1).saml())
        .await;
    let expiring = cluster
        .saml_connection(SamlIdp::valid_until(2027, 1, 18).saml())
        .await;

    cluster
        .app()
        .command("sso:check")
        .await
        .assert_failed()
        .assert_error_output_contains(&format!(
            "{}: its signing certificate expired on 2027-01-01: add the identity provider's new one to the connection",
            named("Acme SAML", &expired)
        ))
        .assert_error_output_contains(&format!(
            "{}: its signing certificate expires on 2027-01-18: add the identity provider's new one to the connection",
            named("Acme SAML", &expiring)
        ))
        .assert_error_output_contains("Connections checked: 4. Failed: 1. Warnings: 1.");
    let tested = cluster
        .on(0, async || {
            let mut tested = Vec::new();
            for connection in [&oidc, &saml, &expired] {
                tested.push(Connection::find_or_fail(connection.id).await?.tested_at);
            }
            Ok(tested)
        })
        .await
        .unwrap();
    let now = Some(NOW.parse().unwrap());
    assert_eq!(tested, [now, now, None]);
}
