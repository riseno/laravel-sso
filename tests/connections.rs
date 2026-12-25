//! A connection after it's made: its settings changed, keeping the stored secret, renamed, listed,
//! and deleted with everything it had.

mod common;

use common::*;
use std::collections::HashSet;

use laravel::event;
use laravel_sso::events::{ConnectionDeleted, ConnectionUpdated};
use laravel_sso::prelude::*;
use laravel_sso::{ClientAuth, Settings, Status};

impl HasSsoIdentities for User {}

#[tokio::test]
async fn an_update_without_a_secret_keeps_the_stored_one() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let http = cluster.app().scope(async || idp.fake()).await;
    let events = cluster.app().scope(async || event::fake()).await;
    let mut connection = cluster.connection(&idp).await;
    cluster
        .on(0, async || connection.check().await)
        .await
        .unwrap();

    // The edit form sends no secret, and the way the client sends it now...
    let edited = Oidc::new(&idp.issuer, &idp.client_id, "")
        .scopes(["groups"])
        .client_auth(ClientAuth::ClientSecretPost);
    cluster
        .on(0, async || connection.update(edited).await)
        .await
        .unwrap();
    let Settings::Oidc(oidc) = &connection.settings else {
        panic!("{:?}", connection.settings)
    };
    assert_eq!(oidc.client_auth, ClientAuth::ClientSecretPost);
    assert_eq!(connection.status, Status::Active);
    assert_eq!(connection.tested_at, None, "untested again");
    events
        .assert_dispatched_where::<ConnectionUpdated>(|event| event.connection_id == connection.id);
    cluster.sign_in(&connection, &idp).await.assert_ok();
    http.assert_sent(|request| {
        request.url() == "https://idp.example.com/token"
            && String::from_utf8_lossy(request.body())
                .contains("client_secret=s3cr3t%2B%2F%3D%3A%25")
    });

    // ...and a new secret replaces it.
    let rotated = Oidc::new(&idp.issuer, &idp.client_id, "rotated").scopes(["groups"]);
    cluster
        .on(0, async || connection.update(rotated).await)
        .await
        .unwrap();
    cluster
        .sign_in(&connection, &idp)
        .await
        .assert_error_where(|error: &Error| {
            error.code() == "sso.provider" && error.hint().contains("`invalid_client`")
        });
}

#[tokio::test]
async fn an_update_is_checked_before_it_s_saved() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let mut connection = cluster.connection(&idp).await;

    let unsafe_issuer = Oidc::new("http://idp.example.com", &idp.client_id, "");
    let refused = error(
        cluster
            .on(0, async || connection.update(unsafe_issuer).await)
            .await,
    );
    assert_eq!(refused.code(), "sso.unsafe_url");
    let stored = cluster
        .on(0, async || Connection::find_or_fail(connection.id).await)
        .await
        .unwrap();
    assert_eq!(stored, connection);
}

#[tokio::test]
async fn a_changed_issuer_voids_the_sign_ins_under_way() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let mut connection = cluster.connection(&idp).await;

    let redirect = cluster.redirect(&connection, None).await;
    let callback = idp.approve(&redirect);
    let moved = Oidc::new("https://login.example.com", &idp.client_id, "");
    cluster
        .on(0, async || connection.update(moved).await)
        .await
        .unwrap();
    let response = cluster.get(0, callback).with_cookies_from(&redirect).await;
    response
        .assert_forbidden()
        .assert_error_where(|error: &Error| {
            error.code() == "sso.invalid_state" && error.hint().contains("issuer changed")
        });
}

#[tokio::test]
async fn connections_are_renamed_and_listed() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let events = cluster.app().scope(async || event::fake()).await;
    let (mut okta, entra) = (
        cluster.connection(&idp).await,
        cluster.connection(&idp).await,
    );
    let draft = cluster
        .on(0, async || Connection::create("Draft", idp.oidc()).await)
        .await
        .unwrap();

    cluster
        .on(0, async || okta.rename("Okta (EU)").await)
        .await
        .unwrap();
    assert_eq!(okta.name, "Okta (EU)");
    events.assert_dispatched_where::<ConnectionUpdated>(|event| event.connection_id == okta.id);
    for name in [String::new(), " ".to_owned(), "x".repeat(256)] {
        let refused = error(cluster.on(0, async || okta.rename(name).await).await);
        assert!(
            matches!(refused, Error::InvalidSettings { field: "name", .. }),
            "{refused:?}"
        );
    }

    let (all, active) = cluster
        .on(0, async || {
            Ok((Connection::all().await?, Connection::active().await?))
        })
        .await
        .unwrap();
    let ids = |connections: &[Connection]| -> HashSet<_> {
        connections.iter().map(|connection| connection.id).collect()
    };
    assert_eq!(ids(&all), HashSet::from([okta.id, entra.id, draft.id]));
    assert_eq!(ids(&active), HashSet::from([okta.id, entra.id]));
    assert!(all.iter().any(|connection| connection.name == "Okta (EU)"));
}

#[tokio::test]
async fn deleting_a_connection_deletes_its_sign_ins_assertions_and_links() {
    let cluster = identity_cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let events = cluster.app().scope(async || event::fake()).await;
    let (connection, other) = (
        cluster.connection(&idp).await,
        cluster.connection(&idp).await,
    );
    for (at, name) in [(&connection, "Dana"), (&other, "Fox")] {
        let sso = cluster.sso_user(at, &idp).await;
        let person = cluster.app().scope(async || user(name).await).await;
        cluster
            .on(0, async || Identity::link(&sso, &person).await)
            .await
            .unwrap();
        cluster.redirect(at, None).await.assert_redirect();
        cluster
            .app()
            .scope(async || replay(at, "2027-01-04T09:05:00Z").await)
            .await;
    }
    let counts = async || {
        cluster
            .app()
            .scope(async || {
                [
                    rows("sso_logins").await,
                    rows("sso_replays").await,
                    rows("sso_identities").await,
                ]
            })
            .await
    };
    assert_eq!(counts().await, [2, 2, 2]);

    let deleted = connection.clone();
    cluster
        .on(0, async || deleted.delete().await)
        .await
        .unwrap();
    assert_eq!(counts().await, [1, 1, 1], "the other connection's stay");
    events
        .assert_dispatched_where::<ConnectionDeleted>(|event| event.connection_id == connection.id);
    let found = cluster
        .on(0, async || Connection::find(connection.id).await)
        .await
        .unwrap();
    assert_eq!(found, None);
    let again = connection.clone();
    assert_eq!(
        error(cluster.on(0, async || again.delete().await).await),
        Error::ConnectionNotFound {
            connection: connection.id
        }
    );
}

/// An edit form's SAML settings, made afresh, keep the key the connection signs requests with, as
/// the identity provider has its certificate, and a new entity ID voids the sign-ins under way.
#[tokio::test]
async fn a_saml_update_keeps_the_signing_key_and_voids_sign_ins_at_the_old_entity_id() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let mut connection = cluster
        .saml_connection(idp.saml().sign_requests(true))
        .await;
    let certificate = saml(&connection)
        .sp_certificate
        .clone()
        .expect("a certificate");
    let under_way = cluster.redirect(&connection, None).await;

    let edited = idp.saml().sign_requests(true).groups_attribute("memberOf");
    cluster
        .on(0, async || connection.update(edited).await)
        .await
        .unwrap();
    assert_eq!(
        saml(&connection).sp_certificate.as_ref(),
        Some(&certificate)
    );
    assert_eq!(
        saml(&connection).groups_attribute.as_deref(),
        Some("memberOf")
    );
    let redirect = cluster.redirect(&connection, None).await;
    signed_by(&redirect, &certificate).expect("signed with the same key");
    cluster
        .post_answer(&idp.approve(&redirect), &redirect)
        .await
        .assert_ok();

    let mut moved = idp.clone();
    moved.entity_id = "https://idp.example.test/moved".to_owned();
    cluster
        .on(0, async || connection.update(moved.saml()).await)
        .await
        .unwrap();
    refused(
        &cluster
            .post_answer(&idp.approve(&under_way), &under_way)
            .await,
        "sso.invalid_state",
        "identity provider changed",
    );
}
