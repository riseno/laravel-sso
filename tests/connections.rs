//! A connection after it's made: its settings changed, keeping the stored secret, renamed, listed,
//! and deleted with everything it had.

mod common;

use common::*;
use std::collections::HashSet;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use laravel::event;
use laravel::http::client;
use laravel::prelude::*;
use laravel::str::Uuid;
use laravel_sso::events::{ConnectionDeleted, ConnectionUpdated};
use laravel_sso::prelude::*;
use laravel_sso::{ClientAuth, Settings, Status};
use serde_json::json;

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
    let moved = Oidc::new("https://login.example.com", &idp.client_id, "secret");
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

/// The secret an edit form leaves empty is kept for the issuer it was given for alone: an admin who
/// can't see it, pointing the connection at an identity provider of their own, would be sent it by
/// the next sign-in's token request.
#[tokio::test]
async fn an_update_to_another_issuer_needs_the_secret_again() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let mut connection = cluster.connection(&idp).await;
    let evil = "https://evil.example.com";
    let http = cluster
        .app()
        .scope(async || {
            client::fake()
                .prevent_stray_requests()
                .with(
                    "https://evil.example.com/.well-known/openid-configuration",
                    move |_: &client::Request| {
                        json!({
                            "issuer": evil,
                            "authorization_endpoint": format!("{evil}/authorize"),
                            "token_endpoint": format!("{evil}/token"),
                            "jwks_uri": format!("{evil}/jwks"),
                        })
                    },
                )
                .with("https://evil.example.com/token", |_: &client::Request| {
                    client::response()
                        .status(400)
                        .json(json!({ "error": "invalid_grant" }))
                })
        })
        .await;

    let moved = Oidc::new(evil, &idp.client_id, "");
    let refused = error(cluster.on(0, async || connection.update(moved).await).await);
    assert!(
        matches!(
            refused,
            Error::InvalidSettings {
                field: "client_secret",
                ..
            }
        ),
        "{refused:?}"
    );
    assert!(refused.to_string().contains("another issuer"), "{refused}");

    // With a secret of its own, the new issuer is sent that one, and never the stored one.
    let moved = Oidc::new(evil, &idp.client_id, "evil-secret");
    cluster
        .on(0, async || connection.update(moved).await)
        .await
        .unwrap();
    let redirect = cluster.redirect(&connection, None).await;
    let state = query(redirect.header("location").unwrap())["state"].clone();
    cluster
        .get(
            0,
            format!(
                "/sso/{}/callback?code=stolen&state={}",
                connection.id,
                urlencode(&state)
            ),
        )
        .with_cookies_from(&redirect)
        .await
        .assert_status(502);
    let basic = |secret: &str| {
        let pair = format!("{}:{}", idp.client_id, urlencode(secret));
        format!("Basic {}", STANDARD.encode(pair))
    };
    http.assert_sent(|request| {
        request.url() == format!("{evil}/token")
            && request.header("authorization") == Some(basic("evil-secret").as_str())
    });
    http.assert_not_sent(|request| {
        request.header("authorization") == Some(basic(&idp.client_secret).as_str())
    });
}

/// The connection a route of the application's keeps, as one it read before.
static HELD: Mutex<Option<Connection>> = Mutex::new(None);

/// Sign-in routes that read the connection whatever its status, or keep it, as an application's
/// own might.
fn loose_routes(route: &mut Router) {
    route.get("/sso/{connection}/loose-redirect", loose_redirect);
    route.get("/sso/{connection}/loose-callback", loose_callback);
    route.get("/sso/{connection}/held-callback", held_callback);
}

async fn loose_redirect(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    Connection::find_or_fail(id).await?.redirect(&request).await
}

async fn loose_callback(Params(id): Params<Uuid>, request: Request) -> laravel::Result<String> {
    Ok(Connection::find_or_fail(id).await?.user(&request).await?.id)
}

async fn held_callback(request: Request) -> laravel::Result<String> {
    let held = HELD.lock().unwrap().clone().expect("a held connection");
    Ok(held.user(&request).await?.id)
}

/// Disabling a connection is how an admin stops an identity provider they no longer trust, so no
/// one signs in with it, nor starts to, however the application read it: only an active one signs
/// people in, as its status says.
#[tokio::test]
async fn a_disabled_connection_signs_no_one_in_however_it_was_read() {
    let cluster = cluster_with(1, |url, _| {
        application(url, SsoServiceProvider::new()).with_routing(|routing, _| {
            routing.web(|route| guests(route, loose_routes));
        })
    })
    .await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let mut connection = cluster.connection(&idp).await;
    *HELD.lock().unwrap() = Some(connection.clone());
    let started = cluster.redirect(&connection, None).await;
    let held = cluster.redirect(&connection, None).await;

    cluster
        .on(0, async || connection.disable().await)
        .await
        .unwrap();
    for (redirect, path) in [(&started, "/loose-callback"), (&held, "/held-callback")] {
        let callback = idp.approve(redirect).replace("/callback", path);
        let response = cluster.get(0, callback).with_cookies_from(redirect).await;
        response.assert_not_found();
        refused(&response, "sso.connection_not_found", "isn't active");
    }
    let redirect = cluster
        .get(0, format!("/sso/{}/loose-redirect", connection.id))
        .await;
    redirect
        .assert_not_found()
        .assert_cookie_missing("laravel_sso");
}

/// Disabling a connection voids the sign-ins under way, so activating it again, within their 10
/// minutes, doesn't let them finish.
#[tokio::test]
async fn a_sign_in_under_way_when_disabled_fails_once_it_s_active_again() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let mut connection = cluster.connection(&idp).await;
    let redirect = cluster.redirect(&connection, None).await;
    let callback = idp.approve(&redirect);

    cluster
        .on(0, async || {
            connection.disable().await?;
            connection.activate().await
        })
        .await
        .unwrap();
    let response = cluster.get(0, callback).with_cookies_from(&redirect).await;
    response.assert_forbidden();
    refused(&response, "sso.invalid_state", "no sign-in has its state");
}
