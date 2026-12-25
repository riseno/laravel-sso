//! Many servers on one database: a sign-in started at one server finishes at another, the same
//! callback sent to three at once signs in once, and with a cache store they share, the servers
//! fetch the issuer's discovery document and keys once between them, and its keys again once a
//! minute at most.

mod common;

use common::*;
use laravel::event::{self, EventFake};
use laravel::http::client::HttpFake;
use laravel::testing::TestResponse;
use laravel_sso::events::LoginSucceeded;
use laravel_sso::prelude::*;

laravel::db::migrations!(fn cache_migrations = "tests/cache-migrations");

/// The identity provider, faked on every server, as each server's HTTP client is its own.
async fn fakes(cluster: &Cluster, idp: &Idp) -> Vec<HttpFake> {
    let mut fakes = Vec::new();
    for app in &cluster.apps {
        fakes.push(app.scope(async || idp.fake()).await);
    }
    fakes
}

/// How many requests to `path` the servers sent between them.
fn sent(fakes: &[HttpFake], path: &str) -> usize {
    fakes
        .iter()
        .map(|fake| {
            fake.sent()
                .iter()
                .filter(|request| request.url().ends_with(path))
                .count()
        })
        .sum()
}

/// A whole sign-in at server `i`.
async fn sign_in_at(
    cluster: &Cluster,
    i: usize,
    connection: &Connection,
    idp: &Idp,
) -> TestResponse {
    let redirect = cluster
        .get(i, format!("/sso/{}/redirect", connection.id))
        .await;
    cluster
        .get(i, idp.approve(&redirect))
        .with_cookies_from(&redirect)
        .await
}

#[tokio::test]
async fn a_sign_in_started_at_one_server_finishes_at_another() {
    let cluster = cluster_with(2, |url, _| application(url, SsoServiceProvider::new())).await;
    let idp = Idp::new();
    let _fakes = fakes(&cluster, &idp).await;
    let connection = cluster.connection(&idp).await;

    let redirect = cluster.redirect(&connection, None).await;
    cluster
        .get(1, idp.approve(&redirect))
        .with_cookies_from(&redirect)
        .await
        .assert_ok()
        .assert_json_path("id", "00u-dana");
}

/// The callback claims its sign-in by deleting its row, which one server's delete does: the rest
/// find it gone, whichever wins.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn the_same_callback_at_three_servers_at_once_signs_in_once() {
    let cluster = cluster_with(3, |url, _| application(url, SsoServiceProvider::new())).await;
    let idp = Idp::new();
    let _fakes = fakes(&cluster, &idp).await;
    let mut events: Vec<EventFake> = Vec::new();
    for app in &cluster.apps {
        events.push(app.scope(async || event::fake()).await);
    }
    let connection = cluster.connection(&idp).await;

    for round in 0..5 {
        let redirect = cluster.redirect(&connection, None).await;
        let callback = idp.approve(&redirect);
        let tasks: Vec<_> = (0..3)
            .map(|i| {
                let request = cluster.get(i, &callback).with_cookies_from(&redirect);
                tokio::spawn(async move { request.await })
            })
            .collect();
        let mut signed_in = 0;
        for task in tasks {
            let response = task.await.expect("a request panicked");
            if response.status() == 200 {
                signed_in += 1;
            } else {
                response
                    .assert_forbidden()
                    .assert_error_where(|error: &Error| error.code() == "sso.invalid_state");
            }
        }
        assert_eq!(signed_in, 1, "round {round}");
    }
    let succeeded: usize = events
        .iter()
        .map(|events| events.dispatched::<LoginSucceeded>().len())
        .sum();
    assert_eq!(succeeded, 5);
}

/// The JWKS throttle is a `cache::add`, so a store the servers share holds them all to one
/// fetch a minute; with each server's own `memory` store, each would fetch once a minute.
#[tokio::test]
async fn with_a_shared_cache_the_servers_fetch_the_keys_once_a_minute_between_them() {
    let cluster = cluster_with(3, |url, _| {
        application(url, SsoServiceProvider::new())
            .with_env("CACHE_STORE", "database")
            .with_migrations(cache_migrations())
    })
    .await;
    let idp = Idp::new();
    let fakes = fakes(&cluster, &idp).await;
    let connection = cluster.connection(&idp).await;

    for i in 0..3 {
        sign_in_at(&cluster, i, &connection, &idp).await.assert_ok();
    }
    assert_eq!(sent(&fakes, "/openid-configuration"), 1);
    assert_eq!(sent(&fakes, "/jwks"), 1);

    // Tokens signed with a key no one has seen: one server fetches the keys again, and the others
    // don't within the minute...
    idp.sign_with_unpublished("key-2");
    for i in 0..3 {
        sign_in_at(&cluster, i, &connection, &idp)
            .await
            .assert_forbidden()
            .assert_error_where(|error: &Error| error.code() == "sso.invalid_token");
    }
    assert_eq!(sent(&fakes, "/jwks"), 2);

    // ...and once it's over, the first to see the key fetches it for them all.
    idp.publish_all();
    cluster.travel_to("2027-01-04T09:01:01Z");
    for i in 0..3 {
        sign_in_at(&cluster, i, &connection, &idp).await.assert_ok();
    }
    assert_eq!(sent(&fakes, "/jwks"), 3);
}
