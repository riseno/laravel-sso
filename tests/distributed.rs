//! Many servers on one database: a sign-in started at one server finishes at another, the same
//! callback or SAML response sent to three at once signs in once, as does one SAML assertion
//! answering three sign-ins, and with a cache store they share, the servers fetch the issuer's
//! discovery document and keys once between them, and its keys again once a minute at most.

mod common;

use common::*;
use laravel::event::{self, EventFake};
use laravel::http::client::HttpFake;
use laravel::testing::{TestRequest, TestResponse};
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

/// The requests sent at once, each from a task of its own, as how each was answered: `ok`, or the
/// package's error code, in order.
async fn race(requests: Vec<TestRequest>) -> Vec<String> {
    let tasks: Vec<_> = requests
        .into_iter()
        .map(|request| tokio::spawn(async move { request.await }))
        .collect();
    let mut answers = Vec::new();
    for task in tasks {
        let response = task.await.expect("a request panicked");
        answers.push(match response.error().and_then(Error::from_laravel) {
            Some(error) => error.code().to_owned(),
            None => {
                response.assert_ok();
                "ok".to_owned()
            }
        });
    }
    answers.sort();
    answers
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
        let requests = (0..3)
            .map(|i| cluster.get(i, &callback).with_cookies_from(&redirect))
            .collect();
        assert_eq!(
            race(requests).await,
            ["ok", "sso.invalid_state", "sso.invalid_state"],
            "round {round}"
        );
    }
    let succeeded: usize = events
        .iter()
        .map(|events| events.dispatched::<LoginSucceeded>().len())
        .sum();
    assert_eq!(succeeded, 5);
}

/// The browser's POST of a SAML response, sent to three servers at once, signs in once, by the
/// sign-in's claim. One assertion answering three sign-ins, one at each server, signs in once
/// too: one server's insert into `sso_replays` has it, and the rest are `Replayed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_saml_response_or_assertion_raced_at_three_servers_signs_in_once() {
    let cluster = cluster_with(3, |url, _| saml_application(url, SsoServiceProvider::new())).await;
    let idp = SamlIdp::new();
    let mut events: Vec<EventFake> = Vec::new();
    for app in &cluster.apps {
        events.push(app.scope(async || event::fake()).await);
    }
    let connection = cluster.saml_connection(idp.saml()).await;

    for round in 0..5 {
        let redirect = cluster.redirect(&connection, None).await;
        let answer = idp.approve(&redirect);
        let requests = (0..3)
            .map(|i| {
                cluster
                    .post(i, &answer.acs)
                    .form(&answer.form)
                    .with_cookies_from(&redirect)
            })
            .collect();
        assert_eq!(
            race(requests).await,
            ["ok", "sso.invalid_state", "sso.invalid_state"],
            "round {round}"
        );

        let assertion = format!("_assertion-raced-{round}");
        let mut requests = Vec::new();
        for i in 0..3 {
            let redirect = cluster
                .get(i, format!("/sso/{}/redirect", connection.id))
                .await;
            let answer = idp.answer(&redirect, |sent| sent.id.clone_from(&assertion));
            requests.push(
                cluster
                    .post(i, &answer.acs)
                    .form(&answer.form)
                    .with_cookies_from(&redirect),
            );
        }
        assert_eq!(
            race(requests).await,
            ["ok", "sso.replayed", "sso.replayed"],
            "round {round}"
        );
    }
    let succeeded: usize = events
        .iter()
        .map(|events| events.dispatched::<LoginSucceeded>().len())
        .sum();
    assert_eq!(succeeded, 10);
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

/// Each application keeps its own connections to identity providers, as a connection is driven by
/// the runtime that opened it: of two applications in one process, as tests in parallel are, each
/// on its own runtime, neither sends a request over the other's, which fails as that runtime stops.
#[test]
fn each_application_keeps_its_own_connections_to_identity_providers() {
    use std::io::{BufRead, BufReader, Write};
    use std::time::Duration;

    // An identity provider that keeps each connection open, and is slow to answer on one it
    // answered before...
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/metadata", listener.local_addr().unwrap());
    let metadata = SamlIdp::new().metadata();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, metadata) = (stream.unwrap(), metadata.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut line, mut answered) = (String::new(), 0);
                while reader.read_line(&mut line).is_ok_and(|read| read > 0) {
                    if line == "\r\n" {
                        std::thread::sleep(Duration::from_secs(answered));
                        let head = format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
                            metadata.len()
                        );
                        stream.write_all(head.as_bytes()).unwrap();
                        stream.write_all(metadata.as_bytes()).unwrap();
                        answered += 1;
                    }
                    line.clear();
                }
            });
        }
    });
    let fetch = |runtime: &tokio::runtime::Runtime| {
        let app = laravel::Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(SsoServiceProvider::new().allow_local_idps(true));
            })
            .create();
        runtime.block_on(app.scope(async || Saml::from_metadata_url(&url).await.map(drop)))
    };

    // The first test's runtime goes on driving its connections, as while its test runs...
    let first = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    fetch(&first).unwrap();
    // ...and stops as it ends, while the second test fetches.
    let ending = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(first);
    });
    let second = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let fetched = fetch(&second);
    ending.join().unwrap();
    fetched.expect("fetched over the second application's own connection");
}
