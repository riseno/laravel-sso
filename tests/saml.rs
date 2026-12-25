//! SAML sign-ins through the routes, against a fake identity provider that signs with a key of
//! its own: the AuthnRequest, signed and not, the response posted to the ACS, its attributes, the
//! RelayState's binding to the browser and the connection, replays, IdP-initiated and unsigned
//! responses, metadata both ways, and the certificate check. The attack vectors are the unit
//! tests in `src/saml/response.rs`.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use laravel::event;
use laravel::http::client;
use laravel::testing::TestResponse;
use laravel_rust_saml2_core::{
    NAMEID_PERSISTENT, NAMEID_TRANSIENT, NAMEID_UNSPECIFIED, SignatureAlgorithm, X509Certificate,
};
use laravel_sso::Driver;
use laravel_sso::events::{LoginFailed, LoginSucceeded};
use laravel_sso::prelude::*;
use serde_json::{Value, json};

fn attributes(pairs: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
    pairs
        .iter()
        .map(|(name, values)| {
            (
                (*name).to_owned(),
                values.iter().map(|value| (*value).to_owned()).collect(),
            )
        })
        .collect()
}

#[tokio::test]
async fn people_sign_in_through_an_authn_request_and_a_signed_assertion() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let events = cluster.app().scope(async || event::fake()).await;
    let connection = cluster.saml_connection(idp.saml()).await;
    assert_eq!(connection.driver(), Driver::Saml);

    let redirect = cluster.redirect(&connection, None).await;
    redirect
        .assert_redirect()
        .assert_cookie_present("laravel_sso");
    let sent = query(redirect.header("location").unwrap());
    assert_eq!(sent["RelayState"].len(), 43);
    assert!(!sent.contains_key("Signature") && !sent.contains_key("SigAlg"));
    let request = idp.request(&redirect);
    assert_eq!(
        request.acs,
        format!("{ORIGIN}/sso/{}/callback", connection.id)
    );
    assert_eq!(
        request.issuer,
        format!("{ORIGIN}/sso/{}/metadata", connection.id)
    );
    for expected in [
        r#"Destination="https://idp.example.test/sso""#,
        r#"ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST""#,
        r#"IssueInstant="2027-01-04T09:00:00Z""#,
        r#"Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified""#,
    ] {
        assert!(
            request.xml.contains(expected),
            "{expected} in {}",
            request.xml
        );
    }
    assert!(
        !request.xml.contains("RequestedAuthnContext"),
        "{}",
        request.xml
    );
    let hinted = cluster
        .get(
            0,
            format!(
                "/sso/{}/redirect?login_hint=dana%40acme.test",
                connection.id
            ),
        )
        .await;
    assert_eq!(
        query(hinted.header("location").unwrap())["login_hint"],
        "dana@acme.test"
    );

    let signed_in = cluster
        .post_answer(&idp.approve(&redirect), &redirect)
        .await;
    signed_in.assert_ok().assert_json(json!({
        "connection": connection.id,
        "organization": connection.organization_id,
        "id": "admin@acme.test",
        "name": "Dana Scully",
        "email": "dana@acme.test",
        "verified_email": null,
        "groups": ["approvers", "requesters"],
        "access_token": null,
        "intended": null,
    }));
    let raw = &signed_in.json()["raw"];
    assert_eq!(
        raw["name_id_format"],
        laravel_rust_saml2_core::NAMEID_EMAIL_ADDRESS
    );
    assert_eq!(raw["attributes"]["displayName"], json!(["Dana Scully"]));
    events.assert_dispatched_where::<LoginSucceeded>(|event| {
        event.connection_id == connection.id
            && event.driver == Driver::Saml
            && event.subject == "admin@acme.test"
    });
    events.assert_not_dispatched::<LoginFailed>();
}

/// SAML has no word for an email the identity provider checked, and Keycloak or Auth0 assert one a
/// user signed up with as readily as one they proved, so an email counts as verified only at a
/// connection whose identity provider the admin says verifies every address it sends: otherwise
/// anyone who signs up there as `ceo@acme.test` is found as Acme's CEO by a link made by email.
#[tokio::test]
async fn a_saml_email_counts_as_verified_only_where_the_connection_trusts_it() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let untrusted = cluster.saml_connection(idp.saml()).await;
    let trusted = cluster.saml_connection(idp.saml().trust_emails(true)).await;
    assert!(saml(&trusted).trust_emails && !saml(&untrusted).trust_emails);

    let signed_in = cluster.saml_sign_in(&untrusted, &idp).await;
    signed_in
        .assert_ok()
        .assert_json_path("email", "dana@acme.test")
        .assert_json_path("verified_email", Value::Null);
    cluster
        .saml_sign_in(&trusted, &idp)
        .await
        .assert_ok()
        .assert_json_path("verified_email", "dana@acme.test");
}

/// The parameters a SAML redirect sets are its own: a second `RelayState` or `SAMLRequest` after
/// the signature, from an application that passes its query on, could be the one the identity
/// provider reads.
#[tokio::test]
async fn a_saml_redirect_s_own_parameters_can_t_be_added_again() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let connection = cluster
        .saml_connection(idp.saml().sign_requests(true))
        .await;

    for name in ["SAMLRequest", "RelayState", "SigAlg", "Signature"] {
        let response = cluster
            .get(0, format!("/sso/{}/redirect?{name}=forged", connection.id))
            .await;
        response.assert_server_error();
        assert!(response.header("location").is_none(), "{name}");
    }
    let hinted = cluster
        .get(
            0,
            format!("/sso/{}/redirect?domain_hint=acme.test", connection.id),
        )
        .await;
    assert_eq!(
        query(hinted.header("location").unwrap())["domain_hint"],
        "acme.test"
    );
}

#[tokio::test]
async fn the_user_comes_from_the_attributes_set_or_those_identity_providers_use() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let sign_in = async |connection: &Connection, change: &dyn Fn(&mut Assertion)| {
        let redirect = cluster.redirect(connection, None).await;
        cluster
            .post_answer(&idp.answer(&redirect, change), &redirect)
            .await
    };

    // Entra ID's attribute names, matched in any case, with an opaque persistent NameID...
    let connection = cluster.saml_connection(idp.saml()).await;
    let entra = sign_in(&connection, &|assertion| {
        assertion.name_id = "k2lAZp1sRYR3Fk0dpD9xLzkw".to_owned();
        assertion.name_id_format = NAMEID_PERSISTENT.to_owned();
        assertion.attributes = attributes(&[
            (
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/EmailAddress",
                &["dana@acme.test"],
            ),
            (
                "http://schemas.microsoft.com/identity/claims/displayname",
                &["Dana Scully"],
            ),
            (
                "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
                &["7f3c", "9a1e"],
            ),
        ]);
    })
    .await;
    entra.assert_ok();
    assert_eq!(entra.json()["id"], "k2lAZp1sRYR3Fk0dpD9xLzkw");
    assert_eq!(entra.json()["email"], "dana@acme.test");
    assert_eq!(entra.json()["name"], "Dana Scully");
    assert_eq!(entra.json()["groups"], json!(["7f3c", "9a1e"]));

    // ...an emailAddress NameID as the email, and none from an unspecified one...
    let bare = |format: &'static str| {
        move |assertion: &mut Assertion| {
            assertion.name_id_format = format.to_owned();
            assertion.attributes.clear();
        }
    };
    let by_name_id = sign_in(
        &connection,
        &bare(laravel_rust_saml2_core::NAMEID_EMAIL_ADDRESS),
    )
    .await;
    assert_eq!(by_name_id.json()["email"], "admin@acme.test");
    assert_eq!(by_name_id.json()["groups"], json!([]));
    let unspecified = sign_in(&connection, &bare(NAMEID_UNSPECIFIED)).await;
    assert_eq!(unspecified.json()["id"], "admin@acme.test");
    assert_eq!(unspecified.json()["email"], Value::Null);

    // ...or the attributes the connection names, the subject and the email required.
    let configured = cluster
        .saml_connection(
            idp.saml()
                .subject_attribute("objectid")
                .email_attribute("mail")
                .name_attribute("cn")
                .groups_attribute("memberOf"),
        )
        .await;
    let with = |pairs: &'static [(&'static str, &'static [&'static str])]| {
        move |assertion: &mut Assertion| assertion.attributes = attributes(pairs)
    };
    let signed_in = sign_in(
        &configured,
        &with(&[
            ("objectid", &["5ad0"]),
            ("mail", &["dana@acme.test"]),
            ("cn", &["Dana"]),
            ("memberOf", &["admins"]),
            ("groups", &["ignored"]),
        ]),
    )
    .await;
    signed_in.assert_ok();
    assert_eq!(signed_in.json()["id"], "5ad0");
    assert_eq!(signed_in.json()["name"], "Dana");
    assert_eq!(signed_in.json()["groups"], json!(["admins"]));
    let no_subject = sign_in(&configured, &with(&[("mail", &["dana@acme.test"])])).await;
    no_subject.assert_forbidden();
    refused(&no_subject, "sso.missing_claim", "sent no objectid");
    let no_email = sign_in(&configured, &with(&[("objectid", &["5ad0"])])).await;
    refused(&no_email, "sso.missing_claim", "sent no mail");
}

#[tokio::test]
async fn a_transient_name_id_signs_no_one_in() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let connection = cluster.saml_connection(idp.saml()).await;

    let redirect = cluster.redirect(&connection, None).await;
    let answer = idp.answer(&redirect, |assertion| {
        assertion.name_id = "_1f6e3c0b9a".to_owned();
        assertion.name_id_format = NAMEID_TRANSIENT.to_owned();
    });
    let transient = cluster.post_answer(&answer, &redirect).await;
    transient
        .assert_forbidden()
        .assert_see("Your account at the identity provider is missing persistent NameID.");
    refused(
        &transient,
        "sso.missing_claim",
        "sent a transient NameID, which changes at every sign-in: have it send a persistent NameID, or read the subject from an attribute that stays the same with Saml::subject_attribute(..)",
    );
}

#[tokio::test]
async fn an_assertion_works_once() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let events = cluster.app().scope(async || event::fake()).await;
    let connection = cluster.saml_connection(idp.saml()).await;

    let redirect = cluster.redirect(&connection, None).await;
    let answer = idp.answer(&redirect, |assertion| {
        assertion.id = "_assertion-once".to_owned()
    });
    cluster.post_answer(&answer, &redirect).await.assert_ok();
    // The browser posts it again, and its sign-in is over...
    refused(
        &cluster.post_answer(&answer, &redirect).await,
        "sso.invalid_state",
        "no sign-in has its state",
    );
    // ...and the identity provider's assertion comes back in answer to another sign-in.
    let again = cluster.redirect(&connection, None).await;
    let replayed = idp.answer(&again, |assertion| {
        assertion.id = "_assertion-once".to_owned()
    });
    let replay = cluster.post_answer(&replayed, &again).await;
    replay.assert_forbidden();
    refused(&replay, "sso.replayed", "used before");
    events.assert_dispatched_where::<LoginFailed>(|event| event.code == "sso.replayed");

    // Another connection's assertion of that ID is its own.
    let other = cluster.saml_connection(idp.saml()).await;
    let redirect = cluster.redirect(&other, None).await;
    let answer = idp.answer(&redirect, |assertion| {
        assertion.id = "_assertion-once".to_owned()
    });
    cluster.post_answer(&answer, &redirect).await.assert_ok();
}

#[tokio::test]
async fn a_response_no_sign_in_in_this_browser_asked_for_is_refused() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let connection = cluster.saml_connection(idp.saml()).await;
    let other = cluster.saml_connection(idp.saml()).await;

    // IdP-initiated: a signed response with no RelayState, or one made up...
    let redirect = cluster.redirect(&connection, None).await;
    let answer = idp.approve(&redirect);
    let unsolicited = cluster
        .post(0, &answer.acs)
        .form(json!({ "SAMLResponse": answer.form["SAMLResponse"] }))
        .with_cookies_from(&redirect)
        .await;
    refused(
        &unsolicited,
        "sso.invalid_state",
        "the callback has no state",
    );
    let made_up = cluster
        .post(0, &answer.acs)
        .form(json!({ "SAMLResponse": answer.form["SAMLResponse"], "RelayState": "made-up" }))
        .with_cookies_from(&redirect)
        .await;
    refused(&made_up, "sso.invalid_state", "no sign-in has its state");

    // ...from another browser, which leaves it for its own...
    let elsewhere = cluster.redirect(&connection, None).await;
    refused(
        &cluster.post_answer(&answer, &elsewhere).await,
        "sso.invalid_state",
        "another browser",
    );
    // ...at another connection's ACS...
    let crossed = SamlAnswer {
        acs: answer
            .acs
            .replace(&connection.id.to_string(), &other.id.to_string()),
        form: answer.form.clone(),
    };
    refused(
        &cluster.post_answer(&crossed, &redirect).await,
        "sso.invalid_state",
        "another connection",
    );
    cluster.post_answer(&answer, &redirect).await.assert_ok();

    // ...in reply to another request, or with no SAMLResponse...
    let redirect = cluster.redirect(&connection, None).await;
    let answer = idp.answer(&redirect, |assertion| {
        assertion.in_response_to = "_req-other".to_owned()
    });
    refused(
        &cluster.post_answer(&answer, &redirect).await,
        "sso.invalid_response",
        "InResponseTo mismatch",
    );
    let redirect = cluster.redirect(&connection, None).await;
    let empty = SamlAnswer {
        acs: answer.acs.clone(),
        form: json!({ "RelayState": idp.request(&redirect).relay_state }),
    };
    refused(
        &cluster.post_answer(&empty, &redirect).await,
        "sso.invalid_response",
        "no SAMLResponse",
    );

    // ...or 10 minutes on, its cookie sent all the same.
    let redirect = cluster.redirect(&connection, None).await;
    let answer = idp.approve(&redirect);
    cluster.travel_to("2027-01-04T09:10:00Z");
    let late = cluster
        .post(0, &answer.acs)
        .form(&answer.form)
        .cookie("laravel_sso", redirect.cookie("laravel_sso").unwrap())
        .await;
    refused(&late, "sso.invalid_state", "over 10 minutes ago");
}

#[tokio::test]
async fn only_what_the_identity_provider_signed_signs_anyone_in() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let events = cluster.app().scope(async || event::fake()).await;
    let connection = cluster.saml_connection(idp.saml()).await;

    // The whole response signed, around an unsigned assertion, as some identity providers do...
    let redirect = cluster.redirect(&connection, None).await;
    let answer = idp.answer(&redirect, |assertion| assertion.sign_response = true);
    cluster.post_answer(&answer, &redirect).await.assert_ok();

    // ...but not by another's key...
    let attacker = SamlIdp::new();
    let redirect = cluster.redirect(&connection, None).await;
    let forged = idp.answer(&redirect, |assertion| {
        assertion.signer = Some(attacker.clone())
    });
    let refusal = cluster.post_answer(&forged, &redirect).await;
    refusal.assert_forbidden().assert_see(
        "The sign-in couldn't be verified. Please try again or contact your administrator.",
    );
    refused(
        &refusal,
        "sso.invalid_response",
        "signature verification failed",
    );
    events.assert_dispatched_where::<LoginFailed>(|event| {
        event.connection_id == connection.id && event.code == "sso.invalid_response"
    });

    // ...and never encrypted, which the package can't read.
    let redirect = cluster.redirect(&connection, None).await;
    let request = idp.request(&redirect);
    let encrypted = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_encrypted" Version="2.0" IssueInstant="2027-01-04T09:00:00Z" Destination="{}" InResponseTo="{}"><saml:Issuer>{}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:EncryptedAssertion/></samlp:Response>"#,
        request.acs, request.id, idp.entity_id
    );
    let answer = SamlAnswer {
        acs: request.acs.strip_prefix(ORIGIN).unwrap().to_owned(),
        form: json!({ "SAMLResponse": STANDARD.encode(encrypted), "RelayState": request.relay_state }),
    };
    refused(
        &cluster.post_answer(&answer, &redirect).await,
        "sso.invalid_response",
        "turn off assertion encryption",
    );
}

#[tokio::test]
async fn requests_are_signed_with_a_key_the_connection_makes_and_keeps_secret() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let connection = cluster
        .saml_connection(idp.saml().sign_requests(true))
        .await;
    let certificate = saml(&connection)
        .sp_certificate
        .clone()
        .expect("a certificate");
    assert!(
        certificate.starts_with("-----BEGIN CERTIFICATE-----"),
        "{certificate}"
    );
    let settings = format!(
        "{connection:?} {}",
        serde_json::to_string(saml(&connection)).unwrap()
    );
    assert!(!settings.contains("PRIVATE KEY"), "{settings}");
    assert!(settings.contains("[redacted]"));

    let verify = |redirect: &TestResponse| signed_by(redirect, &certificate);
    let redirect = cluster.redirect(&connection, None).await;
    let signed = verify(&redirect).expect("a request signed with the connection's key");
    assert_eq!(
        signed.verified_algorithm,
        Some(SignatureAlgorithm::RsaSha256)
    );
    assert_eq!(
        signed.relay_state.as_deref(),
        Some(idp.request(&redirect).relay_state.as_str())
    );
    cluster
        .post_answer(&idp.approve(&redirect), &redirect)
        .await
        .assert_ok();

    // The key comes back from the database, and a different one signs nothing it verifies.
    let found = cluster
        .on(0, async || Connection::find_or_fail(connection.id).await)
        .await
        .unwrap();
    assert_eq!(saml(&found).sp_certificate.as_ref(), Some(&certificate));
    verify(&cluster.redirect(&found, None).await).expect("signed with the same key");
    let other = cluster
        .saml_connection(idp.saml().sign_requests(true))
        .await;
    assert_ne!(saml(&other).sp_certificate.as_ref(), Some(&certificate));
    verify(&cluster.redirect(&other, None).await).expect_err("another connection's key");
}

#[tokio::test]
async fn the_metadata_names_the_entity_id_the_acs_and_the_signing_certificate() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let plain = cluster.saml_connection(idp.saml()).await;
    let signing = cluster
        .saml_connection(idp.saml().sign_requests(true))
        .await;
    let named = cluster
        .saml_connection(
            idp.saml()
                .sp_entity_id("https://acme.example.com/saml/metadata"),
        )
        .await;

    let metadata = cluster.get(0, format!("/sso/{}/metadata", plain.id)).await;
    metadata
        .assert_ok()
        .assert_header("content-type", "application/samlmetadata+xml");
    for expected in [
        format!(r#"entityID="{ORIGIN}/sso/{}/metadata""#, plain.id),
        r#"AuthnRequestsSigned="false" WantAssertionsSigned="true""#.to_owned(),
        format!(
            r#"Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{ORIGIN}/sso/{}/callback""#,
            plain.id
        ),
    ] {
        assert!(
            metadata.text().contains(&expected),
            "{expected} in {}",
            metadata.text()
        );
    }
    assert!(!metadata.text().contains("validUntil"));
    assert!(!metadata.text().contains("X509Certificate"));

    let metadata = cluster
        .get(0, format!("/sso/{}/metadata", signing.id))
        .await;
    let certificate =
        X509Certificate::from_pem_or_base64(saml(&signing).sp_certificate.as_ref().unwrap())
            .unwrap()
            .to_base64();
    metadata
        .assert_see(r#"AuthnRequestsSigned="true""#)
        .assert_see(&certificate);

    cluster
        .get(0, format!("/sso/{}/metadata", named.id))
        .await
        .assert_see(r#"entityID="https://acme.example.com/saml/metadata""#);
    let redirect = cluster.redirect(&named, None).await;
    assert_eq!(
        idp.request(&redirect).issuer,
        "https://acme.example.com/saml/metadata"
    );
    cluster
        .post_answer(&idp.approve(&redirect), &redirect)
        .await
        .assert_ok();

    // An OpenID Connect connection has none.
    let oidc = cluster.connection_with(Idp::new().oidc()).await;
    let none = cluster.get(0, format!("/sso/{}/metadata", oidc.id)).await;
    none.assert_not_found();
    refused(&none, "sso.wrong_driver", "signs in with oidc");
}

/// The identity provider posts the assertion to the ACS, so one on plain http would carry it
/// unencrypted, off this machine: the metadata and the sign-in refuse it, as an application in
/// development may allow.
#[tokio::test]
async fn an_acs_on_plain_http_is_refused_off_this_machine() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let connection = cluster.saml_connection(idp.saml()).await;

    for path in ["metadata", "redirect"] {
        let response = cluster
            .get(
                0,
                format!("http://acme.example.com/sso/{}/{path}", connection.id),
            )
            .await;
        response.assert_status(422);
        refused(
            &response,
            "sso.invalid_settings",
            "serve the application over https",
        );
    }
    cluster
        .get(
            0,
            format!("https://acme.example.com/sso/{}/metadata", connection.id),
        )
        .await
        .assert_ok();

    let local = cluster_with(1, |url, _| {
        saml_application(url, SsoServiceProvider::new().allow_local_idps(true))
    })
    .await;
    let connection = local.saml_connection(idp.saml()).await;
    local
        .get(
            0,
            format!("http://acme.example.com/sso/{}/metadata", connection.id),
        )
        .await
        .assert_ok();
}

#[tokio::test]
async fn metadata_is_imported_from_xml_or_from_an_address_the_package_may_fetch() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();

    let imported = Saml::from_metadata_xml(&idp.metadata()).unwrap();
    assert_eq!(imported.entity_id, idp.entity_id);
    assert_eq!(
        imported.sso_url, "https://idp.example.test/sso",
        "the HTTP-Redirect one"
    );
    assert_eq!(
        X509Certificate::from_pem_or_base64(&imported.certificates[0]).unwrap(),
        X509Certificate::from_pem_or_base64(&idp.certificate).unwrap()
    );
    assert!(
        imported.sign_requests,
        "the identity provider wants them signed"
    );

    let metadata = idp.metadata();
    let http = cluster
        .app()
        .scope(async || {
            client::fake()
                .prevent_stray_requests()
                .with(
                    "https://idp.example.test/metadata",
                    move |_: &client::Request| {
                        client::response()
                            .header("content-type", "application/samlmetadata+xml")
                            .body(metadata.clone())
                    },
                )
                .with("https://idp.example.test/missing", |_: &client::Request| {
                    client::response().status(404)
                })
        })
        .await;
    let fetched = cluster
        .on(0, async || {
            Saml::from_metadata_url("https://idp.example.test/metadata").await
        })
        .await
        .unwrap();
    assert_eq!(fetched, imported);
    http.assert_sent(|request| {
        request
            .header("accept")
            .is_some_and(|accept| accept.contains("application/samlmetadata+xml"))
    });
    for (url, code, reason) in [
        (
            "https://idp.example.test/missing",
            "sso.invalid_settings",
            "HTTP 404",
        ),
        (
            "http://idp.example.test/metadata",
            "sso.unsafe_url",
            "isn't https",
        ),
        (
            "https://169.254.169.254/metadata",
            "sso.unsafe_url",
            "private network",
        ),
    ] {
        let error = error(
            cluster
                .on(0, async || Saml::from_metadata_url(url).await)
                .await,
        );
        assert_eq!(error.code(), code, "{url}: {}", error.hint());
        assert!(error.hint().contains(reason), "{url}: {}", error.hint());
    }

    for (xml, reason) in [
        (
            idp.metadata().replace(
                "<?xml version=\"1.0\"?>",
                "<?xml version=\"1.0\"?><!DOCTYPE md:EntityDescriptor>",
            ),
            "DTD",
        ),
        (
            idp.metadata().replace("HTTP-Redirect", "HTTP-Artifact"),
            "HTTP-Redirect",
        ),
        ("<html>not metadata</html>".to_owned(), "IDPSSODescriptor"),
    ] {
        let error = Saml::from_metadata_xml(&xml).expect_err(reason);
        assert_eq!(error.code(), "sso.invalid_settings");
        assert!(error.hint().contains(reason), "{}", error.hint());
    }
}

#[tokio::test]
async fn settings_that_cannot_sign_anyone_in_are_refused_before_they_are_saved() {
    let cluster = saml_cluster().await;
    let idp = SamlIdp::new();
    let create = async |saml: Saml| {
        error(
            cluster
                .on(0, async || Connection::create("Acme SAML", saml).await)
                .await,
        )
    };

    let mut http = idp.saml();
    http.sso_url = "http://idp.example.test/sso".to_owned();
    assert!(matches!(create(http).await, Error::UnsafeUrl { .. }));
    let garbage = Saml::new(&idp.entity_id, &idp.sso_url, "not a certificate");
    assert!(matches!(
        create(garbage).await,
        Error::InvalidSettings {
            field: "certificates",
            ..
        }
    ));
    let nameless = Saml::new(" ", &idp.sso_url, &idp.certificate);
    assert!(matches!(
        create(nameless).await,
        Error::InvalidSettings { .. }
    ));
    assert!(matches!(
        create(idp.saml().groups_attribute(" ")).await,
        Error::InvalidSettings {
            field: "groups_attribute",
            ..
        }
    ));
}

#[tokio::test]
async fn the_check_fails_once_every_certificate_has_expired() {
    let cluster = saml_cluster().await;
    let check = async |idp: Saml| {
        cluster
            .on(0, async || {
                let mut connection = Connection::create("Acme SAML", idp).await?;
                let warning = connection.check().await?;
                Ok((connection, warning))
            })
            .await
    };

    let (checked, warning) = check(SamlIdp::new().saml()).await.unwrap();
    assert!(checked.tested_at.is_some());
    assert_eq!(warning, None);
    // Expiring in two weeks only warns...
    let (checked, warning) = check(SamlIdp::valid_until(2027, 1, 18).saml())
        .await
        .unwrap();
    assert!(checked.tested_at.is_some());
    assert_eq!(
        warning.as_deref(),
        Some(
            "its signing certificate expires on 2027-01-18: add the identity provider's new one to the connection"
        )
    );

    let expired = SamlIdp::valid_until(2027, 1, 1);
    let failed = error(check(expired.saml()).await);
    assert!(matches!(failed, Error::CheckFailed { .. }), "{failed:?}");
    assert!(
        failed.hint().contains("expired on 2027-01-01"),
        "{}",
        failed.hint()
    );
    // ...and a new certificate beside the expired one passes, as the identity provider rolls over.
    check(expired.saml().certificate(SamlIdp::new().certificate))
        .await
        .unwrap();

    // The certificate is the one the connection trusts, so its own dates don't refuse a response:
    // `sso:check` says when it's time to roll it over.
    let connection = cluster.saml_connection(expired.saml()).await;
    cluster
        .saml_sign_in(&connection, &expired)
        .await
        .assert_ok();
}
