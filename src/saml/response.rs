use std::collections::HashMap;

use laravel::auth::social::Email;
use laravel::http::Request;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use laravel_rust_saml2_core::{
    NAMEID_EMAIL_ADDRESS, NAMEID_TRANSIENT, Saml2Client, Saml2Error, SamlAssertion,
};
use serde_json::json;

use crate::error::TRANSIENT_NAME_ID;
use crate::models::{login, replay};
use crate::saml::{Saml, client, sp_entity_id};
use crate::{Connection, Driver, Error, SsoUser};

/// Where identity providers that aren't told otherwise put the user's email, name and groups,
/// matched by `Name` or `FriendlyName` in any case: ZITADEL sends `Email`, and ADFS lowercases.
const EMAIL: [&str; 5] = [
    "email",
    "mail",
    "emailaddress",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
];
const NAME: [&str; 5] = [
    "displayName",
    "name",
    "fullName",
    "cn",
    "http://schemas.microsoft.com/identity/claims/displayname",
];
const GROUPS: [&str; 4] = [
    "groups",
    "http://schemas.xmlsoap.org/claims/Group",
    "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
    "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
];

/// The user the identity provider's response posted to the ACS signs in: checked against the
/// sign-in this browser started, verified, and used once.
pub(crate) async fn user(
    connection: &Connection,
    saml: &Saml,
    request: &Request,
) -> laravel::Result<SsoUser> {
    let id = connection.id;
    let form: HashMap<String, String> =
        url::form_urlencoded::parse(request.content().map_or(&[][..], |body| body))
            .into_owned()
            .collect();

    // The state first, so each works once, and a response no sign-in asked for, as an identity
    // provider's own is, goes no further...
    let login = login::claim(
        connection,
        request,
        form.get("RelayState").map(String::as_str),
    )
    .await?;
    let Some(response) = form
        .get("SAMLResponse")
        .filter(|response| !response.is_empty())
    else {
        return Err(Error::InvalidResponse {
            connection: id,
            reason:
                "the callback has no SAMLResponse: the identity provider must post it to the ACS"
                    .to_owned(),
        }
        .into());
    };
    if login.payload.issuer != saml.entity_id {
        return Err(Error::InvalidState {
            connection: id,
            reason: "the connection's identity provider changed since the sign-in started",
        }
        .into());
    }
    let client = client(
        saml,
        sp_entity_id(saml, connection, request),
        login.payload.redirect_uri.clone(),
    )?;
    let now = Timestamp::from(laravel::now()).as_second();
    let assertion = verify(&client, id, response, &login.payload.nonce, now)?;
    let user = signed_in(connection, saml, &assertion, login.intended_url)?;

    replay::claim(
        id,
        &assertion.assertion_id,
        Timestamp::from_second(assertion.replay_cache_until)?,
    )
    .await?;
    Ok(user)
}

/// The response's assertion, verified as of `now`, in reply to the request `request_id`. The
/// identity provider signs the assertion, or the whole response around it.
fn verify(
    client: &Saml2Client,
    connection: Uuid,
    response: &str,
    request_id: &str,
    now: i64,
) -> Result<SamlAssertion, Error> {
    let verified = match client.process_response_at(response, Some(request_id), now) {
        Err(Saml2Error::SignatureMissing(_)) => {
            let mut config = client.config().clone();
            config.security.want_assertions_signed = false;
            config.security.want_messages_signed = true;
            Saml2Client::new(config)
                .and_then(|client| client.process_response_at(response, Some(request_id), now))
                .map_err(|error| match error {
                    Saml2Error::SignatureMissing(_) => Saml2Error::SignatureMissing(
                        "neither the response nor its assertion is signed".to_owned(),
                    ),
                    error => error,
                })
        }
        verified => verified,
    };
    verified.map_err(|error| {
        let refused = |fix: &str| Error::InvalidResponse {
            connection,
            reason: format!("{error}: {fix}"),
        };
        match error {
            Saml2Error::StatusNotSuccess { .. } => Error::Provider {
                connection,
                reason: format!("{error}: its log says why"),
            },
            Saml2Error::MissingNameId => Error::MissingClaim {
                connection,
                claim: "NameID".to_owned(),
            },
            Saml2Error::EncryptedAssertionUnsupported | Saml2Error::EncryptedNameIdUnsupported => {
                refused("turn off assertion encryption for this application at the identity provider")
            }
            Saml2Error::SignatureMissing(_) => {
                refused("have the identity provider sign the assertion or the whole response")
            }
            Saml2Error::UnsupportedAlgorithm(_) => {
                refused("have the identity provider sign with RSA-SHA256 or stronger")
            }
            Saml2Error::InvalidSignature => refused(
                "if the identity provider rolled its certificate over, add the new one to the connection",
            ),
            Saml2Error::InvalidIssuer { .. } => refused(
                "set the connection's entity ID to the one the identity provider's responses name",
            ),
            Saml2Error::InvalidAudience { .. } => refused(
                "set this application's entity ID, its audience, at the identity provider to that one",
            ),
            Saml2Error::InvalidDestination { .. } | Saml2Error::InvalidSubjectConfirmation(_) => {
                refused("set this application's ACS URL at the identity provider to the connection's callback")
            }
            Saml2Error::AssertionNotYetValid
            | Saml2Error::AssertionExpired
            | Saml2Error::SessionExpired => {
                refused("check this server's clock, and start the sign-in again")
            }
            Saml2Error::InvalidInResponseTo { .. } => {
                refused("it answers another sign-in: start the sign-in again from the redirect route")
            }
            _ => refused(
                "an identity provider's own response doesn't fail this, so it was forged or changed on the way",
            ),
        }
    })
}

/// Who the verified assertion says signed in. The subject is the configured attribute, or else
/// the NameID, unless it's transient, as it changes at every sign-in. The email is the configured
/// attribute, or else a well-known one or an `emailAddress` NameID, and counts as verified where
/// the connection trusts the identity provider's emails.
fn signed_in(
    connection: &Connection,
    saml: &Saml,
    assertion: &SamlAssertion,
    intended_url: Option<String>,
) -> Result<SsoUser, Error> {
    let missing = |claim: &str| Error::MissingClaim {
        connection: connection.id,
        claim: claim.to_owned(),
    };
    let subject = match &saml.subject_attribute {
        Some(name) => first(values(assertion, [name.as_str()])).ok_or_else(|| missing(name))?,
        None if assertion.name_id_format.as_deref() == Some(NAMEID_TRANSIENT) => {
            return Err(missing(TRANSIENT_NAME_ID));
        }
        None => assertion.name_id.clone(),
    };
    if subject.len() > 255 {
        return Err(Error::InvalidResponse {
            connection: connection.id,
            reason: "its subject is over 255 characters".to_owned(),
        });
    }
    let address = match &saml.email_attribute {
        Some(name) => Some(first(values(assertion, [name.as_str()])).ok_or_else(|| missing(name))?),
        None => first(values(assertion, EMAIL)).or_else(|| {
            (assertion.name_id_format.as_deref() == Some(NAMEID_EMAIL_ADDRESS))
                .then(|| assertion.name_id.clone())
        }),
    };
    let configured = |name: &Option<String>, well_known: &'static [&'static str]| match name {
        Some(name) => values(assertion, [name.as_str()]),
        None => values(assertion, well_known.iter().copied()),
    };
    Ok(SsoUser {
        connection_id: connection.id,
        organization_id: connection.organization_id,
        driver: Driver::Saml,
        id: subject,
        name: first(configured(&saml.name_attribute, &NAME)),
        email: address.map(|address| Email {
            address,
            verified: saml.trust_emails,
        }),
        groups: configured(&saml.groups_attribute, &GROUPS)
            .unwrap_or_default()
            .to_vec(),
        raw: json!({
            "name_id": assertion.name_id,
            "name_id_format": assertion.name_id_format,
            "session_index": assertion.session_index,
            "attributes": assertion.attributes,
        }),
        token: None,
        intended_url,
    })
}

/// The values of the first of `names` the assertion has, by `Name` or `FriendlyName` in any case.
fn values<'a, 'n>(
    assertion: &'a SamlAssertion,
    names: impl IntoIterator<Item = &'n str>,
) -> Option<&'a [String]> {
    names.into_iter().find_map(|name| {
        assertion
            .attributes
            .iter()
            .chain(&assertion.friendly_attributes)
            .find(|(key, values)| key.eq_ignore_ascii_case(name) && !values.is_empty())
            .map(|(_, values)| values.as_slice())
    })
}

fn first(values: Option<&[String]>) -> Option<String> {
    values?.iter().find(|value| !value.is_empty()).cloned()
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use laravel::time::Timestamp;

    use super::*;

    /// The attack vectors in `tests/fixtures/saml`, made with the `xmlsec1` CLI by `make.py`, as
    /// the callback reads them: for the service provider and the sign-in their README names, at
    /// the instant they were issued.
    fn vector(name: &str) -> Result<SamlAssertion, Error> {
        let saml = Saml::new(
            "https://idp.example.test/metadata",
            "https://idp.example.test/sso",
            include_str!("../../tests/fixtures/saml/idp-cert.pem"),
        );
        let client = client(
            &saml,
            "https://acme.example.test/saml/metadata".to_owned(),
            "https://acme.example.test/saml/acs".to_owned(),
        )
        .unwrap();
        let xml = std::fs::read_to_string(format!(
            "{}/tests/fixtures/saml/{name}.xml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let now: Timestamp = "2027-01-04T09:00:00Z".parse().unwrap();
        verify(
            &client,
            Uuid::nil(),
            &STANDARD.encode(xml),
            "_req-1",
            now.as_second(),
        )
    }

    #[test]
    fn a_response_signed_by_the_identity_provider_is_read_from_what_it_signed() {
        for name in [
            "valid",
            "response-and-assertion-signed",
            "response-signed-assertion-unsigned",
        ] {
            let assertion = vector(name).unwrap_or_else(|error| panic!("{name}: {}", error.hint()));
            assert_eq!(assertion.name_id, "admin@acme.test", "{name}");
            assert_eq!(assertion.attribute("groups").unwrap(), ["admins", "users"]);
        }
    }

    #[test]
    fn every_forged_or_misdirected_response_is_refused_for_its_own_reason() {
        let wrapped = "exactly one direct-child assertion";
        let doctype = "DTD and entity declarations are forbidden";
        for (name, reason) in [
            (
                "unsigned",
                "neither the response nor its assertion is signed: have the identity provider sign the assertion or the whole response",
            ),
            ("tampered-attribute", "digest mismatch"),
            ("tampered-name-id", "digest mismatch"),
            ("untrusted-key", "signature verification failed"),
            ("sha1-signature", "xmldsig#rsa-sha1"),
            ("wrong-audience", "audience does not include"),
            ("no-audience", "audience does not include"),
            ("second-audience-restriction", "audience does not include"),
            ("wrong-recipient", "Recipient mismatch"),
            ("wrong-destination", "got `https://evil.example/saml/acs`"),
            ("wrong-in-response-to", "InResponseTo mismatch"),
            ("wrong-in-response-to-signed", "InResponseTo mismatch"),
            ("wrong-issuer", "issuer mismatch"),
            ("wrong-issuer-signed", "issuer mismatch"),
            ("expired", "has expired"),
            ("not-yet-valid", "not yet valid"),
            ("two-assertions", wrapped),
            ("xsw1", wrapped),
            ("xsw2", wrapped),
            ("xsw3", wrapped),
            ("xsw4", wrapped),
            ("xsw5", wrapped),
            ("xsw6", wrapped),
            ("xsw7", wrapped),
            ("xsw8", wrapped),
            ("comment-injection-name-id", "comment inside `saml:NameID`"),
            (
                "comment-injection-attribute",
                "comment inside `saml:AttributeValue`",
            ),
            ("doctype-plain", doctype),
            ("doctype-internal-entity", doctype),
            ("xxe-external-entity", doctype),
            ("billion-laughs", doctype),
        ] {
            let error = vector(name).expect_err(name);
            assert_eq!(
                error.code(),
                "sso.invalid_response",
                "{name}: {}",
                error.hint()
            );
            assert!(error.hint().contains(reason), "{name}: {}", error.hint());
        }
        // The identity provider's own refusal...
        let error = vector("status-failure").expect_err("status-failure");
        assert_eq!(error.code(), "sso.provider", "{}", error.hint());
        assert!(
            error.hint().contains("status:Responder"),
            "{}",
            error.hint()
        );
    }
}
