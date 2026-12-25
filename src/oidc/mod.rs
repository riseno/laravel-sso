//! OpenID Connect's authorization code flow (Core 3.1), with PKCE (RFC 7636), a nonce, a state
//! bound to the browser, RFC 9207's issuer check, and the ID token verified against the issuer's
//! signing keys, not taken on trust from the token endpoint.

mod claims;
mod discovery;
mod jwt;
mod settings;

use std::collections::HashMap;

use laravel::auth::social::{Email, Token};
use laravel::http::{Redirect, Request};
use laravel::time::Timestamp;
use serde::Deserialize;
use serde_json::{Map, Value};
use url::Url;
use url::form_urlencoded::byte_serialize;

pub use settings::{ClientAuth, Oidc};

use crate::models::connection::{PendingRedirect, leave_for};
use crate::models::login::{self, Payload};
use crate::support::{fetch, token};
use crate::{Connection, Driver, Error, SsoUser};

/// The sign-in URL's parameters the package sets itself.
pub(crate) const RESERVED: [&str; 8] = [
    "client_id",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
];

/// The URL the identity provider sends the browser back to: the connection's callback, on the
/// request's own host, so a tenant's subdomain or domain gets its own.
pub(crate) fn callback_url(request: &Request, connection: &Connection) -> String {
    let path = crate::service_provider::settings().callback_path;
    format!(
        "{}{}",
        request.origin(),
        path.replace("{connection}", &connection.id.to_string())
    )
}

pub(crate) async fn redirect(
    pending: &PendingRedirect<'_>,
    oidc: &Oidc,
) -> laravel::Result<Redirect> {
    let connection = pending.connection;
    let provider = |reason| Error::Provider {
        connection: connection.id,
        reason,
    };
    let discovery = discovery::discover(oidc, false).await?.map_err(provider)?;
    let nonce = token::random();
    let verifier = token::random();
    let redirect_uri = callback_url(pending.request, connection);
    let challenge = token::challenge(&verifier);
    let (state, cookie) = login::begin(
        connection,
        pending.request,
        Payload {
            nonce: nonce.clone(),
            verifier: Some(verifier),
            redirect_uri: redirect_uri.clone(),
            issuer: oidc.issuer.clone(),
        },
    )
    .await?;
    let mut url = Url::parse(&discovery.authorization_endpoint)
        .map_err(|error| provider(format!("its authorization endpoint is invalid: {error}")))?;
    url.query_pairs_mut()
        .append_pair("client_id", &oidc.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", &oidc.scope())
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .extend_pairs(&pending.parameters);
    Ok(leave_for(pending.request, url.into()).with_cookie(cookie))
}

/// The token endpoint's answer.
#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    id_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
    scope: Option<String>,
}

pub(crate) async fn user(
    connection: &Connection,
    oidc: &Oidc,
    request: &Request,
) -> laravel::Result<SsoUser> {
    let id = connection.id;
    let provider = |reason| Error::Provider {
        connection: id,
        reason,
    };
    let invalid = |reason| Error::InvalidToken {
        connection: id,
        reason,
    };
    let query: HashMap<String, String> =
        url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
            .into_owned()
            .collect();

    // The state first, even for an error, so each works once...
    let login = login::claim(connection, request, query.get("state").map(String::as_str)).await?;
    if let Some(error) = query.get("error") {
        if error == "access_denied" {
            return Err(Error::Denied { connection: id }.into());
        }
        let description = query
            .get("error_description")
            .map(|text| format!(": {text}"))
            .unwrap_or_default();
        return Err(provider(format!(
            "it answered the sign-in with `{error}`{description}: its log says why"
        ))
        .into());
    }
    let Some(code) = query.get("code").filter(|code| !code.is_empty()) else {
        return Err(provider(
            "it sent the callback no code: set its client to the authorization code flow"
                .to_owned(),
        )
        .into());
    };
    if login.payload.issuer != oidc.issuer {
        return Err(Error::InvalidState {
            connection: id,
            reason: "the connection's issuer changed since the sign-in started",
        }
        .into());
    }
    let discovery = discovery::discover(oidc, false).await?.map_err(provider)?;
    // RFC 9207: a callback that names its issuer must name this one, so a response from another
    // identity provider the browser also signs in at can't be passed off as this one's (mix-up).
    match query.get("iss") {
        Some(iss) if *iss != discovery.issuer => {
            return Err(invalid(format!(
                "the callback names the issuer {iss}, not {}: if this identity provider sent it, set the connection's issuer to the one it names",
                discovery.issuer
            ))
            .into());
        }
        None if discovery.authorization_response_iss_parameter_supported => {
            return Err(invalid(
                "the callback doesn't name its issuer, which this issuer always does: it was forged or changed on the way".to_owned(),
            )
            .into());
        }
        _ => {}
    }

    let tokens = exchange(oidc, &discovery, code, &login.payload)
        .await?
        .map_err(provider)?;
    let Some(id_token) = tokens.id_token.as_deref() else {
        return Err(provider(
            "the token endpoint sent no ID token: the client must be OpenID Connect's, not OAuth's alone"
                .to_owned(),
        )
        .into());
    };
    let jws = jwt::decode(id_token).map_err(invalid)?;
    let key = discovery::signing_key(&discovery, &jws)
        .await?
        .map_err(invalid)?;
    jws.verify(&key).map_err(invalid)?;
    claims::check(
        &jws.claims,
        &claims::Expected {
            issuer: &oidc.issuer,
            client_id: &oidc.client_id,
            nonce: &login.payload.nonce,
            now: Timestamp::from(laravel::now()).as_second(),
        },
    )
    .map_err(invalid)?;

    let claims = jws.claims;
    let text = |name: &str| claims.get(name).and_then(Value::as_str).map(str::to_owned);
    let email = text("email").map(|address| Email {
        address,
        // Some identity providers send it as text...
        verified: matches!(claims.get("email_verified"), Some(Value::Bool(true)))
            || text("email_verified").as_deref() == Some("true"),
    });
    Ok(SsoUser {
        connection_id: id,
        organization_id: connection.organization_id,
        driver: Driver::Oidc,
        id: text("sub").unwrap_or_default(),
        name: text("name"),
        email,
        groups: groups(&claims, &oidc.groups_claim),
        token: Some(token(tokens)),
        intended_url: login.intended_url,
        raw: Value::Object(claims),
    })
}

/// Exchanges the callback's code at the token endpoint, with the PKCE verifier and the client's
/// credentials.
async fn exchange(
    oidc: &Oidc,
    discovery: &discovery::Discovery,
    code: &str,
    payload: &Payload,
) -> laravel::Result<Result<Tokens, String>> {
    let url = match fetch::check(&discovery.token_endpoint) {
        Ok(url) => url,
        Err(error) => return Ok(Err(error.hint())),
    };
    let mut form = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("redirect_uri", payload.redirect_uri.clone()),
        (
            "code_verifier",
            payload.verifier.clone().unwrap_or_default(),
        ),
    ];
    let mut request = fetch::post(&url).await;
    match oidc.client_auth {
        // RFC 6749 2.3.1: each form-encoded before they're joined...
        ClientAuth::ClientSecretBasic => {
            let encode = |value: &str| byte_serialize(value.as_bytes()).collect::<String>();
            request = request.basic_auth(encode(&oidc.client_id), encode(&oidc.client_secret));
        }
        ClientAuth::ClientSecretPost => {
            form.push(("client_id", oidc.client_id.clone()));
            form.push(("client_secret", oidc.client_secret.clone()));
        }
    }
    Ok(fetch::json(request.form(form))
        .await
        .map_err(|reason| {
            format!("its token endpoint: {reason}: check the connection's client ID, secret and client_auth against its client")
        }))
}

fn token(tokens: Tokens) -> Token {
    Token {
        access: tokens.access_token,
        refresh: tokens.refresh_token,
        expires_at: tokens.expires_in.and_then(|seconds| {
            Timestamp::from(laravel::now())
                .checked_add(laravel::time::SignedDuration::from_secs(seconds))
                .ok()
        }),
        scopes: tokens
            .scope
            .unwrap_or_default()
            .split(' ')
            .filter(|scope| !scope.is_empty())
            .map(str::to_owned)
            .collect(),
    }
}

/// The user's groups from `claim`: a list of names, as Okta, Keycloak and Entra ID send, the
/// keys of an object, as ZITADEL's roles claim is, or one name.
fn groups(claims: &Map<String, Value>, claim: &str) -> Vec<String> {
    match claims.get(claim) {
        Some(Value::Array(names)) => names
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::Object(roles)) => roles.keys().cloned().collect(),
        Some(Value::String(name)) => vec![name.clone()],
        _ => Vec::new(),
    }
}

pub(crate) async fn check(oidc: &Oidc) -> laravel::Result<Result<(), String>> {
    discovery::check(oidc).await
}

/// The identity provider's end-session endpoint, naming the client and sending the browser on to
/// `back`, or `back` itself when it has none.
pub(crate) async fn logout_url(
    connection: &Connection,
    oidc: &Oidc,
    back: String,
) -> laravel::Result<String> {
    let provider = |reason| Error::Provider {
        connection: connection.id,
        reason,
    };
    let discovery = discovery::discover(oidc, false).await?.map_err(provider)?;
    let Some(endpoint) = discovery.end_session_endpoint else {
        return Ok(back);
    };
    let mut url = Url::parse(&endpoint)
        .map_err(|error| provider(format!("its end-session endpoint is invalid: {error}")))?;
    url.query_pairs_mut()
        .append_pair("client_id", &oidc.client_id)
        .append_pair("post_logout_redirect_uri", &back);
    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn groups_come_as_lists_objects_or_a_name() {
        let claims = json!({
            "groups": ["admins", "users", 7],
            "urn:zitadel:iam:org:project:roles": {"approver": {"1": "acme"}, "requester": {}},
            "role": "admin",
        });
        let claims = claims.as_object().unwrap();
        assert_eq!(groups(claims, "groups"), ["admins", "users"]);
        assert_eq!(
            groups(claims, "urn:zitadel:iam:org:project:roles"),
            ["approver", "requester"]
        );
        assert_eq!(groups(claims, "role"), ["admin"]);
        assert!(groups(claims, "missing").is_empty());
    }
}
