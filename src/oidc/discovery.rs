//! The issuer's discovery document (OpenID Connect Discovery 1.0) and its signing keys, each
//! cached for an hour and shared by every connection to the same issuer.

use laravel::cache;
use laravel::time::ToSpan;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Oidc;
use crate::oidc::jwt::{self, Jws};
use crate::support::{fetch, token};

/// What the package reads from a discovery document.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Discovery {
    pub(crate) issuer: String,
    pub(crate) authorization_endpoint: String,
    pub(crate) token_endpoint: String,
    pub(crate) jwks_uri: String,
    /// Whether the identity provider names itself in every callback, as RFC 9207's `iss`.
    #[serde(default)]
    pub(crate) authorization_response_iss_parameter_supported: bool,
    /// Where the browser signs out (RP-Initiated Logout 1.0), if it says.
    #[serde(default)]
    pub(crate) end_session_endpoint: Option<String>,
}

fn key(name: &str, url: &str) -> String {
    format!("laravel-sso:oidc:{name}:{}", token::hash(url))
}

/// The issuer's discovery document, from the cache unless `fresh`. It must name the issuer
/// itself, exactly (Discovery 4.3), so a document served elsewhere can't stand in for it, and its
/// endpoints must be safe to call.
pub(crate) async fn discover(
    oidc: &Oidc,
    fresh: bool,
) -> laravel::Result<Result<Discovery, String>> {
    let cached = key("discovery", &oidc.issuer);
    if !fresh && let Some(discovery) = cache::get::<Discovery>(&cached).await? {
        return Ok(Ok(discovery));
    }
    let fetched = async {
        // Discovery 4.1: a path's last `/` goes before the well-known path is added...
        let url = format!("{}/.well-known/openid-configuration", oidc.issuer.trim_end_matches('/'));
        let url = fetch::check(&url).map_err(|error| error.hint())?;
        let discovery: Discovery = fetch::json(fetch::get(&url).await)
            .await
            .map_err(|reason| format!("its discovery document at {url}: {reason}: check the issuer, the address before /.well-known/openid-configuration"))?;
        if discovery.issuer != oidc.issuer {
            return Err(format!(
                "its discovery document names the issuer {}, not {}: set the connection's issuer to the one it names",
                discovery.issuer, oidc.issuer
            ));
        }
        let endpoints = [&discovery.authorization_endpoint, &discovery.token_endpoint, &discovery.jwks_uri];
        for endpoint in endpoints.into_iter().chain(&discovery.end_session_endpoint) {
            fetch::check(endpoint).map_err(|error| error.hint())?;
        }
        Ok(discovery)
    }
    .await;
    if let Ok(discovery) = &fetched {
        cache::put(&cached, discovery, 1.hour()).await?;
    }
    Ok(fetched)
}

/// The issuer's signing keys, from the cache unless `fresh`.
async fn jwks(discovery: &Discovery, fresh: bool) -> laravel::Result<Result<Value, String>> {
    let cached = key("jwks", &discovery.jwks_uri);
    if !fresh && let Some(keys) = cache::get::<Value>(&cached).await? {
        return Ok(Ok(keys));
    }
    let fetched = async {
        let url = fetch::check(&discovery.jwks_uri).map_err(|error| error.hint())?;
        let keys: Value = fetch::json(fetch::get(&url).await)
            .await
            .map_err(|reason| format!("its signing keys at {url}: {reason}: check its discovery document's jwks_uri"))?;
        if !keys.get("keys").is_some_and(Value::is_array) {
            return Err(format!("its signing keys at {url} aren't a JWK set: check its discovery document's jwks_uri"));
        }
        Ok(keys)
    }
    .await;
    if let Ok(keys) = &fetched {
        cache::put(&cached, keys, 1.hour()).await?;
    }
    Ok(fetched)
}

/// The key that signed the token: the one its header's `kid` names, or the only key for its
/// algorithm when it names none. A `kid` the cached keys don't have may be a key the issuer
/// rotated in, so the keys are fetched again, at most once a minute for each issuer, so tokens
/// with made-up `kid`s can't make the server fetch them on every request.
pub(crate) async fn signing_key(
    discovery: &Discovery,
    jws: &Jws,
) -> laravel::Result<Result<Value, String>> {
    let keys = match jwks(discovery, false).await? {
        Ok(keys) => keys,
        Err(reason) => return Ok(Err(reason)),
    };
    if let Some(key) = pick(&keys, jws) {
        return Ok(Ok(key));
    }
    let throttle = format!("{}:refreshed", key("jwks", &discovery.jwks_uri));
    if cache::add(&throttle, true, 1.minute()).await? {
        match jwks(discovery, true).await? {
            Ok(keys) => {
                if let Some(key) = pick(&keys, jws) {
                    return Ok(Ok(key));
                }
            }
            Err(reason) => return Ok(Err(reason)),
        }
    }
    Ok(Err(match &jws.header.kid {
        Some(kid) => format!(
            "no {} key in the issuer's signing keys has the kid `{kid}`: if it rotated its keys, sign in again in a minute, as they're fetched again",
            jws.header.alg
        ),
        None => format!(
            "the token names no kid, and the issuer hasn't exactly one {} key: have it name its key in each token",
            jws.header.alg
        ),
    }))
}

fn pick(keys: &Value, jws: &Jws) -> Option<Value> {
    let alg = &jws.header.alg;
    let mut usable = keys["keys"]
        .as_array()?
        .iter()
        .filter(|key| jwt::usable(key, alg));
    match &jws.header.kid {
        Some(kid) => usable
            .find(|key| key.get("kid").and_then(Value::as_str) == Some(kid))
            .cloned(),
        None => {
            let only = usable.next()?;
            usable.next().is_none().then(|| only.clone())
        }
    }
}

/// Fetches the discovery document and the signing keys afresh, and checks there's a key to
/// verify tokens with.
pub(crate) async fn check(oidc: &Oidc) -> laravel::Result<Result<(), String>> {
    let discovery = match discover(oidc, true).await? {
        Ok(discovery) => discovery,
        Err(reason) => return Ok(Err(reason)),
    };
    let keys = match jwks(&discovery, true).await? {
        Ok(keys) => keys,
        Err(reason) => return Ok(Err(reason)),
    };
    let signing = keys["keys"].as_array().is_some_and(|keys| {
        keys.iter()
            .any(|key| jwt::ALGORITHMS.iter().any(|alg| jwt::usable(key, alg)))
    });
    if signing {
        Ok(Ok(()))
    } else {
        Ok(Err(format!(
            "its signing keys at {} have no RSA or EC key for signatures: have it sign ID tokens with one, such as RS256, not a shared secret",
            discovery.jwks_uri
        )))
    }
}
