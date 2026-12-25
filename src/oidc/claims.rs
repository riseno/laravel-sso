//! An ID token's claims, checked as OpenID Connect Core 3.1.3.7 asks once its signature is.

use serde_json::{Map, Value};

use crate::support::token;

/// How far apart the identity provider's clock and this server's may be.
const LEEWAY: i64 = 60;

/// What the claims must say: who issued them, to which client, for which sign-in, and when.
pub(crate) struct Expected<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) nonce: &'a str,
    /// The time now, in seconds since 1970.
    pub(crate) now: i64,
}

/// Refuses claims that aren't for this sign-in at this client from this issuer, now.
pub(crate) fn check(claims: &Map<String, Value>, expected: &Expected<'_>) -> Result<(), String> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let time = |name: &str| claims.get(name).and_then(Value::as_i64);

    if text("iss") != Some(expected.issuer) {
        return Err(format!(
            "it was issued by {:?}, not {}: set the connection's issuer to the one its tokens name",
            text("iss"),
            expected.issuer
        ));
    }
    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(audience)) => vec![audience],
        Some(Value::Array(audiences)) => audiences.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !audiences.contains(&expected.client_id) {
        return Err(format!(
            "it's for {audiences:?}, not this client: check the connection's client ID"
        ));
    }
    // With other audiences, the party it was issued to must be this client...
    if (audiences.len() > 1 || claims.contains_key("azp"))
        && text("azp") != Some(expected.client_id)
    {
        return Err(format!(
            "it was issued to {:?}, not this client: check the connection's client ID",
            text("azp")
        ));
    }
    let Some(expires) = time("exp") else {
        return Err("it has no expiry".to_owned());
    };
    if expected.now >= expires + LEEWAY {
        return Err("it has expired: check this server's clock".to_owned());
    }
    match time("iat") {
        Some(issued) if issued <= expected.now + LEEWAY => {}
        Some(_) => return Err("it was issued in the future: check this server's clock".to_owned()),
        None => return Err("it has no issue time".to_owned()),
    }
    if time("nbf").is_some_and(|not_before| expected.now + LEEWAY < not_before) {
        return Err("it isn't valid yet: check this server's clock".to_owned());
    }
    if !text("nonce").is_some_and(|nonce| token::same(nonce, expected.nonce)) {
        return Err(
            "its nonce isn't this sign-in's: a replay, or an answer to another sign-in, so start the sign-in again"
                .to_owned(),
        );
    }
    match text("sub") {
        Some(subject) if !subject.is_empty() && subject.len() <= 255 => Ok(()),
        _ => Err("it has no subject of 1 to 255 characters".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const NOW: i64 = 1_799_053_200;

    fn expected() -> Expected<'static> {
        Expected {
            issuer: "https://idp.example.com",
            client_id: "app",
            nonce: "n-0S6_WzA2Mj",
            now: NOW,
        }
    }

    fn claims(changes: Value) -> Map<String, Value> {
        let mut claims = json!({
            "iss": "https://idp.example.com",
            "aud": "app",
            "sub": "248289761001",
            "nonce": "n-0S6_WzA2Mj",
            "iat": NOW - 10,
            "exp": NOW + 300,
        });
        for (name, value) in changes.as_object().unwrap() {
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(name);
            } else {
                claims[name] = value.clone();
            }
        }
        claims.as_object().unwrap().clone()
    }

    fn refused(changes: Value) -> String {
        check(&claims(changes.clone()), &expected()).expect_err(&format!("{changes} passed"))
    }

    #[test]
    fn a_token_for_this_sign_in_passes() {
        check(&claims(json!({})), &expected()).unwrap();
        check(&claims(json!({"aud": ["app"]})), &expected()).unwrap();
        check(
            &claims(json!({"aud": ["app", "api"], "azp": "app"})),
            &expected(),
        )
        .unwrap();
        // Within a minute of the clocks' difference...
        check(
            &claims(json!({"exp": NOW - 30, "iat": NOW + 30, "nbf": NOW + 30})),
            &expected(),
        )
        .unwrap();
    }

    #[test]
    fn another_issuer_client_or_sign_in_is_refused() {
        assert!(refused(json!({"iss": "https://evil.example.com"})).contains("issued by"));
        assert!(refused(json!({"iss": "https://idp.example.com/"})).contains("issued by"));
        assert!(refused(json!({"iss": null})).contains("issued by"));
        assert!(refused(json!({"aud": "other"})).contains("not this client"));
        assert!(refused(json!({"aud": ["other"]})).contains("not this client"));
        assert!(refused(json!({"aud": null})).contains("not this client"));
        assert!(refused(json!({"aud": ["app", "api"]})).contains("issued to"));
        assert!(refused(json!({"aud": ["app", "api"], "azp": "api"})).contains("issued to"));
        assert!(refused(json!({"azp": "api"})).contains("issued to"));
        assert!(refused(json!({"nonce": "n-other"})).contains("nonce"));
        assert!(refused(json!({"nonce": null})).contains("nonce"));
        assert!(refused(json!({"sub": ""})).contains("subject"));
        assert!(refused(json!({"sub": null})).contains("subject"));
        assert!(refused(json!({"sub": "x".repeat(256)})).contains("subject"));
    }

    #[test]
    fn a_token_outside_its_times_is_refused() {
        assert!(refused(json!({"exp": NOW - 60})).contains("expired"));
        assert!(refused(json!({"exp": null})).contains("no expiry"));
        assert!(refused(json!({"exp": "tomorrow"})).contains("no expiry"));
        assert!(refused(json!({"iat": NOW + 61})).contains("future"));
        assert!(refused(json!({"iat": null})).contains("issue time"));
        assert!(refused(json!({"nbf": NOW + 61})).contains("valid yet"));
    }
}
