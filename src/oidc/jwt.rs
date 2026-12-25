//! Compact JWS (RFC 7515) as ID tokens are signed: reading a token and checking its signature
//! with a key from the issuer's JWKS (RFC 7517). Only asymmetric algorithms are accepted, so a
//! token signed `none`, or with HMAC keyed by the issuer's public key, is refused.

use aws_lc_rs::signature::{
    self, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Map, Value};

/// A token, read but not yet trusted.
pub(crate) struct Jws {
    pub(crate) header: Header,
    pub(crate) claims: Map<String, Value>,
    signing_input: String,
    signature: Vec<u8>,
}

#[derive(Deserialize)]
pub(crate) struct Header {
    pub(crate) alg: String,
    pub(crate) kid: Option<String>,
    /// Extensions the signer says the reader must understand, which this reader doesn't.
    crit: Option<Value>,
}

/// The algorithms accepted, with the key type each needs.
pub(crate) const ALGORITHMS: [&str; 8] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384",
];

/// Reads a compact token: three base64url parts, a JSON header naming an accepted algorithm, and
/// a JSON object of claims.
pub(crate) fn decode(token: &str) -> Result<Jws, String> {
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(
            "it isn't a signed JWT of three parts: turn off ID token encryption at the identity provider"
                .to_owned(),
        );
    };
    let decode = |part: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| "a part isn't base64url".to_owned())
    };
    let signing_input = format!("{header}.{claims}");
    let header: Header = serde_json::from_slice(&decode(header)?)
        .map_err(|_| "its header isn't JSON with an `alg`".to_owned())?;
    if header.crit.is_some() {
        return Err("its header has `crit` extensions".to_owned());
    }
    if !ALGORITHMS.contains(&header.alg.as_str()) {
        return Err(format!(
            "its algorithm `{}` isn't accepted: have the identity provider sign ID tokens with RS256, PS256 or ES256",
            header.alg
        ));
    }
    let Ok(Value::Object(claims)) = serde_json::from_slice(&decode(claims)?) else {
        return Err("its claims aren't a JSON object".to_owned());
    };
    Ok(Jws {
        header,
        claims,
        signing_input,
        signature: decode(signature)?,
    })
}

impl Jws {
    /// Checks the signature with `key`, a JWK, which must suit the header's algorithm: an RSA
    /// key for `RS*` and `PS*`, a P-256 or P-384 key for `ES256` and `ES384`, meant for
    /// signatures, and naming this algorithm if it names one.
    pub(crate) fn verify(&self, key: &Value) -> Result<(), String> {
        if !usable(key, &self.header.alg) {
            return Err(format!(
                "the key can't check an {} signature",
                self.header.alg
            ));
        }
        let field = |name: &str| {
            key.get(name)
                .and_then(Value::as_str)
                .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
                .ok_or_else(|| format!("the key's `{name}` is missing"))
        };
        let message = self.signing_input.as_bytes();
        let checked = match self.header.alg.as_str() {
            alg @ ("RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512") => {
                let parameters = match alg {
                    "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                    "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                    "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
                    "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
                    _ => &signature::RSA_PSS_2048_8192_SHA512,
                };
                RsaPublicKeyComponents {
                    n: field("n")?,
                    e: field("e")?,
                }
                .verify(parameters, message, &self.signature)
            }
            alg => {
                let (algorithm, size): (&dyn VerificationAlgorithm, usize) = if alg == "ES256" {
                    (&signature::ECDSA_P256_SHA256_FIXED, 32)
                } else {
                    (&signature::ECDSA_P384_SHA384_FIXED, 48)
                };
                let (x, y) = (field("x")?, field("y")?);
                if x.len() != size || y.len() != size {
                    return Err("the key's point isn't on its curve".to_owned());
                }
                let point = [&[4][..], &x, &y].concat();
                UnparsedPublicKey::new(algorithm, point).verify(message, &self.signature)
            }
        };
        checked.map_err(|_| {
            "its signature doesn't match the issuer's key: it was forged or changed on the way"
                .to_owned()
        })
    }
}

/// Whether a JWK may check a signature of `alg`.
pub(crate) fn usable(key: &Value, alg: &str) -> bool {
    let text = |name: &str| key.get(name).and_then(Value::as_str);
    let kind = match alg {
        "ES256" => text("kty") == Some("EC") && text("crv") == Some("P-256"),
        "ES384" => text("kty") == Some("EC") && text("crv") == Some("P-384"),
        _ => text("kty") == Some("RSA"),
    };
    kind && text("use").is_none_or(|purpose| purpose == "sig")
        && text("alg").is_none_or(|named| named == alg)
}

#[cfg(test)]
pub(crate) mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair};
    use serde_json::json;

    use super::*;

    fn encode(value: &Value) -> String {
        URL_SAFE_NO_PAD.encode(value.to_string())
    }

    fn rsa() -> (RsaKeyPair, Value) {
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = pair.public_key();
        let jwk = json!({
            "kty": "RSA",
            "kid": "rsa-1",
            "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
            "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
        });
        (pair, jwk)
    }

    fn rs256(pair: &RsaKeyPair, header: &Value, claims: &Value) -> String {
        let input = format!("{}.{}", encode(header), encode(claims));
        let mut signature = vec![0; pair.public_modulus_len()];
        pair.sign(
            &signature::RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            input.as_bytes(),
            &mut signature,
        )
        .unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    #[test]
    fn an_rs256_token_verifies_with_its_key_alone() {
        let (pair, jwk) = rsa();
        let (_, other) = rsa();
        let token = rs256(
            &pair,
            &json!({"alg": "RS256", "kid": "rsa-1"}),
            &json!({"sub": "dana"}),
        );

        let jws = decode(&token).unwrap();
        assert_eq!(jws.claims["sub"], "dana");
        jws.verify(&jwk).unwrap();
        assert!(jws.verify(&other).is_err(), "another key verified it");

        // A claim changed after signing...
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = encode(&json!({"sub": "admin"}));
        parts[1] = &forged;
        assert!(decode(&parts.join(".")).unwrap().verify(&jwk).is_err());
    }

    #[test]
    fn an_es256_token_verifies() {
        let pair = EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        let jwk = json!({
            "kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..]),
        });
        let input = format!(
            "{}.{}",
            encode(&json!({"alg": "ES256"})),
            encode(&json!({"sub": "sam"}))
        );
        let signature = pair.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));

        decode(&token).unwrap().verify(&jwk).unwrap();
        // ...and an RSA key can't check it.
        assert!(decode(&token).unwrap().verify(&rsa().1).is_err());
    }

    #[test]
    fn unsigned_and_symmetric_tokens_are_refused() {
        let claims = encode(&json!({"sub": "admin"}));
        for alg in ["none", "HS256", "HS512", "EdDSA", "RS1"] {
            let token = format!("{}.{claims}.", encode(&json!({"alg": alg})));
            let error = decode(&token).err().expect("refused");
            assert!(error.contains("isn't accepted"), "{alg}: {error}");
        }
        let critical = format!(
            "{}.{claims}.c2ln",
            encode(&json!({"alg": "RS256", "crit": ["exp"]}))
        );
        assert!(decode(&critical).is_err());
        for broken in ["", "a.b", "a.b.c.d", "!!.!!.!!"] {
            assert!(decode(broken).is_err(), "{broken} decoded");
        }
        let array = format!(
            "{}.{}.c2ln",
            encode(&json!({"alg": "RS256"})),
            encode(&json!(["sub"]))
        );
        assert!(decode(&array).is_err());
    }

    #[test]
    fn a_key_for_another_use_or_algorithm_is_refused() {
        let (pair, mut jwk) = rsa();
        let token = rs256(&pair, &json!({"alg": "RS256"}), &json!({"sub": "dana"}));
        let jws = decode(&token).unwrap();

        jwk["use"] = json!("enc");
        assert!(jws.verify(&jwk).is_err());
        jwk["use"] = json!("sig");
        jwk["alg"] = json!("RS512");
        assert!(jws.verify(&jwk).is_err());
        jwk["alg"] = json!("RS256");
        jws.verify(&jwk).unwrap();
    }
}
