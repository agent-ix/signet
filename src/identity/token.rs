// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Checks of a provider's ID token against keys the receiver fetched itself.
//! Pure functions of their arguments: no file, network or environment.
use std::fmt;

use ix_trace_rs::implements;
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse,
};
use jsonwebtoken::{decode_header, Algorithm, DecodingKey, Validation};
use serde::de::{Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::evidence::{NonApproval, Outcome};
use super::policy::{ProviderPolicy, TokenAlgorithm};
use crate::statement::validate_atom;
use crate::{ErrorLayer, Result};

/// Largest token, in bytes.
pub(crate) const MAX_TOKEN: usize = 65_536;
/// How far a provider's clock may run ahead of the receiver's, in seconds.
const MAX_AHEAD: u64 = 60;
/// The claim and the value by which a provider states that an account is a
/// person's. The provider's administrator grants the role.
const ROLES: &str = "signet_roles";
const HUMAN: &str = "signet-human";

/// Text that never appears in a debug rendering and is cleared when dropped.
#[derive(Clone, Eq, PartialEq)]
pub struct Secret(Zeroizing<String>);
impl Secret {
    /// Take ownership of the text.
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }
    /// The text, for the one call that needs it.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for Secret {
    #[implements("FR-022-AC-5")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}
impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}
impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// The public keys of one issuer, as the receiver fetched them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct KeySet(JwkSet);
impl KeySet {
    /// Decode a bounded key set document.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        crate::statement::decode(bytes, ErrorLayer::Policy)
    }
}

/// A JSON value in which every object names each member once.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    #[implements("FR-022-AC-2", "FR-019-AC-5")]
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct AnyValue;
        impl<'de> Visitor<'de> for AnyValue {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a value whose objects have unique names")
            }
            fn visit_unit<E>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E>(self, value: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_u64<E>(self, value: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_i64<E>(self, value: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_f64<E>(self, value: f64) -> std::result::Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_str<E>(self, value: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut entries: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut list = Vec::new();
                while let Some(Unique(entry)) = entries.next_element()? {
                    list.push(entry);
                }
                Ok(Unique(list.into()))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut members: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut object = Map::new();
                while let Some((name, Unique(member))) = members.next_entry()? {
                    if object.insert(name, member).is_some() {
                        return Err(A::Error::custom("a name appears twice"));
                    }
                }
                Ok(Unique(object.into()))
            }
        }
        deserializer.deserialize_any(AnyValue)
    }
}
/// The signed claims of one token.
#[derive(Clone)]
pub(crate) struct Claims(Map<String, Value>);
impl<'de> Deserialize<'de> for Claims {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        match Unique::deserialize(deserializer)?.0 {
            Value::Object(claims) => Ok(Self(claims)),
            _ => Err(D::Error::custom("claims are an object")),
        }
    }
}
impl Claims {
    pub(crate) fn value(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }
    pub(crate) fn text(&self, name: &str) -> Option<&str> {
        self.0.get(name)?.as_str()
    }
    pub(crate) fn instant(&self, name: &str) -> Option<u64> {
        self.0.get(name)?.as_u64()
    }
    /// Whether the token is made for this client alone.
    fn only_for(&self, client: &str) -> bool {
        match self.0.get("aud") {
            Some(Value::String(audience)) => audience == client,
            Some(Value::Array(audiences)) => {
                matches!(audiences.as_slice(), [Value::String(audience)] if audience == client)
            }
            _ => false,
        }
    }
    /// The stable subject, which is never a name or an address.
    pub(crate) fn subject(&self) -> std::result::Result<&str, NonApproval> {
        self.text("sub")
            .filter(|subject| validate_atom(subject).is_ok())
            .ok_or_else(|| invalid("token_subject"))
    }
    /// Whether the provider signed that this account is a person's.
    #[implements("FR-019-AC-2")]
    pub(crate) fn states_human(&self) -> bool {
        self.0
            .get(ROLES)
            .and_then(Value::as_array)
            .is_some_and(|roles| roles.iter().any(|role| role == HUMAN))
    }
}

fn invalid(reason: &'static str) -> NonApproval {
    NonApproval::new(Outcome::Invalid, reason)
}
const fn algorithm(allowed: TokenAlgorithm) -> Algorithm {
    match allowed {
        TokenAlgorithm::Es256 => Algorithm::ES256,
        TokenAlgorithm::Rs256 => Algorithm::RS256,
        TokenAlgorithm::Ps256 => Algorithm::PS256,
        TokenAlgorithm::EdDsa => Algorithm::EdDSA,
    }
}
/// Whether a key is a signature key of the type this algorithm uses.
#[implements("FR-022-AC-1")]
fn fits(key: &Jwk, algorithm: Algorithm) -> bool {
    let typed = match (&key.algorithm, algorithm) {
        (AlgorithmParameters::EllipticCurve(key), Algorithm::ES256) => {
            key.curve == EllipticCurve::P256
        }
        (AlgorithmParameters::RSA(_), Algorithm::RS256 | Algorithm::PS256) => true,
        (AlgorithmParameters::OctetKeyPair(key), Algorithm::EdDSA) => {
            key.curve == EllipticCurve::Ed25519
        }
        _ => false,
    };
    typed
        && key.common.public_key_use == Some(PublicKeyUse::Signature)
        && key
            .common
            .key_algorithm
            .is_none_or(|stated| stated == KeyAlgorithm::from(algorithm))
}

/// The claims of a token that this provider signed for our client and that has
/// not ended. Whether it answers a question of ours is the caller's check.
#[implements("FR-022-AC-1", "FR-022-AC-2", "FR-022-AC-3")]
pub(crate) fn verified_claims(
    token: &Secret,
    keys: &KeySet,
    provider: &ProviderPolicy,
    now: u64,
) -> std::result::Result<Claims, NonApproval> {
    if token.expose().len() > MAX_TOKEN {
        return Err(invalid("token_size"));
    }
    // Another crate of the build may enable a second implementation, and then
    // the library has none selected.
    if jsonwebtoken::crypto::CryptoProvider::try_get_default().is_none() {
        return Err(NonApproval::new(Outcome::Unavailable, "token_library"));
    }
    let header = decode_header(token.expose()).map_err(|_| invalid("token_header"))?;
    if !provider
        .algorithms
        .iter()
        .any(|allowed| algorithm(*allowed) == header.alg)
    {
        return Err(invalid("token_algorithm"));
    }
    let named = |key: &&Jwk| key.common.key_id.is_some() && key.common.key_id == header.kid;
    let mut candidates = keys.0.keys.iter().filter(named);
    let key = match (candidates.next(), candidates.next()) {
        (Some(key), None) if fits(key, header.alg) => key,
        _ => return Err(invalid("token_key")),
    };
    let key = DecodingKey::from_jwk(key).map_err(|_| invalid("token_key"))?;
    // The library checks the signature and critical headers only. It reads the
    // system clock, and an audience it finds in a list satisfies it.
    let mut rules = Validation::new(header.alg);
    rules.required_spec_claims.clear();
    rules.validate_exp = false;
    rules.validate_aud = false;
    let claims = jsonwebtoken::decode::<Claims>(token.expose(), &key, &rules)
        .map_err(|_| invalid("token_signature"))?
        .claims;

    if claims.text("iss") != Some(provider.issuer.as_str()) {
        return Err(invalid("token_issuer"));
    }
    let party = claims.0.get("azp");
    if !claims.only_for(&provider.audience)
        || party.is_some_and(|party| party != provider.audience.as_str())
    {
        return Err(invalid("token_audience"));
    }
    if claims.text("typ") != Some("ID") {
        return Err(invalid("token_type"));
    }
    let (Some(expires), Some(issued)) = (claims.instant("exp"), claims.instant("iat")) else {
        return Err(invalid("token_time"));
    };
    if now >= expires {
        return Err(NonApproval::new(Outcome::Expired, "token"));
    }
    if issued > now.saturating_add(MAX_AHEAD) {
        return Err(invalid("token_time"));
    }
    Ok(claims)
}

/// What a login must answer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Login<'a> {
    pub(crate) nonce: &'a str,
    /// The instant the login was asked for.
    pub(crate) asked_at: u64,
}
/// The claims of a token that proves one interactive login for `login`.
#[implements("FR-022-AC-3")]
pub(crate) fn verified_login(
    token: &Secret,
    keys: &KeySet,
    provider: &ProviderPolicy,
    login: Login<'_>,
    now: u64,
) -> std::result::Result<Claims, NonApproval> {
    let claims = verified_claims(token, keys, provider, now)?;
    if claims.text("nonce") != Some(login.nonce) {
        return Err(invalid("token_nonce"));
    }
    let authenticated = claims
        .instant("auth_time")
        .ok_or_else(|| invalid("token_auth_time"))?;
    if authenticated < login.asked_at || authenticated > now.saturating_add(MAX_AHEAD) {
        return Err(invalid("token_auth_time"));
    }
    if claims.text("acr") != Some(provider.acr.as_str()) {
        return Err(invalid("token_acr"));
    }
    claims.subject()?;
    Ok(claims)
}

#[cfg(test)]
pub(crate) mod tests {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    use ix_trace_rs::trace;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;

    use super::super::policy::tests::{document, ISSUER, PERSON};
    use super::super::policy::OrganisationPolicy;
    use super::*;
    use crate::statement::digest;

    /// A provider made of keys generated for this test.
    pub(crate) struct Provider {
        pub(crate) key: EncodingKey,
        pub(crate) algorithm: Algorithm,
    }
    fn pem_body(kind: &str, format: &str) -> Vec<u8> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key");
        let made = std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", kind, "-m", format, "-N", "", "-f"])
            .arg(&path)
            .stdin(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(made.success());
        let text = std::fs::read_to_string(&path).unwrap();
        let body: String = text
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        STANDARD.decode(body).unwrap()
    }
    impl Provider {
        pub(crate) fn new() -> Self {
            Self {
                key: EncodingKey::from_ec_der(&pem_body("ecdsa", "PKCS8")),
                algorithm: Algorithm::ES256,
            }
        }
        fn rsa(algorithm: Algorithm) -> Self {
            Self {
                key: EncodingKey::from_rsa_der(&pem_body("rsa", "PEM")),
                algorithm,
            }
        }
        fn ed25519() -> Self {
            Self {
                key: super::super::scripted::ed25519([5; 32]),
                algorithm: Algorithm::EdDSA,
            }
        }
        fn jwk(&self, kid: &str) -> Value {
            let mut key =
                serde_json::to_value(Jwk::from_encoding_key(&self.key, self.algorithm).unwrap())
                    .unwrap();
            key["kid"] = json!(kid);
            key["use"] = json!("sig");
            key
        }
        pub(crate) fn keys(&self) -> KeySet {
            key_set(&[self.jwk("k1")])
        }
        pub(crate) fn sign(&self, claims: &Value) -> Secret {
            self.sign_with(|_| (), claims)
        }
        fn sign_with(&self, change: impl FnOnce(&mut Header), claims: &Value) -> Secret {
            let mut header = Header::new(self.algorithm);
            header.kid = Some("k1".into());
            change(&mut header);
            Secret::new(encode(&header, claims, &self.key).unwrap())
        }
    }
    fn key_set(keys: &[Value]) -> KeySet {
        KeySet::decode(&serde_json::to_vec(&json!({ "keys": keys })).unwrap()).unwrap()
    }
    /// The claims Keycloak writes for a login at 160 that ends at 760.
    pub(crate) fn claims(nonce: &str) -> Value {
        json!({
            "iss": ISSUER, "aud": "signet-ca", "azp": "signet-ca", "typ": "ID",
            "sub": PERSON, "nonce": nonce, "acr": "1",
            "iat": 160, "auth_time": 160, "exp": 760,
            "signet_roles": ["offline_access", "signet-human"],
        })
    }
    fn provider_policy(algorithms: &[&str]) -> ProviderPolicy {
        let mut document = document();
        document["providers"][0]["algorithms"] = json!(algorithms);
        OrganisationPolicy::decode(&serde_json::to_vec(&document).unwrap())
            .unwrap()
            .provider(ISSUER)
            .unwrap()
            .clone()
    }
    const LOGIN: Login<'static> = Login {
        nonce: "nonce-1",
        asked_at: 150,
    };
    fn login(
        token: &Secret,
        keys: &KeySet,
        algorithms: &[&str],
        now: u64,
    ) -> std::result::Result<String, Vec<&'static str>> {
        verified_login(token, keys, &provider_policy(algorithms), LOGIN, now)
            .map(|claims| claims.subject().unwrap().to_owned())
            .map_err(|refused| refused.reasons().to_vec())
    }

    #[test]
    #[trace("FR-022-AC-1")]
    fn each_allowed_algorithm_verifies_only_with_its_own_key() {
        for (name, provider) in [
            ("ES256", Provider::new()),
            ("RS256", Provider::rsa(Algorithm::RS256)),
            ("PS256", Provider::rsa(Algorithm::PS256)),
            ("EdDSA", Provider::ed25519()),
        ] {
            let token = provider.sign(&claims(LOGIN.nonce));
            let keys = provider.keys();
            assert_eq!(
                login(&token, &keys, &[name], 200),
                Ok(PERSON.to_owned()),
                "{name}"
            );
            let other = if name == "ES256" { "RS256" } else { "ES256" };
            assert_eq!(
                login(&token, &keys, &[other], 200),
                Err(vec!["token_algorithm"]),
                "{name}"
            );
            // The key of another provider under the same identifier.
            let stranger = Provider::new();
            assert!(login(&token, &stranger.keys(), &[name], 200).is_err());
        }
    }

    #[test]
    #[trace("FR-022-AC-1", "FR-019-AC-5")]
    fn a_header_never_chooses_the_key_or_the_algorithm() {
        let provider = Provider::new();
        let keys = provider.keys();
        let good = claims(LOGIN.nonce);
        let refused =
            |token: &Secret, keys: &KeySet| login(token, keys, &["ES256"], 200).unwrap_err()[0];

        // The public key used as a shared secret, and no signature at all.
        let public = serde_json::to_vec(&provider.jwk("k1")).unwrap();
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("k1".into());
        let confused = encode(&header, &good, &EncodingKey::from_secret(&public).unwrap());
        assert_eq!(
            refused(&Secret::new(confused.unwrap()), &keys),
            "token_algorithm"
        );
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap());
        let none = format!(
            "{}.{}.",
            part(&json!({"alg": "none", "kid": "k1"})),
            part(&good)
        );
        assert_eq!(refused(&Secret::new(none), &keys), "token_header");

        // A stranger's key inside the header.
        let stranger = Provider::new();
        let embedded = stranger.sign_with(
            |header| {
                header.jwk = Some(serde_json::from_value(stranger.jwk("k1")).unwrap());
                header.jku = Some("https://stranger.example/keys".into());
            },
            &good,
        );
        assert_eq!(refused(&embedded, &keys), "token_signature");
        let critical = provider.sign_with(|header| header.crit = Some(vec!["exp".into()]), &good);
        assert_eq!(refused(&critical, &keys), "token_signature");

        let token = provider.sign(&good);
        let missing = provider.sign_with(|header| header.kid = None, &good);
        assert_eq!(refused(&missing, &keys), "token_key");
        assert_eq!(
            refused(&token, &key_set(&[provider.jwk("k2")])),
            "token_key"
        );
        assert_eq!(
            refused(&token, &key_set(&[provider.jwk("k1"), stranger.jwk("k1")])),
            "token_key"
        );
        for (field, value) in [("use", json!("enc")), ("alg", json!("ES384"))] {
            let mut key = provider.jwk("k1");
            key[field] = value;
            assert_eq!(refused(&token, &key_set(&[key])), "token_key", "{field}");
        }
        let mut unmarked = provider.jwk("k1");
        unmarked.as_object_mut().unwrap().remove("use");
        assert_eq!(refused(&token, &key_set(&[unmarked])), "token_key");
    }

    #[test]
    #[trace("FR-022-AC-2", "FR-022-AC-3", "FR-019-AC-2")]
    fn only_an_id_token_of_this_login_for_this_client_passes() {
        let provider = Provider::new();
        let keys = provider.keys();
        let rows: [(&str, Value, &str); 19] = [
            (
                "iss",
                json!("https://login.example/realms/other"),
                "token_issuer",
            ),
            ("iss", json!(null), "token_issuer"),
            ("aud", json!("account"), "token_audience"),
            ("aud", json!(["signet-ca", "account"]), "token_audience"),
            ("aud", json!([]), "token_audience"),
            ("azp", json!("signet-ciba"), "token_audience"),
            ("typ", json!("Bearer"), "token_type"),
            ("typ", json!(null), "token_type"),
            ("nonce", json!("nonce-2"), "token_nonce"),
            ("nonce", json!(null), "token_nonce"),
            ("auth_time", json!(null), "token_auth_time"),
            ("auth_time", json!(149), "token_auth_time"),
            ("auth_time", json!(261), "token_auth_time"),
            ("iat", json!(261), "token_time"),
            ("exp", json!("760"), "token_time"),
            ("acr", json!(null), "token_acr"),
            ("acr", json!("0"), "token_acr"),
            ("acr", json!("2"), "token_acr"),
            ("sub", json!("some one"), "token_subject"),
        ];
        for (claim, value, reason) in rows {
            let mut changed = claims(LOGIN.nonce);
            changed[claim] = value.clone();
            assert_eq!(
                login(&provider.sign(&changed), &keys, &["ES256"], 200),
                Err(vec![reason]),
                "{claim} {value}"
            );
        }
        for (claim, value) in [
            ("aud", json!(["signet-ca"])),
            ("auth_time", json!(150)),
            ("auth_time", json!(260)),
            ("iat", json!(260)),
        ] {
            let mut changed = claims(LOGIN.nonce);
            changed[claim] = value;
            login(&provider.sign(&changed), &keys, &["ES256"], 200).unwrap();
        }
        // The end is exclusive, whatever the difference of the clocks.
        let token = provider.sign(&claims(LOGIN.nonce));
        login(&token, &keys, &["ES256"], 759).unwrap();
        assert_eq!(login(&token, &keys, &["ES256"], 760), Err(vec!["token"]));

        // A name twice, at any depth: the signature is good and it refuses.
        let text = serde_json::to_string(&claims(LOGIN.nonce)).unwrap();
        for twice in ["\"acr\":\"0\"", "\"nested\":[{\"a\":1,\"a\":1}]"] {
            let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"k1"}"#);
            let body = URL_SAFE_NO_PAD.encode(format!("{{{twice},{}", &text[1..]));
            let message = format!("{header}.{body}");
            let signature =
                jsonwebtoken::crypto::sign(message.as_bytes(), &provider.key, Algorithm::ES256)
                    .unwrap();
            let token = Secret::new(format!("{message}.{signature}"));
            assert_eq!(
                login(&token, &keys, &["ES256"], 200),
                Err(vec!["token_signature"])
            );
        }
    }

    #[test]
    #[trace("FR-019-AC-2")]
    fn only_the_signed_role_states_a_person() {
        let provider = Provider::new();
        let states = |roles: Value| {
            let mut changed = claims(LOGIN.nonce);
            changed["signet_roles"] = roles;
            let policy = provider_policy(&["ES256"]);
            verified_claims(&provider.sign(&changed), &provider.keys(), &policy, 200)
                .unwrap()
                .states_human()
        };
        assert!(states(json!(["signet-human"])));
        for roles in [
            json!(null),
            json!([]),
            json!(["human"]),
            json!("signet-human"),
        ] {
            assert!(!states(roles));
        }
    }

    #[test]
    #[trace("FR-022-AC-5")]
    fn a_token_never_appears_in_a_refusal_or_a_debug_rendering() {
        let provider = Provider::new();
        let mut changed = claims("marker-nonce");
        changed["sub"] = json!("marker-subject");
        let token = provider.sign(&changed);
        let refused = verified_login(
            &token,
            &provider.keys(),
            &provider_policy(&["ES256"]),
            LOGIN,
            200,
        )
        .err()
        .unwrap();
        let shown = format!(
            "{token:?} {refused:?} {refused} {}",
            crate::Error::from(refused.clone())
        );
        assert!(!shown.contains("marker"));
        assert!(!shown.contains(token.expose()));
        assert!(!shown.contains(&digest(token.expose().as_bytes())));
    }
}
