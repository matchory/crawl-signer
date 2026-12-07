//! Verifies the Web Bot Auth signature of a request with Cloudflare's own
//! verifier. Reads the end-to-end origin's JSON answer, which echoes the
//! request's method, host, path, whether it came over TLS, and its headers,
//! on stdin; the argument is the signing key's
//! public part, base64url without padding. Exits 0 if the signature verifies.

use std::io::Read;
use std::process::ExitCode;

use serde_json::Value;
use web_bot_auth::{
    WebBotAuthVerifier,
    components::{CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParameters},
    keyring::{JSONWebKeySet, KeyRing},
    message_signatures::SignedMessage,
};

struct Request {
    method: String,
    host: String,
    // The request target: the path and the query.
    target: String,
    scheme: &'static str,
    headers: Value,
}

impl SignedMessage for Request {
    fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
        match name {
            CoveredComponent::Derived(DerivedComponent::Authority { .. }) => {
                vec![self.host.to_lowercase()]
            }
            // The crate leaves derived components to the message too: these
            // are RFC 9421 section 2.2's values for what the origin received.
            CoveredComponent::Derived(DerivedComponent::Method { .. }) => vec![self.method.clone()],
            CoveredComponent::Derived(DerivedComponent::Path { .. }) => {
                let path = self.target.split('?').next().unwrap_or_default();
                vec![if path.is_empty() {
                    "/".into()
                } else {
                    path.into()
                }]
            }
            CoveredComponent::Derived(DerivedComponent::Query { .. }) => {
                vec![format!(
                    "?{}",
                    self.target.split_once('?').map_or("", |(_, q)| q)
                )]
            }
            CoveredComponent::Derived(DerivedComponent::TargetUri { .. }) => {
                vec![format!("{}://{}{}", self.scheme, self.host, self.target)]
            }
            CoveredComponent::HTTP(HTTPField { name, parameters }) => {
                let values = self
                    .headers
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                    .flat_map(|(_, v)| v.as_array().cloned().unwrap_or_default())
                    .filter_map(|v| v.as_str().map(String::from));
                // The crate leaves component parameters to the message: with
                // key=, the value is that dictionary member's (RFC 9421 2.1.2).
                match parameters.0.iter().find_map(|p| match p {
                    HTTPFieldParameters::Key(k) => Some(k.clone()),
                    _ => None,
                }) {
                    Some(key) => member(&values.collect::<Vec<_>>().join(", "), &key)
                        .into_iter()
                        .collect(),
                    None => values.collect(),
                }
            }
            _ => vec![],
        }
    }
}

/// The serialized value of the dictionary member `key` of a field.
fn member(field: &str, key: &str) -> Option<String> {
    let dictionary = sfv::Parser::new(field)
        .parse_dictionary::<sfv::Dictionary>()
        .ok()?;
    match dictionary.get(key)? {
        sfv::ListEntry::Item(item) => Some(
            sfv::ItemSerializer::new()
                .bare_item(&item.bare_item)
                .parameters(&item.params)
                .finish(),
        ),
        sfv::ListEntry::InnerList(_) => None,
    }
}

fn run() -> Result<(), String> {
    let x = std::env::args()
        .nth(1)
        .ok_or("usage: wba-verify <x> < answer.json")?;
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let answer: Value = serde_json::from_str(&input).map_err(|e| e.to_string())?;
    let request = Request {
        method: answer["method"].as_str().unwrap_or("GET").to_string(),
        host: answer["host"]
            .as_str()
            .ok_or("answer has no host")?
            .to_string(),
        target: answer["path"].as_str().unwrap_or("/").to_string(),
        scheme: if answer["tls"].as_bool() == Some(true) {
            "https"
        } else {
            "http"
        },
        headers: answer["headers"].clone(),
    };

    let jwks: JSONWebKeySet = serde_json::from_value(serde_json::json!({
        "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": x }]
    }))
    .map_err(|e| e.to_string())?;
    let mut keyring = KeyRing::default();
    if let Some(Some(err)) = keyring.import_jwks(jwks).into_iter().next() {
        return Err(format!("import key: {err:?}"));
    }

    let verifier = WebBotAuthVerifier::parse(&request).map_err(|e| format!("parse: {e:?}"))?;
    verifier
        .verify(&keyring, None)
        .map_err(|e| format!("verify: {e:?}"))?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => {
            println!("valid");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
