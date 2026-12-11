//! #319: the Rust SDK verifies attestations.
//!
//! Tokens are signed at test time with keys derived here, shaped as the
//! server issues them (ES256, typ qwed-attestation+jwt, kid naming the key);
//! none is stored in the repository.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use qwed::{
    check_admission, statement_hash, verify_attestation, AttestationError, AttestationOptions,
    Jwks, DEFAULT_ISSUER,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PROOF: &str = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const QUERY: &str = "2+2=4";
/// A statement the tokens here do not attest.
const OTHER_QUERY: &str = "2+2=5";
const KID: &str = "did:qwed:node:local#test-key";

/// A signing key derived from `label`, and the JWKS that holds it under `kid`.
fn key(label: &str, kid: &str) -> (SigningKey, Jwks) {
    let signing = SigningKey::from_slice(&Sha256::digest(label.as_bytes())).unwrap();
    let point = signing.verifying_key().to_sec1_point(false);
    let jwks = serde_json::from_value(json!({"keys": [{
        "kty": "EC", "crv": "P-256", "kid": kid, "alg": "ES256", "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
    }]}))
    .unwrap();
    (signing, jwks)
}

fn b64_json(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
}

fn header() -> Value {
    json!({"alg": "ES256", "typ": "qwed-attestation+jwt", "kid": KID})
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn claims() -> Value {
    let now = now();
    json!({
        "iss": "did:qwed:node:local",
        "sub": statement_hash(QUERY),
        "iat": now,
        "exp": now + 3600,
        "jti": "att_test",
        "qwed": {
            "version": "1.0",
            "result": {"status": "VERIFIED", "verified": true, "engine": "math", "confidence": 1},
            "query_hash": statement_hash(QUERY),
            "proof_hash": PROOF,
        },
    })
}

fn with(mut value: Value, name: &str, field: Value) -> Value {
    if field.is_null() {
        value.as_object_mut().unwrap().remove(name);
    } else {
        value[name] = field;
    }
    value
}

/// `header.claims` signed with `key`. `high_s` gives the other valid
/// signature, (r, n - s), which the server's own library may produce.
fn sign(key: &SigningKey, header: &Value, claims: &Value, high_s: bool) -> String {
    let input = format!("{}.{}", b64_json(header), b64_json(claims));
    let signature: Signature = key.sign(input.as_bytes());
    let signature = if high_s {
        let (r, s) = signature.split_scalars();
        Signature::from_scalars(r, -s).unwrap()
    } else {
        signature
    };
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn rejected(
    result: Result<qwed::AttestationClaims, AttestationError>,
    fragment: &str,
) -> AttestationError {
    let error = result.expect_err("verified");
    assert!(
        error.to_string().contains(fragment),
        "{error} does not mention {fragment:?}"
    );
    error
}

#[test]
fn a_genuine_attestation_verifies_with_either_signature() {
    let (signing, jwks) = key("genuine", KID);
    for high_s in [false, true] {
        let token = sign(&signing, &header(), &claims(), high_s);

        let verified = verify_attestation(
            &token,
            &jwks,
            PROOF,
            &AttestationOptions::new().query(QUERY),
        )
        .unwrap();

        assert_eq!(verified.qwed.proof_hash, PROOF);
        assert_eq!(verified.qwed.result.status, "VERIFIED");
        assert_eq!(verified.iss, DEFAULT_ISSUER);
    }
}

#[test]
fn the_statement_hash_is_the_servers_query_hash() {
    // sha256("2+2=4"), as Python's hashlib and the server's query_hash give it.
    assert_eq!(
        statement_hash(QUERY),
        "sha256:ccb87154d21d3d96a3835bcdba1aa5f3481a06d34a84f437a7ba312bef8c8b43"
    );
}

#[test]
fn refusals() {
    let (signing, jwks) = key("genuine", KID);
    let (forger, _) = key("forger", KID);
    let now = now();
    let genuine = sign(&signing, &header(), &claims(), false);
    let parts: Vec<&str> = genuine.split('.').collect();
    let opts = AttestationOptions::new();
    let other_proof = format!("sha256:{}", "f".repeat(64));
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        b64_json(&with(claims(), "jti", json!("att_other"))),
        parts[2]
    );
    let header_with = |alg: &str, typ: &str, kid: Option<&str>| {
        let mut h = json!({"alg": alg, "typ": typ});
        if let Some(kid) = kid {
            h["kid"] = json!(kid);
        }
        h
    };

    let cases: Vec<(&str, String, &str, AttestationOptions, &str, bool)> = vec![
        // (name, token, proof_ref, options, fragment, is a key mismatch)
        (
            "another answer",
            genuine.clone(),
            &other_proof,
            opts.clone(),
            "another answer",
            false,
        ),
        (
            "another statement",
            genuine.clone(),
            PROOF,
            opts.clone().query(OTHER_QUERY),
            "another statement",
            false,
        ),
        (
            "not VERIFIED",
            sign(
                &signing,
                &header(),
                &with(
                    claims(),
                    "qwed",
                    json!({"version": "1.0", "result": {"status": "BLOCKED"}, "proof_hash": PROOF}),
                ),
                false,
            ),
            PROOF,
            opts.clone(),
            "VERIFIED",
            false,
        ),
        (
            "expired",
            sign(
                &signing,
                &header(),
                &with(claims(), "exp", json!(now - 30)),
                false,
            ),
            PROOF,
            opts.clone(),
            "expired",
            false,
        ),
        (
            "another issuer",
            sign(
                &signing,
                &header(),
                &with(claims(), "iss", json!("did:example:other")),
                false,
            ),
            PROOF,
            opts.clone(),
            "issuer",
            false,
        ),
        (
            "a missing claim",
            sign(
                &signing,
                &header(),
                &with(claims(), "jti", Value::Null),
                false,
            ),
            PROOF,
            opts.clone(),
            "jti",
            false,
        ),
        (
            "before its nbf",
            sign(
                &signing,
                &header(),
                &with(claims(), "nbf", json!(now + 30)),
                false,
            ),
            PROOF,
            opts.clone(),
            "not yet valid",
            false,
        ),
        (
            "an nbf that is not a number",
            sign(
                &signing,
                &header(),
                &with(claims(), "nbf", json!("soon")),
                false,
            ),
            PROOF,
            opts.clone(),
            "claims",
            false,
        ),
        (
            "another key under the right kid",
            sign(&forger, &header(), &claims(), false),
            PROOF,
            opts.clone(),
            "signature",
            true,
        ),
        (
            "a payload changed after signing",
            tampered,
            PROOF,
            opts.clone(),
            "signature",
            true,
        ),
        (
            "a kid the JWKS does not hold",
            sign(
                &signing,
                &header_with("ES256", "qwed-attestation+jwt", Some("other")),
                &claims(),
                false,
            ),
            PROOF,
            opts.clone(),
            "kid",
            true,
        ),
        (
            "no kid",
            sign(
                &signing,
                &header_with("ES256", "qwed-attestation+jwt", None),
                &claims(),
                false,
            ),
            PROOF,
            opts.clone(),
            "no key",
            false,
        ),
        (
            "not a QWED attestation",
            sign(
                &signing,
                &header_with("ES256", "JWT", Some(KID)),
                &claims(),
                false,
            ),
            PROOF,
            opts.clone(),
            "not a QWED attestation",
            false,
        ),
        (
            "alg none",
            format!(
                "{}.{}.x",
                b64_json(&header_with("none", "qwed-attestation+jwt", Some(KID))),
                parts[1]
            ),
            PROOF,
            opts.clone(),
            "ES256",
            false,
        ),
        (
            "alg HS256",
            format!(
                "{}.{}.{}",
                b64_json(&header_with("HS256", "qwed-attestation+jwt", Some(KID))),
                parts[1],
                parts[2]
            ),
            PROOF,
            opts.clone(),
            "ES256",
            false,
        ),
        (
            "no token",
            String::new(),
            PROOF,
            opts.clone(),
            "no attestation",
            false,
        ),
        (
            "no proof_ref",
            genuine.clone(),
            "",
            opts.clone(),
            "no proof_ref",
            false,
        ),
        (
            "not a JWT",
            "not.a.jwt".into(),
            PROOF,
            opts.clone(),
            "not a JWT",
            false,
        ),
        (
            "two segments",
            "a.b".into(),
            PROOF,
            opts.clone(),
            "not a JWT",
            false,
        ),
        (
            "not base64",
            "%%.%%.%%".into(),
            PROOF,
            opts.clone(),
            "not a JWT",
            false,
        ),
        (
            "a header that is not an object",
            format!("W10.{}.{}", parts[1], parts[2]),
            PROOF,
            opts.clone(),
            "not a JWT",
            false,
        ),
        (
            "a signature that is no base64",
            format!("{}.{}.A", parts[0], parts[1]),
            PROOF,
            opts.clone(),
            "not a JWT",
            false,
        ),
        (
            "a signature of the wrong length",
            format!(
                "{}.{}.{}",
                parts[0],
                parts[1],
                URL_SAFE_NO_PAD.encode(b"short")
            ),
            PROOF,
            opts.clone(),
            "signature",
            true,
        ),
    ];
    for (name, token, proof_ref, options, fragment, mismatch) in cases {
        let error = verify_attestation(&token, &jwks, proof_ref, &options).expect_err(name);
        assert!(
            error.to_string().contains(fragment),
            "{name}: {error} does not mention {fragment:?}"
        );
        assert_eq!(
            matches!(error, AttestationError::KeyMismatch(_)),
            mismatch,
            "{name}: {error:?}"
        );
    }
}

#[test]
fn expiry_is_reached_at_exp_and_leeway_allows_skew() {
    let (signing, jwks) = key("genuine", KID);
    let exp = now() + 100;
    let token = sign(
        &signing,
        &header(),
        &with(claims(), "exp", json!(exp)),
        false,
    );
    let at = |seconds: i64| UNIX_EPOCH + Duration::from_secs(seconds as u64);

    // Expired from the second exp names, as PyJWT.
    assert!(verify_attestation(
        &token,
        &jwks,
        PROOF,
        &AttestationOptions::new().now(at(exp - 1))
    )
    .is_ok());
    rejected(
        verify_attestation(
            &token,
            &jwks,
            PROOF,
            &AttestationOptions::new().now(at(exp)),
        ),
        "expired",
    );
    let skewed = AttestationOptions::new()
        .now(at(exp + 30))
        .leeway(Duration::from_secs(60));
    assert!(verify_attestation(&token, &jwks, PROOF, &skewed).is_ok());

    let early = sign(
        &signing,
        &header(),
        &with(claims(), "nbf", json!(exp - 50)),
        false,
    );
    let skewed = AttestationOptions::new()
        .now(at(exp - 80))
        .leeway(Duration::from_secs(60));
    assert!(verify_attestation(&early, &jwks, PROOF, &skewed).is_ok());
}

#[test]
fn a_sub_second_leeway_counts_in_full() {
    // #513 review: a leeway of 1.5 s was 1 s.
    let (signing, jwks) = key("genuine", KID);
    let exp = now() + 100;
    let token = sign(
        &signing,
        &header(),
        &with(with(claims(), "exp", json!(exp)), "nbf", json!(exp - 50)),
        false,
    );
    let expiry = UNIX_EPOCH + Duration::from_secs(exp as u64);
    let not_before = UNIX_EPOCH + Duration::from_secs((exp - 50) as u64);
    let (late, early) = (
        expiry + Duration::from_millis(1200),
        not_before - Duration::from_millis(1200),
    );
    let within = |at, leeway_ms| {
        AttestationOptions::new()
            .now(at)
            .leeway(Duration::from_millis(leeway_ms))
    };

    assert!(verify_attestation(&token, &jwks, PROOF, &within(late, 1500)).is_ok());
    assert!(verify_attestation(&token, &jwks, PROOF, &within(early, 1500)).is_ok());
    // A microsecond: Windows keeps SystemTime in 100 ns steps.
    let just_before = AttestationOptions::new().now(expiry - Duration::from_micros(1));
    assert!(verify_attestation(&token, &jwks, PROOF, &just_before).is_ok());
    rejected(
        verify_attestation(&token, &jwks, PROOF, &within(late, 1000)),
        "expired",
    );
    rejected(
        verify_attestation(&token, &jwks, PROOF, &within(early, 1000)),
        "not yet valid",
    );
}

#[test]
fn jwks_keys_that_cannot_verify() {
    let (signing, jwks) = key("genuine", KID);
    let token = sign(&signing, &header(), &claims(), false);
    let good = serde_json::to_value(&jwks.keys[0]).unwrap();
    let jwks_of =
        |key: Value| -> Jwks { serde_json::from_value(json!({ "keys": [key] })).unwrap() };

    for (name, keys, fragment) in [
        (
            "P-384",
            jwks_of(with(good.clone(), "crv", json!("P-384"))),
            "ES256 P-256",
        ),
        (
            "RSA",
            jwks_of(json!({"kty": "RSA", "kid": KID})),
            "ES256 P-256",
        ),
        (
            "another alg",
            jwks_of(with(good.clone(), "alg", json!("ES384"))),
            "ES256 P-256",
        ),
        (
            "off the curve",
            jwks_of(with(
                good.clone(),
                "y",
                json!(URL_SAFE_NO_PAD.encode([0u8; 32])),
            )),
            "unusable",
        ),
        (
            "bad coordinates",
            jwks_of(with(good.clone(), "x", json!("not-a-coordinate"))),
            "unusable",
        ),
    ] {
        let error =
            verify_attestation(&token, &keys, PROOF, &AttestationOptions::new()).expect_err(name);
        assert!(error.to_string().contains(fragment), "{name}: {error}");
        assert!(
            matches!(error, AttestationError::Rejected(_)),
            "{name}: {error:?}"
        );
    }
    // An empty JWKS may be out of date.
    let error = verify_attestation(&token, &Jwks::default(), PROOF, &AttestationOptions::new())
        .unwrap_err();
    assert!(
        matches!(error, AttestationError::KeyMismatch(_)),
        "{error:?}"
    );
}

#[test]
fn a_token_of_another_format_is_refused_though_its_signature_is_good() {
    // #736: a good signature, and a qwed.version this client does not know.
    let (signing, jwks) = key("genuine", KID);
    let options = AttestationOptions::new();
    let control = sign(&signing, &header(), &claims(), false);
    assert!(verify_attestation(&control, &jwks, PROOF, &options).is_ok());

    for version in [
        json!("2.0"),
        json!("1.1"),
        json!("1"),
        json!("1.00"),
        json!("v1.0"),
        json!("1.0 "),
        json!(""),
        json!(1.0),
        json!(["1.0"]),
        Value::Null,
    ] {
        let mut signed = claims();
        signed["qwed"]["version"] = version.clone();
        let token = sign(&signing, &header(), &signed, false);
        assert!(
            verify_attestation(&token, &jwks, PROOF, &options).is_err(),
            "version {version}"
        );
    }
    let mut missing = claims();
    missing["qwed"].as_object_mut().unwrap().remove("version");
    let token = sign(&signing, &header(), &missing, false);
    assert!(verify_attestation(&token, &jwks, PROOF, &options).is_err());
}

#[test]
fn a_token_kept_with_a_record_is_checked_at_that_time() {
    // #578: issued by then, not yet expired then, and not later than now.
    let (signing, jwks) = key("genuine", KID);
    let issued = now() - 3 * 86_400;
    let mut old = claims();
    old["iat"] = json!(issued);
    old["exp"] = json!(issued + 86_400);
    let token = sign(&signing, &header(), &old, false);
    let at = |seconds: i64| UNIX_EPOCH + Duration::from_secs(seconds as u64);
    let verify = |options: &AttestationOptions| verify_attestation(&token, &jwks, PROOF, options);

    assert!(verify(&AttestationOptions::new()).is_err(), "expired now");
    for seconds in [issued + 60, issued, issued + 86_399] {
        assert!(verify(&AttestationOptions::new().at(at(seconds))).is_ok(), "{seconds}");
    }
    for seconds in [issued - 1, issued + 86_400, now() + 3_600] {
        assert!(verify(&AttestationOptions::new().at(at(seconds))).is_err(), "{seconds}");
    }
    let with_leeway = AttestationOptions::new()
        .at(at(issued - 5))
        .leeway(Duration::from_secs(5));
    assert!(verify(&with_leeway).is_ok());
    // Half a second ahead is still the future (CodeRabbit: flooring to whole
    // seconds let it pass). A token that verifies, and a now 200 ms into its
    // second, so flooring `at` would land it at or before now.
    let current = sign(&signing, &header(), &claims(), false);
    let frozen = UNIX_EPOCH + Duration::from_secs(now() as u64) + Duration::from_millis(200);
    let ahead = AttestationOptions::new()
        .now(frozen)
        .at(frozen + Duration::from_millis(500));
    rejected(
        verify_attestation(&current, &jwks, PROOF, &ahead),
        "in the future",
    );

    let mut not_before = old.clone();
    not_before["nbf"] = json!(issued + 100);
    let token = sign(&signing, &header(), &not_before, false);
    let options = AttestationOptions::new().at(at(issued + 50));
    assert!(verify_attestation(&token, &jwks, PROOF, &options).is_err());
}

#[test]
fn the_claims_name_the_proof_encoding_where_the_token_does() {
    // #578: how qwed.proof_hash was computed; absent in earlier tokens.
    let (signing, jwks) = key("genuine", KID);
    let options = AttestationOptions::new();
    let mut named = claims();
    named["qwed"]["proof_encoding"] = json!("canonical-json-1");
    let token = sign(&signing, &header(), &named, false);
    let verified = verify_attestation(&token, &jwks, PROOF, &options).unwrap();
    assert_eq!(verified.qwed.proof_encoding.as_deref(), Some("canonical-json-1"));

    let token = sign(&signing, &header(), &claims(), false);
    let verified = verify_attestation(&token, &jwks, PROOF, &options).unwrap();
    assert_eq!(verified.qwed.proof_encoding, None);
}

/// A 1.1 token's claims, signing `version` as the verifier's.
fn with_verifier_version(version: Value) -> Value {
    let mut signed = claims();
    signed["qwed"]["version"] = json!("1.1");
    signed["qwed"]["verifier_version"] = version;
    signed
}

#[test]
fn a_1_1_token_signs_the_verifier_version_and_is_refused_without_one() {
    // #734: a 1.1 token signs the QWED version that decided the result.
    let (signing, jwks) = key("genuine", KID);
    let options = AttestationOptions::new();
    let token = sign(&signing, &header(), &with_verifier_version(json!("14.1.0")), false);
    let verified = verify_attestation(&token, &jwks, PROOF, &options).unwrap();
    assert_eq!(verified.qwed.verifier_version.as_deref(), Some("14.1.0"));

    for version in [
        json!("14.1"),
        json!("14.1.0.0"),
        json!("v14.1.0"),
        json!("14.1.0 "),
        json!(" 14.1.0"),
        json!("14.1.0\n"),
        json!("14.1.0rc1"),
        json!("14.1.0-rc.1"),
        json!("014.1.0"),
        json!("+14.1.0"),
        json!("14..0"),
        json!("1000000.0.0"),
        json!("\u{ff11}\u{ff14}.1.0"),
        json!("14.1.0\u{200b}"),
        json!(""),
        json!(14.1),
        json!(["14.1.0"]),
        Value::Null,
    ] {
        let token = sign(&signing, &header(), &with_verifier_version(version.clone()), false);
        assert!(
            verify_attestation(&token, &jwks, PROOF, &options).is_err(),
            "version {version}"
        );
    }
    let mut missing = with_verifier_version(json!("14.1.0"));
    missing["qwed"].as_object_mut().unwrap().remove("verifier_version");
    let token = sign(&signing, &header(), &missing, false);
    assert!(verify_attestation(&token, &jwks, PROOF, &options).is_err());
}

#[test]
fn a_token_is_accepted_from_the_minimum_verifier_version_up() {
    let (signing, jwks) = key("genuine", KID);
    let verify = |signed: &Value, minimum: &str| {
        let token = sign(&signing, &header(), signed, false);
        let options = AttestationOptions::new().min_verifier_version(minimum);
        verify_attestation(&token, &jwks, PROOF, &options)
    };

    for (signed, minimum, accepted) in [
        ("14.1.0", "14.1.0", true),
        ("14.1.1", "14.1.0", true),
        ("15.0.0", "14.9.9", true),
        ("14.0.10", "14.0.9", true),
        ("14.0.9", "14.0.10", false),
        ("9.0.0", "14.0.0", false),
        ("14.0.0", "9.0.0", true),
        ("13.9.9", "14.0.0", false),
        ("14.0.0", "14.0.1", false),
    ] {
        let result = verify(&with_verifier_version(json!(signed)), minimum);
        assert_eq!(result.is_ok(), accepted, "{signed} with minimum {minimum}");
    }

    // A 1.0 token signs no version: refused wherever a minimum is asked.
    assert!(verify(&claims(), "0.0.0").is_err());
    // A minimum that is not a version refuses every token.
    for minimum in ["14", "14.0", "v14.0.0", "14.0.0 ", "latest", ""] {
        let result = verify(&with_verifier_version(json!("999999.0.0")), minimum);
        assert!(result.is_err(), "minimum {minimum:?}");
    }
}

#[test]
fn a_token_is_accepted_only_for_the_audience_asked() {
    // #734: a token names the organisation it was issued for.
    let (signing, jwks) = key("genuine", KID);
    let verify = |signed: Option<Value>, asked: Option<&str>| {
        let mut claims = with_verifier_version(json!("14.1.0"));
        if let Some(audience) = signed {
            claims["qwed"]["audience"] = audience;
        }
        let token = sign(&signing, &header(), &claims, false);
        let options = match asked {
            Some(audience) => AttestationOptions::new().audience(audience),
            None => AttestationOptions::new(),
        };
        verify_attestation(&token, &jwks, PROOF, &options)
    };

    let verified = verify(Some(json!("org:7")), Some("org:7")).unwrap();
    assert_eq!(verified.qwed.audience.as_deref(), Some("org:7"));
    assert!(verify(Some(json!("org:7")), None).is_ok());
    assert!(verify(None, None).is_ok());

    for (signed, asked) in [
        (Some(json!("org:8")), "org:7"),
        (Some(json!("org:70")), "org:7"),
        (Some(json!("org:7")), "org:70"),
        (Some(json!("org:07")), "org:7"),
        (Some(json!("ORG:7")), "org:7"),
        (Some(json!("org:7 ")), "org:7"),
        (Some(json!("org:7\n")), "org:7"),
        (Some(json!("org:7\u{200b}")), "org:7"),
        (Some(json!("org:\u{ff17}")), "org:7"),
        (Some(json!("7")), "org:7"),
        (Some(json!(7)), "org:7"),
        (Some(json!(["org:7"])), "org:7"),
        (None, "org:7"),
        (Some(json!("org:7")), ""),
        (Some(json!("")), ""),
    ] {
        let shown = format!("{signed:?} asked {asked:?}");
        assert!(verify(signed, Some(asked)).is_err(), "{shown}");
    }
    // An audience is text. A token that carries any other kind is refused,
    // asked for or not: no server issues one.
    for signed in [json!(7), json!(["org:7"]), json!({"org": 7}), json!(true)] {
        let shown = format!("{signed}");
        assert!(verify(Some(signed), None).is_err(), "{shown}, none asked");
    }
}

#[test]
fn the_attested_admission_is_returned_and_checked_when_given() {
    // #321: a route that decides an admission signs it as qwed.admission.
    let (signing, jwks) = key("genuine", KID);
    let mut signed = claims();
    signed["qwed"]["admission"] = json!("BLOCKED");
    let token = sign(&signing, &header(), &signed, false);

    for options in [
        AttestationOptions::new(),
        AttestationOptions::new().admission("BLOCKED"),
    ] {
        let verified = verify_attestation(&token, &jwks, PROOF, &options).unwrap();
        assert_eq!(verified.qwed.admission.as_deref(), Some("BLOCKED"));
    }
    let error = verify_attestation(
        &token,
        &jwks,
        PROOF,
        &AttestationOptions::new().admission("ADMIT"),
    )
    .unwrap_err();
    assert!(error.to_string().contains("another admission"), "{error}");

    let verified = verify_attestation(&token, &jwks, PROOF, &AttestationOptions::new()).unwrap();
    assert!(check_admission(&verified, Some("BLOCKED")).is_ok());
    assert!(check_admission(&verified, None).is_err());
    let unsigned = sign(&signing, &header(), &claims(), false);
    let verified = verify_attestation(&unsigned, &jwks, PROOF, &AttestationOptions::new()).unwrap();
    assert!(check_admission(&verified, None).is_ok());
    assert!(check_admission(&verified, Some("ADMIT")).is_err());
}
