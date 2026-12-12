//! #773: the canonical JSON encoding, against the vectors the server's and
//! the TypeScript and Go SDKs' tests read too
//! (`sdk-fixtures/encoding/canonical-json.json`). Their expected outputs are
//! written by hand from spec v1.0 section 3.3 and RFC 8785, not produced by an
//! encoder, so agreeing with them is agreeing with the spec.

use qwed::{
    canonical_json, canonical_json_of_text, compute_proof_ref, proof_ref_of_json_text,
    statement_hash, CanonicalJsonError, MAX_CANONICAL_DEPTH, PROOF_ENCODING_CANONICAL_JSON,
};
use serde_json::{json, Value};

fn vectors() -> Value {
    let path = format!(
        "{}/../sdk-fixtures/encoding/canonical-json.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let vectors: Value = serde_json::from_str(&text).expect("the vectors are JSON");
    assert_eq!(vectors["encoding"], PROOF_ENCODING_CANONICAL_JSON);
    assert!(vectors["encodes"].as_array().unwrap().len() >= 50);
    assert!(vectors["refuses"].as_array().unwrap().len() >= 20);
    vectors
}

/// A vector's JSON text: `json`, or `json_parts` joined (each text repeated
/// its times; a long run of one character in the file would read as a key to
/// the secret scanner).
fn text_of(vector: &Value) -> String {
    if let Some(text) = vector["json"].as_str() {
        return text.to_string();
    }
    vector["json_parts"]
        .as_array()
        .expect("json or json_parts")
        .iter()
        .map(|part| {
            part[0]
                .as_str()
                .unwrap()
                .repeat(part[1].as_u64().unwrap() as usize)
        })
        .collect()
}

#[test]
fn each_text_is_encoded_as_the_spec_says() {
    for vector in vectors()["encodes"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let canonical = vector["canonical"].as_str().unwrap();
        let text = text_of(vector);
        assert_eq!(
            canonical_json_of_text(&text).as_deref(),
            Ok(canonical),
            "{name}"
        );
        assert_eq!(
            proof_ref_of_json_text(&text).as_deref(),
            Ok(vector["proof_ref"].as_str().unwrap()),
            "{name}"
        );
        assert_eq!(
            statement_hash(canonical),
            vector["proof_ref"].as_str().unwrap(),
            "{name}: proof_ref is the SHA-256 of canonical"
        );
        if vector["canonical_reads_back"].as_bool().unwrap() {
            assert_eq!(
                canonical_json_of_text(canonical).as_deref(),
                Ok(canonical),
                "{name}: reads back"
            );
        }
    }
}

#[test]
fn each_refused_text_is_refused() {
    for vector in vectors()["refuses"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let refused = canonical_json_of_text(&text_of(vector));
        assert_eq!(
            refused.map_err(|e| e.reason()),
            Err(vector["why"].as_str().unwrap()),
            "{name}"
        );
    }
}

#[test]
fn rust_values_encode_as_their_text_does() {
    let value = json!({"b": [1, {"d": true, "c": null}], "a": "x", "e": "\u{e9}", "n": 1e-7, "z": -0.0,
                       "i": 9007199254740992u64, "neg": -9007199254740992i64, "f": 0.5});
    let want = "{\"a\":\"x\",\"b\":[1,{\"c\":null,\"d\":true}],\"e\":\"\u{e9}\",\"f\":0.5,\"i\":9007199254740992,\"n\":1e-7,\"neg\":-9007199254740992,\"z\":0}";
    assert_eq!(canonical_json(&value).as_deref(), Ok(want));
    assert_eq!(compute_proof_ref(&value), Ok(statement_hash(want)));
    assert_eq!(
        proof_ref_of_json_text(&value.to_string()),
        Ok(statement_hash(want))
    );
    assert_eq!(
        canonical_json(&json!(1u64 << 63)).as_deref(),
        Ok("9223372036854776000")
    );
}

#[test]
fn rust_integers_no_double_holds_are_refused() {
    for value in [
        json!(9007199254740993u64),
        json!(u64::MAX),
        json!(-9007199254740993i64),
        json!(i64::MIN + 1),
    ] {
        assert!(
            matches!(
                canonical_json(&value),
                Err(CanonicalJsonError::InexactInteger(_))
            ),
            "{value}"
        );
    }
    // i64::MIN is -2^63, which a double holds.
    assert_eq!(
        canonical_json(&json!(i64::MIN)).as_deref(),
        Ok("-9223372036854776000")
    );
}

#[test]
fn text_bounds() {
    let refused = |text: &str| canonical_json_of_text(text).map_err(|e| e.reason());
    // Built here: in the vectors file a run of 40 such characters reads as a
    // key to the secret scanner.
    assert_eq!(
        refused(&format!("1{}", "0".repeat(400))),
        Err("inexact_integer")
    );
    assert_eq!(
        refused(&format!("-{}", "9".repeat(5000))),
        Err("inexact_integer")
    );
    assert_eq!(refused("\"\\ud800\\u0041\""), Err("lone_surrogate"));
    assert_eq!(refused("\"\\ud800"), Err("lone_surrogate"));
    for text in [
        "\"\\u12\"",
        "\"\\u+123\"",
        "\"\\x41\"",
        "1.",
        "1e",
        "+1",
        "TRUE",
        " \t\r\n",
        "-",
        "[1 2]",
        "{\"a\" 1}",
    ] {
        assert_eq!(refused(text), Err("not_json"), "{text:?}");
    }
    // 0 and the whole numbers past 2^53 that a double holds.
    assert_eq!(canonical_json_of_text("0").as_deref(), Ok("0"));
    assert_eq!(canonical_json_of_text("-0").as_deref(), Ok("0"));
    assert_eq!(
        canonical_json_of_text("170141183460469231731687303715884105728").as_deref(),
        Ok("1.7014118346046923e+38")
    );
    // A 5 MB fraction reads as the double nearest it, in linear time.
    let started = std::time::Instant::now();
    assert_eq!(
        canonical_json_of_text(&format!("0.{}", "3".repeat(5_000_000))).as_deref(),
        Ok("0.3333333333333333")
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn nesting_is_bounded_by_containers_not_values() {
    let depth = MAX_CANONICAL_DEPTH;
    for text in [
        format!("{}{}", "[".repeat(depth), "]".repeat(depth)),
        format!("{}1{}", "[".repeat(depth), "]".repeat(depth)),
        format!("{}\"x\"{}", "{\"a\":".repeat(depth), "}".repeat(depth)),
    ] {
        assert!(
            canonical_json_of_text(&text).is_ok(),
            "nesting at the bound is refused"
        );
    }
    for text in [
        format!("{}{}", "[".repeat(depth + 1), "]".repeat(depth + 1)),
        format!("{}1{}", "{\"a\":".repeat(depth + 1), "}".repeat(depth + 1)),
    ] {
        assert_eq!(
            canonical_json_of_text(&text),
            Err(CanonicalJsonError::TooDeep)
        );
    }
    let mut value = json!([1]);
    for _ in 1..depth {
        value = json!([value]);
    }
    assert!(canonical_json(&value).is_ok());
    assert_eq!(
        canonical_json(&json!([value])),
        Err(CanonicalJsonError::TooDeep)
    );
}
