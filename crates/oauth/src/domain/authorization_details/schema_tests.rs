//! The profile of JSON Schema a type's schema is read with: what is
//! refused when it is saved, and how a detail is checked.

use super::schema::DetailsSchema;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

fn payment_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": ["actions", "instructedAmount", "creditorName", "creditorAccount"],
        "properties": {
            "actions": { "type": "array", "minItems": 1, "items": { "enum": ["initiate", "status", "cancel"] } },
            "instructedAmount": {
                "type": "object",
                "required": ["currency", "amount"],
                "properties": {
                    "currency": { "type": "string", "pattern": "^[A-Z]{3}$", "maxLength": 3 },
                    "amount": { "type": "string", "pattern": "^[0-9]{1,12}\\.[0-9]{2}$", "maxLength": 15 }
                }
            },
            "creditorName": { "type": "string", "minLength": 1, "maxLength": 70 },
            "creditorAccount": {
                "type": "object",
                "required": ["iban"],
                "properties": { "iban": { "type": "string", "pattern": "^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$", "maxLength": 34 } }
            },
            "remittanceInformationUnstructured": { "type": "string", "maxLength": 140 }
        }
    })
}

fn payment() -> Value {
    json!({
        "type": "payment_initiation",
        "actions": ["initiate", "status"],
        "instructedAmount": { "currency": "EUR", "amount": "45.00" },
        "creditorName": "Merchant A",
        "creditorAccount": { "iban": "DE02100100109307118603" }
    })
}

fn refused(schema: &Value) -> (String, String) {
    let error = DetailsSchema::compile(schema).expect_err("refused");
    (
        error.code().to_owned(),
        error.detail().unwrap_or_default().to_owned(),
    )
}

fn failure(schema: &Value, detail: &Value) -> (String, &'static str) {
    let failure = DetailsSchema::compile(schema)
        .expect("compiles")
        .check(detail)
        .expect_err("refused");
    (failure.pointer, failure.reason)
}

#[test]
fn the_payment_of_the_specification_compiles_and_accepts_its_example() {
    let schema = DetailsSchema::compile(&payment_schema()).expect("compiles");
    schema.check(&payment()).expect("accepted");
}

#[test]
fn every_keyword_outside_the_profile_is_refused_and_named() {
    for keyword in [
        "$id",
        "$anchor",
        "$dynamicRef",
        "$vocabulary",
        "allOf",
        "anyOf",
        "oneOf",
        "not",
        "if",
        "then",
        "else",
        "patternProperties",
        "propertyNames",
        "unevaluatedProperties",
        "unevaluatedItems",
        "dependentRequired",
        "dependentSchemas",
        "prefixItems",
        "contains",
        "minProperties",
        "multipleOf",
        "typo",
    ] {
        let mut schema = json!({ "type": "object", "properties": { "a": { "type": "string" } } });
        schema["properties"]["a"][keyword] = json!([]);
        let (code, detail) = refused(&schema);
        assert_eq!(
            code, "oauth.authorization_details_schema_unsupported",
            "{keyword}"
        );
        assert_eq!(
            detail,
            format!("/properties/a/{keyword}: {keyword}"),
            "{keyword}"
        );
    }
}

#[test]
fn annotations_are_accepted_and_ignored() {
    let schema = json!({
        "type": "object",
        "title": "Payment",
        "description": "One payment",
        "examples": [{}],
        "$comment": "for the bank",
        "properties": { "a": { "type": "string", "description": "anything" } }
    });
    DetailsSchema::compile(&schema)
        .expect("compiles")
        .check(&json!({ "type": "t", "a": "x" }))
        .expect("accepted");
}

#[test]
fn the_top_is_an_object_that_does_not_define_type() {
    assert_eq!(
        refused(&json!({ "type": "array" })).0,
        "oauth.authorization_details_schema_invalid"
    );
    assert_eq!(
        refused(&json!({ "properties": {} })).0,
        "oauth.authorization_details_schema_invalid"
    );
    let (code, detail) = refused(&json!({
        "type": "object", "properties": { "type": { "type": "string" } }
    }));
    assert_eq!(code, "oauth.authorization_details_schema_invalid");
    assert!(detail.starts_with("/properties/type:"), "{detail}");
    // A nested object may have a member named type.
    DetailsSchema::compile(&json!({
        "type": "object",
        "properties": { "a": { "type": "object", "properties": { "type": { "type": "string" } } } }
    }))
    .expect("compiles");
}

#[test]
fn only_the_draft_2020_12_is_named_and_only_at_the_top() {
    assert!(
        DetailsSchema::compile(&json!({
            "$schema": "http://json-schema.org/draft-07/schema#", "type": "object"
        }))
        .is_err()
    );
    assert!(
        DetailsSchema::compile(&json!({
            "type": "object",
            "properties": { "a": { "$schema": "https://json-schema.org/draft/2020-12/schema" } }
        }))
        .is_err()
    );
}

#[test]
fn additional_properties_is_only_false_and_every_object_is_closed() {
    assert!(
        DetailsSchema::compile(&json!({ "type": "object", "additionalProperties": true })).is_err()
    );
    assert!(
        DetailsSchema::compile(&json!({ "type": "object", "additionalProperties": {} })).is_err()
    );
    let schema = json!({
        "type": "object",
        "properties": { "inner": { "type": "object", "properties": { "a": { "type": "string" } } } }
    });
    assert_eq!(
        failure(&schema, &json!({ "type": "t", "other": 1 })),
        ("/other".to_owned(), "is not a member the type defines")
    );
    // Closed whether it says so or not, nested too.
    assert_eq!(
        failure(
            &schema,
            &json!({ "type": "t", "inner": { "a": "x", "b": "y" } })
        ),
        ("/inner/b".to_owned(), "is not a member the type defines")
    );
    // An object where the schema says nothing is closed as well.
    let open = json!({ "type": "object", "properties": { "anything": {} } });
    assert_eq!(
        failure(&open, &json!({ "type": "t", "anything": { "x": 1 } })),
        ("/anything/x".to_owned(), "is not a member the type defines")
    );
}

#[test]
fn a_reference_names_only_a_definition_of_the_same_schema() {
    for (reference, code) in [
        (
            "https://attacker.example/schema.json",
            "oauth.authorization_details_schema_unsupported",
        ),
        (
            "other.json#/$defs/a",
            "oauth.authorization_details_schema_unsupported",
        ),
        (
            "#/properties/a",
            "oauth.authorization_details_schema_unsupported",
        ),
        (
            "#/$defs/a/properties/b",
            "oauth.authorization_details_schema_unsupported",
        ),
        (
            "#/$defs/missing",
            "oauth.authorization_details_schema_invalid",
        ),
    ] {
        let schema = json!({
            "type": "object",
            "$defs": { "a": { "type": "string" } },
            "properties": { "x": { "$ref": reference } }
        });
        assert_eq!(refused(&schema).0, code, "{reference}");
    }
    let schema = json!({
        "type": "object",
        "$defs": { "amount": { "type": "object", "properties": { "value": { "type": "string" } } } },
        "properties": { "x": { "$ref": "#/$defs/amount" } }
    });
    let compiled = DetailsSchema::compile(&schema).expect("compiles");
    compiled
        .check(&json!({ "type": "t", "x": { "value": "1" } }))
        .expect("accepted");
    assert_eq!(
        compiled
            .check(&json!({ "type": "t", "x": { "value": 1 } }))
            .expect_err("refused")
            .pointer,
        "/x/value"
    );
}

#[test]
fn references_that_form_a_cycle_are_refused() {
    for schema in [
        json!({ "type": "object", "$defs": { "a": { "$ref": "#/$defs/a" } }, "properties": { "x": { "$ref": "#/$defs/a" } } }),
        json!({ "type": "object", "$defs": { "a": { "$ref": "#/$defs/b" }, "b": { "$ref": "#/$defs/a" } } }),
        json!({
            "type": "object",
            "$defs": { "node": { "type": "object", "properties": { "child": { "$ref": "#/$defs/node" } } } },
            "properties": { "tree": { "$ref": "#/$defs/node" } }
        }),
    ] {
        let (code, detail) = refused(&schema);
        assert_eq!(code, "oauth.authorization_details_schema_invalid");
        assert!(detail.contains("cycle"), "{detail}");
    }
}

#[test]
fn a_schema_is_bounded_in_size_depth_definitions_and_properties() {
    let mut nested = json!({ "type": "string" });
    for _ in 0..16 {
        nested = json!({ "type": "object", "properties": { "a": nested } });
    }
    assert!(DetailsSchema::compile(&nested).is_err());
    let mut fifteen = json!({ "type": "string" });
    for _ in 0..15 {
        fifteen = json!({ "type": "object", "properties": { "a": fifteen } });
    }
    DetailsSchema::compile(&fifteen).expect("16 deep is the most");

    // References are followed when depth is counted.
    let mut chain = serde_json::Map::new();
    for index in 0..20 {
        let next = if index == 19 {
            json!({ "type": "string" })
        } else {
            json!({ "type": "object", "properties": { "a": { "$ref": format!("#/$defs/d{}", index + 1) } } })
        };
        chain.insert(format!("d{index}"), next);
    }
    assert!(
        DetailsSchema::compile(&json!({
            "type": "object", "$defs": chain, "properties": { "x": { "$ref": "#/$defs/d0" } }
        }))
        .is_err()
    );

    let definitions: serde_json::Map<String, Value> = (0..33)
        .map(|index| (format!("d{index}"), json!({ "type": "string" })))
        .collect();
    assert!(DetailsSchema::compile(&json!({ "type": "object", "$defs": definitions })).is_err());

    let properties: serde_json::Map<String, Value> = (0..201)
        .map(|index| (format!("p{index}"), json!({})))
        .collect();
    assert!(
        DetailsSchema::compile(&json!({ "type": "object", "properties": properties })).is_err()
    );

    let large: serde_json::Map<String, Value> = (0..100)
        .map(|index| {
            (
                format!("p{index}"),
                json!({ "description": "x".repeat(200) }),
            )
        })
        .collect();
    let (code, detail) = refused(&json!({ "type": "object", "properties": large }));
    assert_eq!(code, "oauth.authorization_details_schema_invalid");
    assert!(detail.contains("16 kibibytes"), "{detail}");
}

#[test]
fn a_pattern_is_bounded_and_never_backtracks() {
    for pattern in ["(?=a)b", "(a)\\1", "(?<=a)b", "[", &"a".repeat(201)] {
        let schema = json!({ "type": "object", "properties": { "a": { "type": "string", "pattern": pattern } } });
        assert_eq!(
            refused(&schema).0,
            "oauth.authorization_details_schema_invalid",
            "{pattern}"
        );
    }
    // A program too large to compile within 256 kibibytes.
    let schema = json!({ "type": "object", "properties": { "a": { "type": "string", "pattern": "\\w{1000}\\w{1000}\\w{1000}" } } });
    assert!(DetailsSchema::compile(&schema).is_err());

    // The pattern a backtracking engine takes seconds over: linear here.
    let schema = json!({ "type": "object", "properties": { "a": { "type": "string", "pattern": "^(a+)+$" } } });
    let compiled = DetailsSchema::compile(&schema).expect("compiles");
    let crafted = format!("{}!", "a".repeat(5000));
    let started = Instant::now();
    assert!(
        compiled
            .check(&json!({ "type": "t", "a": crafted }))
            .is_err()
    );
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_pattern_is_not_anchored() {
    let schema = json!({ "type": "object", "properties": { "a": { "type": "string", "pattern": "[0-9]" } } });
    let compiled = DetailsSchema::compile(&schema).expect("compiles");
    compiled
        .check(&json!({ "type": "t", "a": "abc1def" }))
        .expect("matches anywhere");
    assert_eq!(
        compiled
            .check(&json!({ "type": "t", "a": "abc" }))
            .expect_err("refused")
            .reason,
        "does not match the pattern"
    );
}

#[test]
fn formats_are_checked_and_only_three_are_read() {
    assert!(
        DetailsSchema::compile(
            &json!({ "type": "object", "properties": { "a": { "format": "email" } } })
        )
        .is_err()
    );
    let schema = json!({
        "type": "object",
        "properties": {
            "uri": { "type": "string", "format": "uri" },
            "date": { "type": "string", "format": "date" },
            "at": { "type": "string", "format": "date-time" }
        }
    });
    let compiled = DetailsSchema::compile(&schema).expect("compiles");
    compiled
        .check(&json!({
            "type": "t",
            "uri": "https://files.example.com/a%20b?x=1",
            "date": "2024-02-29",
            "at": "2026-12-06T10:00:00Z"
        }))
        .expect("accepted");
    for (member, value) in [
        ("uri", "relative/path"),
        ("uri", "https://example.com/#fragment"),
        ("uri", "https://example.com/a b"),
        ("uri", "https://example.com/%zz"),
        ("date", "2023-02-29"),
        ("date", "2026-1-06"),
        ("at", "2026-12-06 10:00"),
        ("at", "yesterday"),
    ] {
        let detail = json!({ "type": "t", member: value });
        assert_eq!(
            compiled.check(&detail).expect_err(value).pointer,
            format!("/{member}"),
            "{value}"
        );
    }
}

#[test]
fn types_values_lengths_numbers_and_arrays_are_checked() {
    let schema = json!({
        "type": "object",
        "required": ["n"],
        "properties": {
            "n": { "type": "integer", "minimum": 1, "maximum": 10 },
            "x": { "type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 1.5 },
            "s": { "type": ["string", "null"], "minLength": 2, "maxLength": 3 },
            "e": { "enum": ["a", 1] },
            "c": { "const": { "k": [1, 2] } },
            "list": { "type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": true, "items": { "type": "boolean" } }
        }
    });
    let compiled = DetailsSchema::compile(&schema).expect("compiles");
    compiled
        .check(&json!({ "type": "t", "n": 1.0, "x": 1, "s": "açã", "e": 1.0, "c": { "k": [1, 2.0] }, "list": [true] }))
        .expect("accepted: 1.0 is an integer, numbers compare by value, lengths count characters");
    compiled
        .check(&json!({ "type": "t", "n": 10, "s": null }))
        .expect("null is allowed");
    for (detail, pointer, reason) in [
        (json!({ "type": "t" }), "/n", "is required and missing"),
        (
            json!({ "type": "t", "n": 1.5 }),
            "/n",
            "is not of a type the schema allows",
        ),
        (
            json!({ "type": "t", "n": 0 }),
            "/n",
            "is less than the minimum",
        ),
        (
            json!({ "type": "t", "n": 11 }),
            "/n",
            "is more than the maximum",
        ),
        (
            json!({ "type": "t", "n": 1, "x": 0 }),
            "/x",
            "is not more than the exclusive minimum",
        ),
        (
            json!({ "type": "t", "n": 1, "x": 1.5 }),
            "/x",
            "is not less than the exclusive maximum",
        ),
        (
            json!({ "type": "t", "n": 1, "s": "a" }),
            "/s",
            "is shorter than the schema allows",
        ),
        (
            json!({ "type": "t", "n": 1, "s": "abcd" }),
            "/s",
            "is longer than the schema allows",
        ),
        (
            json!({ "type": "t", "n": 1, "e": "b" }),
            "/e",
            "is not one of the values the schema allows",
        ),
        (
            json!({ "type": "t", "n": 1, "c": { "k": [2, 1] } }),
            "/c",
            "is not the value the schema requires",
        ),
        (
            json!({ "type": "t", "n": 1, "list": [] }),
            "/list",
            "has fewer elements than the schema allows",
        ),
        (
            json!({ "type": "t", "n": 1, "list": [true, false, true] }),
            "/list",
            "has more elements than the schema allows",
        ),
        (
            json!({ "type": "t", "n": 1, "list": [true, true] }),
            "/list",
            "holds an element twice",
        ),
        (
            json!({ "type": "t", "n": 1, "list": ["yes"] }),
            "/list/0",
            "is not of a type the schema allows",
        ),
    ] {
        let failure = compiled.check(&detail).expect_err(reason);
        assert_eq!(
            (failure.pointer.as_str(), failure.reason),
            (pointer, reason),
            "{detail}"
        );
    }
}

#[test]
fn malformed_keywords_are_refused() {
    for keyword in [
        json!({ "type": "text" }),
        json!({ "type": ["string", "string"] }),
        json!({ "type": [] }),
        json!({ "enum": [] }),
        json!({ "required": "a" }),
        json!({ "required": ["a", "a"] }),
        json!({ "minLength": -1 }),
        json!({ "maxItems": 1.5 }),
        json!({ "minimum": "1" }),
        json!({ "uniqueItems": "yes" }),
        json!({ "items": [{}] }),
        json!({ "items": true }),
        json!({ "properties": [] }),
        json!({ "$defs": {} }),
    ] {
        let schema = json!({ "type": "object", "properties": { "a": keyword } });
        assert_eq!(
            refused(&schema).0,
            "oauth.authorization_details_schema_invalid",
            "{keyword}"
        );
    }
}

#[test]
fn a_placeholder_names_only_a_member_bounded_to_one_hundred_characters() {
    let schema = DetailsSchema::compile(&json!({
        "type": "object",
        "$defs": { "short": { "type": "string", "maxLength": 20 } },
        "properties": {
            "short": { "type": "string", "maxLength": 100 },
            "long": { "type": "string", "maxLength": 101 },
            "free": { "type": "string" },
            "count": { "type": "integer" },
            "flag": { "type": "boolean" },
            "choice": { "enum": ["a", "b"] },
            "fixed": { "const": "x" },
            "actions": { "type": "array", "items": { "enum": ["initiate"] } },
            "names": { "type": "array", "items": { "type": "string" } },
            "nested": { "type": "object", "properties": { "by_reference": { "$ref": "#/$defs/short" } } }
        }
    }))
    .expect("compiles");
    for bounded in [
        "/short",
        "/count",
        "/flag",
        "/choice",
        "/fixed",
        "/actions",
        "/nested/by_reference",
    ] {
        assert!(schema.is_bounded(bounded), "{bounded}");
    }
    for unbounded in [
        "/long", "/free", "/names", "/nested", "/missing", "", "short",
    ] {
        assert!(!schema.is_bounded(unbounded), "{unbounded}");
    }
}
