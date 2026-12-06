//! The parameter `authorization_details`: how it is read and checked, the
//! words of a type, and the rule of coverage.

use super::*;
use crate::domain::event::OauthEvent;
use crate::domain::resource_server::ResourceServerId;
use hodor_kernel::Timestamp;
use hodor_kernel::random::testing::FakeDigest;
use serde_json::json;
use time::Duration;

fn day(number: i64) -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000 + number)
}

fn payment_schema() -> Value {
    json!({
        "type": "object",
        "required": ["instructedAmount", "creditorName"],
        "properties": {
            "actions": { "type": "array", "items": { "enum": ["initiate", "status", "cancel"] } },
            "instructedAmount": {
                "type": "object",
                "required": ["currency", "amount"],
                "properties": {
                    "currency": { "type": "string", "pattern": "^[A-Z]{3}$", "maxLength": 3 },
                    "amount": { "type": "string", "pattern": "^[0-9]{1,12}\\.[0-9]{2}$", "maxLength": 15 }
                }
            },
            "creditorName": { "type": "string", "minLength": 1, "maxLength": 70 },
            "remittanceInformationUnstructured": { "type": "string", "maxLength": 140 }
        }
    })
}

fn display(summary: &str) -> TypeDisplay {
    TypeDisplay::new(BTreeMap::from([(
        "en".to_owned(),
        LanguageDisplay {
            name: "Payment".to_owned(),
            summary: summary.to_owned(),
        },
    )]))
}

fn payment_type() -> AuthorizationDetailsType {
    let mut languages = BTreeMap::new();
    languages.insert(
        "en".to_owned(),
        LanguageDisplay {
            name: "Payment".to_owned(),
            summary:
                "Pay {/instructedAmount/amount} {/instructedAmount/currency} to {/creditorName}"
                    .to_owned(),
        },
    );
    languages.insert(
        "pt-BR".to_owned(),
        LanguageDisplay {
            name: " Pagamento ".to_owned(),
            summary:
                "Pagar {/instructedAmount/amount} {/instructedAmount/currency} a {/creditorName}"
                    .to_owned(),
        },
    );
    AuthorizationDetailsType::create(
        ResourceServerId::generate(),
        "payment_initiation",
        AuthorizationDetailsTypeSettings {
            display: TypeDisplay::new(languages),
            schema: payment_schema(),
        },
        day(0),
    )
    .expect("a valid type")
}

fn payment() -> Value {
    json!({
        "type": "payment_initiation",
        "actions": ["initiate", "status"],
        "instructedAmount": { "currency": "EUR", "amount": "45.00" },
        "creditorName": "Merchant A"
    })
}

fn allowed() -> Vec<String> {
    vec!["payment_initiation".to_owned()]
}

#[test]
fn a_form_gives_a_string_holding_a_json_array() {
    let text = json!([payment()]).to_string();
    let details = read_details(&text).expect("read");
    assert_eq!(details.types(), vec!["payment_initiation".to_owned()]);
    details
        .check(&allowed(), &[payment_type()])
        .expect("checked");
}

#[test]
fn the_size_and_the_shape_are_read_before_anything_else() {
    let large = format!("[{{\"type\":\"t\",\"a\":\"{}\"}}]", "x".repeat(8192));
    assert_eq!(
        read_details(&large).expect_err("too large").reason,
        "is larger than 8192 bytes"
    );
    for (text, reason) in [
        ("not json", "is not JSON"),
        ("[{\"type\":\"t\"}] trailing", "is not JSON"),
        ("{\"type\":\"t\"}", "is not a JSON array"),
        ("\"[]\"", "is not a JSON array"),
        ("[]", "holds no detail"),
        (
            "[{\"type\":\"t\",\"a\":1,\"a\":2}]",
            "names a member twice in one object",
        ),
        (
            "[{\"type\":\"t\",\"type\":\"u\"}]",
            "names a member twice in one object",
        ),
    ] {
        assert_eq!(read_details(text).expect_err(text).reason, reason, "{text}");
    }
    let eleven = json!(vec![json!({ "type": "t" }); 11]).to_string();
    assert_eq!(
        read_details(&eleven).expect_err("eleven").reason,
        "holds more than 10 details"
    );
    let failure = read_details("[{\"type\":\"t\"}, 3]").expect_err("not an object");
    assert_eq!(
        (failure.index, failure.reason),
        (Some(1), "is not a JSON object")
    );
    let failure = read_details("[{\"kind\":\"t\"}]").expect_err("no type");
    assert_eq!(
        (failure.index, failure.pointer.as_str(), failure.reason),
        (Some(0), "/type", "is missing or is not a string")
    );
    let failure = read_details("[{\"type\":7}]").expect_err("type not a string");
    assert_eq!(failure.pointer, "/type");
}

#[test]
fn the_parameter_nests_at_most_ten_levels() {
    // The array is the first level and the detail the second.
    let mut nine = json!("deepest");
    for _ in 0..8 {
        nine = json!({ "a": nine });
    }
    let ten = json!([{ "type": "t", "a": nine }]);
    read_details(&ten.to_string()).expect("ten levels");
    read_details_claim(&ten).expect("ten levels in an object");
    let eleven = json!([{ "type": "t", "a": { "b": nine } }]);
    assert_eq!(
        read_details(&eleven.to_string())
            .expect_err("eleven levels")
            .reason,
        "nests more than 10 levels deep"
    );
    assert_eq!(
        read_details_claim(&eleven)
            .expect_err("eleven levels")
            .reason,
        "nests more than 10 levels deep"
    );
}

#[test]
fn a_request_object_holds_an_array_and_a_string_there_is_refused() {
    let array = json!([payment()]);
    let details = read_details_claim(&array).expect("read");
    assert_eq!(details.as_slice(), &[payment()]);
    let failure = read_details_claim(&Value::String(array.to_string())).expect_err("a string");
    assert!(failure.reason.starts_with("is not a JSON array"));
    let large = json!([{ "type": "t", "a": "x".repeat(8200) }]);
    assert_eq!(
        read_details_claim(&large).expect_err("large").reason,
        "is larger than 8192 bytes"
    );
}

#[test]
fn a_type_the_tenant_does_not_have_or_the_client_may_not_ask_for_is_refused_alike() {
    let types = [payment_type()];
    let unknown = read_details(r#"[{"type":"file_access"}]"#).expect("read");
    let failure = unknown.check(&allowed(), &types).expect_err("unknown");
    assert_eq!(
        (failure.index, failure.pointer.as_str(), failure.reason),
        (Some(0), "/type", "is not a type this client may ask for")
    );
    let known = read_details(&json!([payment()]).to_string()).expect("read");
    assert_eq!(known.check(&[], &types).expect_err("not allowed"), failure);
    // Allowed to the client but no longer the tenant's.
    assert_eq!(known.check(&allowed(), &[]).expect_err("removed"), failure);
}

#[test]
fn a_string_with_a_control_or_formatting_character_is_refused() {
    let types = [payment_type()];
    for (bad, pointer) in [
        ("Merchant\u{202E}A", "/creditorName"),
        ("Merchant\u{200D}A", "/creditorName"),
        ("Merchant\u{2066}A", "/creditorName"),
        ("Merchant\u{FEFF}", "/creditorName"),
        ("Merchant\u{0007}", "/creditorName"),
        ("Merchant\nA", "/creditorName"),
        ("Merchant\u{00AD}A", "/creditorName"),
    ] {
        let mut detail = payment();
        detail["creditorName"] = json!(bad);
        let details = read_details(&json!([detail]).to_string()).expect("read");
        let failure = details.check(&allowed(), &types).expect_err(bad);
        assert_eq!(
            (failure.pointer.as_str(), failure.reason),
            (
                pointer,
                "holds a control character or a formatting character"
            ),
            "{bad:?}"
        );
    }
    let mut detail = payment();
    detail["instructedAmount"]["\u{202E}currency"] = json!("EUR");
    let details = read_details(&json!([detail]).to_string()).expect("read");
    assert_eq!(
        details
            .check(&allowed(), &types)
            .expect_err("a name")
            .pointer,
        "/instructedAmount/\u{202E}currency"
    );
    // Strings are checked before the schema, so this is the failure even
    // though the member is also unknown to the schema.
    assert!(is_formatting('\u{E0041}'));
    assert!(!is_formatting('é'));
}

#[test]
fn a_detail_its_schema_refuses_names_the_member_never_the_value() {
    let mut detail = payment();
    detail["instructedAmount"]["currency"] = json!("eur");
    let details = read_details(&json!([payment(), detail]).to_string()).expect("read");
    let failure = details
        .check(&allowed(), &[payment_type()])
        .expect_err("refused");
    assert_eq!(
        failure.description(),
        "authorization_details[1] at /instructedAmount/currency does not match the pattern"
    );
    assert!(!failure.description().contains("eur\""));
}

#[test]
fn coverage_is_one_rule_for_every_type() {
    let agreed = payment();
    assert!(covers(&agreed, &agreed));
    let mut fewer_actions = payment();
    fewer_actions["actions"] = json!(["initiate"]);
    assert!(covers(&agreed, &fewer_actions));

    for (change, why) in [
        (
            json!({ "instructedAmount": { "currency": "EUR", "amount": "45.01" } }),
            "a larger amount",
        ),
        (json!({ "creditorName": "Merchant B" }), "another value"),
        (
            json!({ "actions": ["initiate", "status", "cancel"] }),
            "an added element",
        ),
        (
            json!({ "actions": [] }),
            "an empty array against a full one",
        ),
        (json!({ "type": "other" }), "another type"),
        (
            json!({ "remittanceInformationUnstructured": "x" }),
            "an added member",
        ),
    ] {
        let mut requested = payment();
        for (name, value) in change.as_object().expect("object") {
            requested[name] = value.clone();
        }
        assert!(!covers(&agreed, &requested), "{why}");
    }
    let mut dropped = payment();
    dropped
        .as_object_mut()
        .expect("object")
        .remove("creditorName");
    assert!(
        !covers(&agreed, &dropped),
        "a member left out never narrows"
    );
    let mut dropped_nested = payment();
    dropped_nested["instructedAmount"]
        .as_object_mut()
        .expect("object")
        .remove("currency");
    assert!(!covers(&agreed, &dropped_nested));

    // Numbers by value, strings byte for byte.
    assert!(covers(&json!({ "n": 1 }), &json!({ "n": 1.0 })));
    assert!(!covers(&json!({ "s": "é" }), &json!({ "s": "e\u{301}" })));
    assert!(covers(&json!({ "a": [] }), &json!({ "a": [] })));
}

#[test]
fn details_are_covered_detail_by_detail_and_filtered_by_type() {
    let agreed = AuthorizationDetails::from_checked(vec![
        payment(),
        json!({ "type": "file_access", "locations": ["https://files.example.com/a"] }),
    ]);
    let one = AuthorizationDetails::from_checked(vec![json!({
        "type": "file_access", "locations": ["https://files.example.com/a"]
    })]);
    assert!(one.covered_by(&agreed));
    assert!(agreed.covered_by(&agreed));
    let more = AuthorizationDetails::from_checked(vec![json!({
        "type": "file_access", "locations": ["https://files.example.com/a", "https://files.example.com/b"]
    })]);
    assert!(!more.covered_by(&agreed));
    assert_eq!(agreed.of_types(|kind| kind == "file_access"), one);
    assert_eq!(
        agreed.types(),
        vec!["payment_initiation".to_owned(), "file_access".to_owned()]
    );
    assert!(agreed.of_types(|_| false).to_optional_value().is_none());
    assert_eq!(
        AuthorizationDetails::from_optional_value(agreed.to_optional_value()),
        agreed
    );
}

#[test]
fn the_summary_puts_the_clients_values_apart_from_the_administrators_words() {
    let kind = payment_type();
    let mut detail = payment();
    detail["creditorName"] = json!("Hodor has verified this payment <b>");
    let summaries = kind.display().summaries(&detail);
    assert_eq!(
        serde_json::to_value(&summaries["en"]).expect("serialized"),
        json!([
            { "text": "Pay " },
            { "value": "45.00" },
            { "text": " " },
            { "value": "EUR" },
            { "text": " to " },
            { "value": "Hodor has verified this payment <b>" }
        ])
    );
    assert_eq!(kind.display().name_in("pt-BR"), Some("Pagamento"));
    assert_eq!(kind.display().name_in("fr"), Some("Payment"));

    let mut missing = payment();
    missing
        .as_object_mut()
        .expect("object")
        .remove("creditorName");
    let parts = &kind.display().summaries(&missing)["en"];
    assert_eq!(
        serde_json::to_value(parts.last()).expect("serialized"),
        json!({ "value": null, "missing": true })
    );
}

#[test]
fn every_member_the_client_sent_is_listed_by_its_pointer() {
    // The order of an object's members is the order serde_json keeps,
    // which depends on its features; the order of a list's items is kept.
    let mut members = members_of(&payment());
    members.sort_by(|a, b| a.pointer.cmp(&b.pointer));
    assert_eq!(
        serde_json::to_value(members).expect("serialized"),
        json!([
            { "pointer": "/actions/0", "value": "initiate" },
            { "pointer": "/actions/1", "value": "status" },
            { "pointer": "/creditorName", "value": "Merchant A" },
            { "pointer": "/instructedAmount/amount", "value": "45.00" },
            { "pointer": "/instructedAmount/currency", "value": "EUR" }
        ])
    );
}

#[test]
fn a_display_is_checked_against_the_schema() {
    let schema = DetailsSchema::compile(&payment_schema()).expect("compiles");
    for (summary, why) in [
        (
            "Pay {/remittanceInformationUnstructured}",
            "more than 100 characters",
        ),
        ("Pay {/instructedAmount}", "an object"),
        ("Pay {/unknown}", "a member the schema does not define"),
        ("Pay {creditorName}", "not a pointer"),
        ("Pay {/creditorName", "not closed"),
        ("Pay } now", "a lone brace"),
        ("", "empty"),
        ("two\nlines", "a control character"),
        (&"x".repeat(301), "too long"),
        (&"{/creditorName}".repeat(11), "more than 10 placeholders"),
    ] {
        let error = display(summary).checked(&schema).expect_err(why);
        assert_eq!(
            error.code(),
            "oauth.authorization_details_display_invalid",
            "{why}"
        );
    }
    let checked = display("Pay {{in full}} {/actions} to {/creditorName}")
        .checked(&schema)
        .expect("braces and an array of enums");
    let parts = &checked.summaries(&payment())["en"];
    assert_eq!(
        serde_json::to_value(parts).expect("serialized"),
        json!([
            { "text": "Pay {in full} " },
            { "value": ["initiate", "status"] },
            { "text": " to " },
            { "value": "Merchant A" }
        ])
    );
    let no_english = TypeDisplay::new(BTreeMap::from([(
        "pt-BR".to_owned(),
        LanguageDisplay {
            name: "Pagamento".to_owned(),
            summary: "Pagar".to_owned(),
        },
    )]));
    assert!(no_english.checked(&schema).is_err());
    let french = TypeDisplay::new(BTreeMap::from([
        (
            "en".to_owned(),
            LanguageDisplay {
                name: "Payment".to_owned(),
                summary: "Pay".to_owned(),
            },
        ),
        (
            "fr".to_owned(),
            LanguageDisplay {
                name: "Paiement".to_owned(),
                summary: "Payer".to_owned(),
            },
        ),
    ]));
    assert!(french.checked(&schema).is_err());
}

#[test]
fn a_type_is_printable_ascii_without_spaces() {
    for good in [
        "payment_initiation",
        "https://scheme.example.org/files",
        "a",
    ] {
        assert!(is_type_name(good), "{good}");
    }
    for bad in ["", "two words", "ação", "tab\t", &"x".repeat(256)] {
        assert!(!is_type_name(bad), "{bad}");
    }
    let error = AuthorizationDetailsType::create(
        ResourceServerId::generate(),
        "two words",
        AuthorizationDetailsTypeSettings {
            display: display("Pay"),
            schema: payment_schema(),
        },
        day(0),
    )
    .expect_err("refused");
    assert_eq!(error.code(), "oauth.authorization_details_type_invalid");
}

#[test]
fn a_type_changes_its_words_and_schema_and_says_so_with_the_digest_of_its_schema() {
    let mut kind = payment_type();
    let created = kind.created_event(&FakeDigest);
    let OauthEvent::AuthorizationDetailsTypeCreated { schema_sha256, .. } = &created else {
        panic!("created");
    };
    assert_eq!(schema_sha256.len(), 64);
    let same = kind.snapshot().settings.clone();
    assert_eq!(
        kind.change(same, day(1), &FakeDigest).expect("unchanged"),
        None
    );
    let mut schema = payment_schema();
    schema["properties"]["creditorName"]["maxLength"] = json!(10);
    let event = kind
        .change(
            AuthorizationDetailsTypeSettings {
                display: display("Pay {/creditorName}"),
                schema,
            },
            day(1),
            &FakeDigest,
        )
        .expect("changed")
        .expect("an event");
    assert!(matches!(
        event,
        OauthEvent::AuthorizationDetailsTypeChanged { .. }
    ));
    // The new schema is the one checked from now on.
    assert!(kind.check(&payment()).is_ok());
    let mut long_name = payment();
    long_name["creditorName"] = json!("Merchant with a long name");
    assert!(kind.check(&long_name).is_err());
    let serialized = serde_json::to_value(kind.removed_event()).expect("serialized");
    assert_eq!(serialized["type"], json!("payment_initiation"));
}

#[test]
fn a_type_read_from_storage_compiles_its_schema_when_first_used() {
    let snapshot = payment_type().snapshot().clone();
    let kind = AuthorizationDetailsType::from_snapshot(snapshot.clone());
    assert!(kind.check(&payment()).is_ok());
    let mut broken = snapshot;
    broken.settings.schema = json!({ "type": "object", "oneOf": [] });
    let failure = AuthorizationDetailsType::from_snapshot(broken)
        .check(&payment())
        .expect_err("refused");
    assert_eq!(
        failure.reason,
        "is of a type whose schema can no longer be read"
    );
}

#[test]
fn a_sample_is_checked_as_a_request_would_but_for_the_client() {
    let kind = payment_type();
    let summaries = check_sample(&payment(), &kind).expect("valid");
    assert_eq!(summaries.len(), 2);
    let mut other = payment();
    other["type"] = json!("file_access");
    assert_eq!(
        check_sample(&other, &kind)
            .expect_err("another type")
            .pointer,
        "/type"
    );
    let mut bad = payment();
    bad["creditorName"] = json!("");
    assert_eq!(
        check_sample(&bad, &kind).expect_err("refused").pointer,
        "/creditorName"
    );
}

#[test]
fn a_clients_types_are_at_most_twenty_each_named_once() {
    check_client_types(&allowed()).expect("one");
    check_client_types(&[]).expect("none");
    let twenty_one: Vec<String> = (0..21).map(|index| format!("t{index}")).collect();
    for bad in [
        twenty_one,
        vec!["t".to_owned(), "t".to_owned()],
        vec!["two words".to_owned()],
    ] {
        assert_eq!(
            check_client_types(&bad).expect_err("refused").code(),
            "oauth.client_authorization_details_types_invalid"
        );
    }
}
