use mergen::scope::{Scope, WebTarget};
use std::process::Command;

#[test]
fn counts_unique_ipv4_after_exclusions() {
    let file = r#"
allow = ["192.0.2.0/24", "192.0.2.1/32", "198.51.100.1"]
exclude = ["192.0.2.255"]
"#;
    let scope = Scope::parse(Some("192.0.2.0"), Some(file)).unwrap();
    assert_eq!(scope.network.len(), 256);
    assert!(scope.network.contains(&"198.51.100.1".parse().unwrap()));
    assert!(!scope.network.contains(&"192.0.2.255".parse().unwrap()));
    assert!(Scope::parse(Some("203.0.113.1"), Some(file)).is_err());
}

#[test]
fn handles_prefix_boundaries() {
    for target in ["0.0.0.0/0", "128.0.0.0/1", "192.0.2.0/33"] {
        assert!(Scope::parse(Some(target), None).is_err(), "{target}");
    }
    for target in ["0.0.0.0/32", "255.255.255.255/32"] {
        let scope = Scope::parse(Some(target), None).unwrap();
        assert_eq!(scope.network.len(), 1, "{target}");
    }
}

#[test]
fn keeps_web_identity_separate_from_network_authority() {
    let scope = Scope::parse(
        None,
        Some(r#"allow = ["Example.test.", "example.test", "https://192.0.2.1/app/"]"#),
    )
    .unwrap();
    assert!(scope.network.is_empty());
    assert_eq!(scope.web.len(), 2);
    assert!(
        scope
            .web
            .contains(&WebTarget::Hostname("example.test".into()))
    );
    assert!(
        scope
            .web
            .contains(&WebTarget::Url("https://192.0.2.1/app/".into()))
    );
}

#[test]
fn retains_denials_and_matches_path_segments() {
    let file = r#"
allow = ["https://example.test/", "https://example.test/private/item", "https://example.test/private-data"]
exclude = ["https://example.test./private", "192.0.2.0/24"]
"#;
    let scope = Scope::parse(None, Some(file)).unwrap();
    assert_eq!(
        scope.excluded,
        ["https://example.test./private", "192.0.2.0/24"]
    );
    assert_eq!(
        scope.web,
        [
            WebTarget::Url("https://example.test/".into()),
            WebTarget::Url("https://example.test/private-data".into()),
        ]
        .into(),
    );
}

#[test]
fn explicit_url_grants_only_the_single_trailing_slash_alias() {
    let address = "192.0.2.10".parse().unwrap();
    let scope = Scope::parse(Some("http://example.test/parent/app/"), None).unwrap();
    for allowed in [
        "http://example.test/parent/app/",
        "http://example.test/parent/app",
        "http://example.test:80/parent/app",
    ] {
        assert!(
            scope.permits_explicit_url(&url::Url::parse(allowed).unwrap(), address),
            "{allowed}"
        );
    }
    for denied in [
        "http://example.test/",
        "http://example.test/parent/",
        "http://example.test/parent/app2",
        "http://example.test/parent/app/child",
        "http://example.test/parent/app//",
        "http://example.test/parent//app",
        "http://example.test/parent/app%2f",
        "http://example.test/parent/app?x=1",
        "http://example.test/parent/app#fragment",
        "http://user@example.test/parent/app",
        "http://other.test/parent/app",
        "https://example.test/parent/app",
        "http://example.test:81/parent/app",
    ] {
        assert!(
            !scope.permits_explicit_url(&url::Url::parse(denied).unwrap(), address),
            "{denied}"
        );
    }
    let slashless = Scope::parse(Some("http://example.test/parent/app"), None).unwrap();
    assert!(!slashless.permits_explicit_url(
        &url::Url::parse("http://example.test/parent/app/").unwrap(),
        address
    ));
    let double = Scope::parse(Some("http://example.test/parent/app//"), None).unwrap();
    assert!(!double.permits_explicit_url(
        &url::Url::parse("http://example.test/parent/app/").unwrap(),
        address
    ));
}

#[test]
fn explicit_url_alias_never_overrides_denials() {
    let address = "192.0.2.10".parse().unwrap();
    let alias = url::Url::parse("http://example.test/app").unwrap();
    for excluded in ["http://example.test/app", "example.test", "192.0.2.0/24"] {
        let mut scope = Scope::parse(Some("http://example.test/app/"), None).unwrap();
        scope.excluded.push(excluded.into());
        assert!(!scope.permits_explicit_url(&alias, address), "{excluded}");
    }
    assert!(
        Scope::parse(
            Some("http://example.test/app/"),
            Some(r#"exclude = ["http://example.test/app"]"#)
        )
        .is_err()
    );
    let ip_url = Scope::parse(Some("http://192.0.2.10/app/"), None).unwrap();
    assert!(!ip_url.permits_explicit_url(
        &url::Url::parse("http://192.0.2.10/app").unwrap(),
        "192.0.2.11".parse().unwrap()
    ));
}

#[test]
fn rejects_ambiguous_targets() {
    for target in [
        "::1",
        "http://[::1]/",
        "http://192.1/",
        "192.1",
        "http://example.test/a/../b",
        "http://example.test/a/%2e%2e/b",
        "http://example.test/a/%2fb",
        "http://user@example.test/",
        "http://@example.test/",
        "http://example.test/?",
        "http://example.test/#",
        "http:///example.test/",
    ] {
        assert!(Scope::parse(Some(target), None).is_err(), "{target}");
    }
}

#[test]
fn invalid_cli_input_has_usage_exit_code() {
    for args in [
        &["scan", "--dry-run"][..],
        &["scan", "http://example.test/?", "--dry-run"],
        &["scan", "192.0.2.1", "--profile", "unknown", "--dry-run"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_mergen"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
}
