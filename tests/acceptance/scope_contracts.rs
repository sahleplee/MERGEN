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
