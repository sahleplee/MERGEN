use mergen::{
    model::{Limits, Observation, Profile, ServiceMethod},
    scope::{Scope, WebTarget},
};
use std::num::NonZeroU16;

#[test]
fn scope_limits_unique_ipv4_addresses_after_exclusions() {
    let scope = Scope::parse(
        Some("192.0.2.10"),
        Some(
            r#"
            allow = ["192.0.2.0/23", "192.0.2.0/25"]
            exclude = ["192.0.3.0/24"]
        "#,
        ),
    )
    .unwrap();
    assert_eq!(scope.network.len(), 256);
    assert!(Scope::parse(Some("192.0.2.0/23"), None).is_err());
    assert!(Scope::parse(Some("0.0.0.0/0"), None).is_err());
}

#[test]
fn web_targets_do_not_grant_network_scope() {
    let scope = Scope::parse(
        Some("https://example.test/app/"),
        Some(
            r#"
            allow = ["https://example.test/private/page", "blocked.test"]
            exclude = ["https://example.test/private/", "blocked.test"]
        "#,
        ),
    )
    .unwrap();
    assert!(scope.network.is_empty());
    assert_eq!(
        scope.excluded,
        ["https://example.test/private/", "blocked.test"]
    );
    assert_eq!(
        scope.web.into_iter().collect::<Vec<_>>(),
        [WebTarget::Url("https://example.test/app/".into())]
    );
    assert!(Scope::parse(Some("https://example.test/app/../"), None).is_err());
    assert!(Scope::parse(Some("https://[::1]/"), None).is_err());
    assert!(Scope::parse(Some("https://example.test./app/%2f"), None).is_err());
    assert!(Scope::parse(Some("https://invalid_host.test/"), None).is_err());
    assert!(Scope::parse(Some("https://127.1/"), None).is_err());
}

#[test]
fn web_subpath_and_dns_address_exclusions_survive_scope_parsing() {
    let scope = Scope::parse(
        Some("example.test"),
        Some(
            r#"
            allow = ["https://example.test/app/"]
            exclude = ["https://example.test/app/private/", "192.0.2.0/24"]
        "#,
        ),
    )
    .unwrap();
    assert_eq!(scope.web.len(), 2);
    assert_eq!(
        scope.excluded,
        ["https://example.test/app/private/", "192.0.2.0/24"]
    );
}

#[test]
fn report_observation_preserves_service_evidence_method() {
    let value = serde_json::to_value(Observation::Service {
        address: "192.0.2.10".parse().unwrap(),
        port: NonZeroU16::new(8080).unwrap(),
        name: "http".into(),
        method: ServiceMethod::Table,
        tls: false,
        product: None,
        version: None,
        extrainfo: None,
        cpes: vec![],
        scripts: vec![],
        evidence_id: "sample".into(),
    })
    .unwrap();
    assert_eq!(value["kind"], "service");
    assert_eq!(value["method"], "table");
    assert_eq!(value["evidence_id"], "sample");
}

#[test]
fn directory_limits_follow_profiles() {
    let Limits {
        directory_depth, ..
    } = Profile::Quick.limits();
    assert_eq!(directory_depth, None);
    assert_eq!(Profile::Standard.limits().directory_depth, Some(2));
}

#[test]
fn cli_preview_and_missing_tool_doctor_have_distinct_exit_codes() {
    let binary = env!("CARGO_BIN_EXE_mergen");
    let preview = std::process::Command::new(binary)
        .args(["scan", "192.0.2.10", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(preview.status.success());
    let value: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(value["execution_available"], true);

    let live = std::process::Command::new(binary)
        .env("PATH", "")
        .args(["doctor"])
        .output()
        .unwrap();
    assert_eq!(live.status.code(), Some(2));
}
