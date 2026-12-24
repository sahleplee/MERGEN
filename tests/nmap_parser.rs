use mergen::{
    adapters::nmap::parse_nmap_xml,
    model::{Observation, ServiceMethod},
};
use std::{collections::BTreeSet, net::Ipv4Addr};

const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const EVIDENCE: &str = "evidence-1";

fn ports(values: &[u16]) -> BTreeSet<u16> {
    values.iter().copied().collect()
}

fn xml(body: &str) -> String {
    format!(
        r#"<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.99"><host><address addr="{TARGET}" addrtype="ipv4"/><ports>{body}</ports></host><runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>"#
    )
}

fn open_port(port: u16, service: &str) -> String {
    format!(r#"<port protocol="tcp" portid="{port}"><state state="open"/>{service}</port>"#)
}

#[test]
fn parses_captured_loopback_output_and_preserves_version() {
    let raw = include_bytes!("fixtures/nmap/nmap-7.991-loopback.xml");
    let result = parse_nmap_xml(raw, Ipv4Addr::LOCALHOST, &ports(&[18080, 18081]), EVIDENCE)
        .expect("captured loopback XML should parse");
    assert_eq!(result.tool_version, "7.991");
    assert_eq!(result.observations.len(), 2);
    assert!(matches!(
        result.observations[0],
        Observation::OpenTcpPort { address, port, ref evidence_id }
            if address == Ipv4Addr::LOCALHOST && port.get() == 18080 && evidence_id == EVIDENCE
    ));
    assert!(matches!(
        result.observations[1],
        Observation::Service {
            address,
            port,
            ref name,
            method: ServiceMethod::Probed,
            ref product,
            ref version,
            ref extrainfo,
            ref cpes,
            ref evidence_id,
            ..
        } if address == Ipv4Addr::LOCALHOST
            && port.get() == 18080
            && name == "http"
            && product.as_deref() == Some("SimpleHTTPServer")
            && version.as_deref() == Some("0.6")
            && extrainfo.as_deref() == Some("Python 3.14.8")
            && cpes.as_slice() == ["cpe:/a:python:simplehttpserver:0.6"]
            && evidence_id == EVIDENCE
    ));
}

#[test]
fn keeps_table_and_probed_methods_distinct() {
    let body = format!(
        "{}{}",
        open_port(8080, r#"<service name="http" method="table"/>"#),
        open_port(8081, r#"<service name="http-alt" method="probed"/>"#)
    );
    let result = parse_nmap_xml(
        xml(&body).as_bytes(),
        TARGET,
        &ports(&[8080, 8081]),
        EVIDENCE,
    )
    .unwrap();
    assert!(matches!(
        result.observations[1],
        Observation::Service { method: ServiceMethod::Table, ref name, .. } if name == "http"
    ));
    assert!(matches!(
        result.observations[3],
        Observation::Service { method: ServiceMethod::Probed, ref name, .. } if name == "http-alt"
    ));
}

#[test]
fn missing_or_unknown_service_method_keeps_open_port_only() {
    for service in [
        r#"<service name="http"/>"#,
        r#"<service name="http" method="future-method"/>"#,
    ] {
        let result = parse_nmap_xml(
            xml(&open_port(8080, service)).as_bytes(),
            TARGET,
            &ports(&[8080]),
            EVIDENCE,
        )
        .unwrap();
        assert_eq!(result.observations.len(), 1);
        assert!(matches!(
            result.observations[0],
            Observation::OpenTcpPort { .. }
        ));
    }
}

#[test]
fn service_ssl_tunnel_is_preserved_without_guessing_from_port_number() {
    let result = parse_nmap_xml(
        xml(&open_port(
            18080,
            r#"<service name="http" method="probed" tunnel="ssl"/>"#,
        ))
        .as_bytes(),
        TARGET,
        &ports(&[18080]),
        EVIDENCE,
    )
    .unwrap();
    assert!(matches!(
        result.observations[1],
        Observation::Service {
            tls: true,
            method: ServiceMethod::Probed,
            ..
        }
    ));
    let old: Observation = serde_json::from_str(r#"{"kind":"service","address":"192.0.2.10","port":443,"name":"http","method":"table","evidence_id":"old"}"#).unwrap();
    assert!(matches!(
        old,
        Observation::Service {
            tls: false,
            method: ServiceMethod::Table,
            ..
        }
    ));
}

#[test]
fn closed_only_success_has_no_observations() {
    let body = r#"<port protocol="tcp" portid="18081"><state state="closed"/></port>"#;
    let result = parse_nmap_xml(xml(body).as_bytes(), TARGET, &ports(&[18081]), EVIDENCE).unwrap();
    assert!(result.observations.is_empty());
}

#[test]
fn accepts_closed_ports_summarized_by_extraports_and_rejects_incomplete_coverage() {
    let closed = xml(
        r#"<extraports state="closed" count="1"><extrareasons reason="conn-refused" count="1"/></extraports>"#,
    );
    let result = parse_nmap_xml(closed.as_bytes(), TARGET, &ports(&[8080]), EVIDENCE).unwrap();
    assert!(result.observations.is_empty());

    let incomplete = xml(r#"<extraports state="closed" count="1"/>"#);
    assert!(
        parse_nmap_xml(
            incomplete.as_bytes(),
            TARGET,
            &ports(&[8080, 8081]),
            EVIDENCE
        )
        .is_err()
    );

    let missing_ports = xml("").replace("<ports></ports>", "");
    assert!(parse_nmap_xml(missing_ports.as_bytes(), TARGET, &ports(&[]), EVIDENCE).is_err());

    for state in ["open", "open|filtered"] {
        let aggregated_open = xml(&format!(r#"<extraports state="{state}" count="1"/>"#));
        assert!(
            parse_nmap_xml(
                aggregated_open.as_bytes(),
                TARGET,
                &ports(&[8080]),
                EVIDENCE
            )
            .is_err()
        );
    }
}

#[test]
fn rejects_malformed_and_truncated_xml_and_failed_exit() {
    let malformed_number =
        xml(r#"<port protocol="tcp" portid="oops"><state state="open"/></port>"#);
    let truncated = xml(r#"<port protocol="tcp" portid="8080"><state state="open"/>"#);
    let failed = xml(r#"<port protocol="tcp" portid="8080"><state state="open"/></port>"#)
        .replace("exit=\"success\"", "exit=\"error\"");
    for sample in [malformed_number, truncated, failed] {
        assert!(parse_nmap_xml(sample.as_bytes(), TARGET, &ports(&[8080]), EVIDENCE).is_err());
    }
}

#[test]
fn requires_complete_successful_runstats_and_one_host() {
    let no_runstats = xml("").replace(
        "<runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats>",
        "",
    );
    let no_finished = xml("").replace("<finished exit=\"success\"/>", "");
    let malformed_hosts = xml("").replace("total=\"1\"", "total=\"one\"");
    for sample in [no_runstats, no_finished, malformed_hosts] {
        assert!(parse_nmap_xml(sample.as_bytes(), TARGET, &ports(&[]), EVIDENCE).is_err());
    }
}

#[test]
fn rejects_out_of_scope_address_and_tcp_port() {
    let foreign = xml(&open_port(8080, "")).replace("192.0.2.10", "192.0.2.11");
    assert!(parse_nmap_xml(foreign.as_bytes(), TARGET, &ports(&[8080]), EVIDENCE).is_err());

    let outside_port = xml(&open_port(8081, ""));
    assert!(parse_nmap_xml(outside_port.as_bytes(), TARGET, &ports(&[8080]), EVIDENCE).is_err());
}

#[test]
fn rejects_udp_and_unknown_protocol_port_elements() {
    for protocol in ["udp", "sctp", "unknown"] {
        let sample = xml(&format!(
            r#"<port protocol="{protocol}" portid="8080"><state state="open"/></port>"#
        ));
        assert!(parse_nmap_xml(sample.as_bytes(), TARGET, &ports(&[8080]), EVIDENCE).is_err());
    }
}

#[test]
fn ignores_fake_ports_nested_in_script_extensions() {
    let body = format!(
        r#"{}<script id="extension"><port protocol="tcp" portid="9999"><state state="open"/><service name="fake" method="probed"/></port></script>"#,
        open_port(8080, r#"<service name="http" method="probed"/>"#)
    );
    let result = parse_nmap_xml(xml(&body).as_bytes(), TARGET, &ports(&[8080]), EVIDENCE).unwrap();
    assert_eq!(result.observations.len(), 2);
    assert!(
        matches!(result.observations[0], Observation::OpenTcpPort { port, .. } if port.get() == 8080)
    );
}

#[test]
fn rejects_duplicate_root_host_and_finished() {
    let valid = xml("");
    let duplicate_root = format!("{valid}{valid}");
    let duplicate_host = valid.replace(
        "</nmaprun>",
        "<host><address addr=\"192.0.2.10\" addrtype=\"ipv4\"/></host></nmaprun>",
    );
    let duplicate_finished =
        valid.replace("</runstats>", "<finished exit=\"success\"/></runstats>");
    for sample in [duplicate_root, duplicate_host, duplicate_finished] {
        assert!(parse_nmap_xml(sample.as_bytes(), TARGET, &ports(&[]), EVIDENCE).is_err());
    }
}

#[test]
fn external_doctype_is_ignored_without_entity_resolution() {
    let sample = xml("").replace(
        "<nmaprun",
        "<!DOCTYPE nmaprun SYSTEM \"https://example.invalid/nmap.dtd\"><nmaprun",
    );
    let result = parse_nmap_xml(sample.as_bytes(), TARGET, &ports(&[]), EVIDENCE).unwrap();
    assert!(result.observations.is_empty());
}

#[test]
fn validates_unknown_extension_attributes_and_rejects_custom_entities() {
    let duplicate_attribute = xml("<script id=\"x\" id=\"y\"/>");
    assert!(
        parse_nmap_xml(
            duplicate_attribute.as_bytes(),
            TARGET,
            &ports(&[]),
            EVIDENCE
        )
        .is_err()
    );

    let custom_entity = xml("<script>&custom;</script>");
    assert!(parse_nmap_xml(custom_entity.as_bytes(), TARGET, &ports(&[]), EVIDENCE).is_err());
}

#[test]
fn rejects_excessive_element_nesting() {
    let nested = format!("{}{}", "<x>".repeat(130), "</x>".repeat(130));
    let sample = xml(&nested);
    assert!(parse_nmap_xml(sample.as_bytes(), TARGET, &ports(&[]), EVIDENCE).is_err());
}
