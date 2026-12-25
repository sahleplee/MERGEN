use mergen::{
    adapters::rustscan::{self, TOP1000},
    model::{Observation, Profile},
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, net::Ipv4Addr};

const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

fn ports(values: &[u16]) -> BTreeSet<u16> {
    values.iter().copied().collect()
}

#[test]
fn source_format_fixture_produces_only_authorized_port_evidence() {
    let raw = include_bytes!("fixtures/rustscan/upstream-format-open.txt");
    let observations =
        rustscan::parse_output(raw, TARGET, &ports(&[22, 80, 443]), "raw-1").unwrap();
    assert_eq!(observations.len(), 3);
    for (observation, expected) in observations.iter().zip([22, 80, 443]) {
        assert!(
            matches!(observation, Observation::OpenTcpPort {address, port, evidence_id}
            if *address == TARGET && port.get() == expected && evidence_id == "raw-1")
        );
    }
}

#[test]
fn no_open_ports_is_empty_stdout_only() {
    assert!(
        rustscan::parse_output(b"", TARGET, &ports(&[80]), "raw-1")
            .unwrap()
            .is_empty()
    );
    for raw in ["\n", "192.0.2.10 -> []\n", "No ports found\n"] {
        assert!(rustscan::parse_output(raw.as_bytes(), TARGET, &ports(&[80]), "raw-1").is_err());
    }
}

#[test]
fn rejects_malformed_out_of_scope_and_truncated_output_atomically() {
    for raw in [
        "192.0.2.11 -> [80]\n",
        "example.org -> [80]\n",
        "::1 -> [80]\n",
        "192.0.2.10 -> [81]\n",
        "192.0.2.10 -> [0]\n",
        "192.0.2.10 -> [65536]\n",
        "192.0.2.10 -> [-1]\n",
        "192.0.2.10 -> [+80]\n",
        "192.0.2.10 -> [080]\n",
        "192.0.2.10 -> [80,]\n",
        "192.0.2.10 -> [80, 443]\n",
        "192.0.2.10 -> [80]",
        "192.0.2.10 -> [80\n",
        "192.0.2.10 -> [80]\n\n",
        "192.0.2.10 -> [80]\n192.0.2.10 -> [443]\n",
        "192.0.2.10 -> [80]\r\n",
        "\u{1b}[31m192.0.2.10 -> [80]\n",
        "{\"ip\":\"192.0.2.10\",\"ports\":[80]}\n",
    ] {
        assert!(
            rustscan::parse_output(raw.as_bytes(), TARGET, &ports(&[80, 443]), "raw-1").is_err(),
            "accepted {raw:?}"
        );
    }
    assert!(rustscan::parse_output(b"\xff", TARGET, &ports(&[80]), "raw-1").is_err());
}

#[test]
fn requires_valid_parser_contract_even_for_empty_stdout() {
    for expected in [BTreeSet::new(), ports(&[0]), ports(&[0, 80])] {
        assert!(rustscan::parse_output(b"", TARGET, &expected, "raw-1").is_err());
    }
    assert!(rustscan::parse_output(b"", TARGET, &ports(&[80]), "").is_err());
}

#[test]
fn repeated_authorized_ports_produce_one_observation() {
    let observations =
        rustscan::parse_output(b"192.0.2.10 -> [80,80]\n", TARGET, &ports(&[80]), "raw-1").unwrap();
    assert_eq!(observations.len(), 1);
    assert!(matches!(observations[0], Observation::OpenTcpPort {port, ..} if port.get() == 80));
}

#[test]
fn version_gate_requires_exact_supported_upstream_version() {
    for banner in [b"rustscan 2.4.1\n".as_slice(), b"rustscan 2.4.1"] {
        let version = rustscan::parse_version(banner).unwrap();
        assert!(rustscan::validate_version(&version));
    }
    for banner in [
        "RustScan 2.4.1\n",
        "rustscan 2.4.1\nextra",
        "rustscan 2.4.1-0kali1\n",
        "rustscan 2.4\n",
        "rustscan 2.4.x\n",
    ] {
        assert!(rustscan::parse_version(banner.as_bytes()).is_none());
    }
    assert!(!rustscan::validate_version(
        &rustscan::parse_version(b"rustscan 2.5.0\n").unwrap()
    ));
}

#[test]
fn kali_release_241_requires_both_reported_version_and_qualified_binary_digest() {
    let version = rustscan::parse_version(include_bytes!(
        "fixtures/rustscan/captured-kali-2.4.1/version.stdout.txt"
    ))
    .unwrap();
    assert!(!rustscan::validate_version(&version));
    assert!(rustscan::validate_binary(
        &version,
        Some(rustscan::QUALIFIED_KALI_SHA256)
    ));
    assert!(!rustscan::validate_binary(&version, None));
    assert!(!rustscan::validate_binary(&version, Some("wrong digest")));
    assert!(!rustscan::validate_binary(
        "2.5.0",
        Some(rustscan::QUALIFIED_KALI_SHA256)
    ));
    assert!(rustscan::validate_binary("2.4.1", None));
}

#[test]
fn captured_kali_loopback_outputs_match_independent_listener_inventory() {
    let target = Ipv4Addr::LOCALHOST;
    let expected = ports(&[12222, 18080, 18081]);
    for raw in [
        include_bytes!("fixtures/rustscan/captured-kali-2.4.1/open-sparse.stdout.txt").as_slice(),
        include_bytes!("fixtures/rustscan/captured-kali-2.4.1/open-repeated-ports.stdout.txt"),
    ] {
        let observed = rustscan::parse_output(raw, target, &expected, "captured").unwrap();
        assert_eq!(observed.len(), 2);
        for (observation, expected_port) in observed.iter().zip([12222, 18080]) {
            assert!(
                matches!(observation, Observation::OpenTcpPort {port, ..} if port.get() == expected_port)
            );
        }
    }
    assert_eq!(
        rustscan::parse_output(
            include_bytes!("fixtures/rustscan/captured-kali-2.4.1/open-range.stdout.txt"),
            target,
            &ports(&[18080, 18081]),
            "captured"
        )
        .unwrap()
        .len(),
        1
    );
    assert!(
        rustscan::parse_output(
            include_bytes!("fixtures/rustscan/captured-kali-2.4.1/empty.stdout.txt"),
            target,
            &ports(&[18081]),
            "captured"
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn quick_list_is_pinned_to_upstream_241_and_standard_covers_tcp() {
    let quick = rustscan::ports(Profile::Quick, &BTreeSet::new());
    assert_eq!(quick.len(), 1000);
    assert_eq!(TOP1000.lines().count(), 1000);
    assert!(!quick.contains(&0));
    assert_eq!(
        Sha256::digest(TOP1000.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "9b90258e931a697e2a5f7d037e22a9c701e601be68fab4c4b3d944e6441409f2"
    );
    assert_eq!(
        rustscan::ports(Profile::Standard, &BTreeSet::new()),
        (1..=65535).collect()
    );
    assert_eq!(
        rustscan::ports(Profile::Quick, &ports(&[18080])),
        ports(&[18080])
    );
}

#[test]
fn arguments_disable_scripts_configs_and_bound_connection_concurrency() {
    let args: Vec<_> = rustscan::args(TARGET, &ports(&[80, 443]), rustscan::DEFAULT_BATCH_SIZE)
        .into_iter()
        .map(|arg| arg.into_string().unwrap())
        .collect();
    assert_eq!(
        args,
        [
            "--greppable",
            "--scripts",
            "none",
            "--no-config",
            "--config-path",
            "/dev/null",
            "--ulimit",
            "5000",
            "--batch-size",
            "1500",
            "--timeout",
            "1500",
            "--addresses",
            "192.0.2.10",
            "--ports",
            "80,443"
        ]
    );
    let custom: Vec<_> = rustscan::args(TARGET, &ports(&[80]), 500)
        .into_iter()
        .map(|arg| arg.into_string().unwrap())
        .collect();
    assert!(custom.windows(2).any(|w| w == ["--ulimit", "5000"]));
    assert!(custom.windows(2).any(|w| w == ["--batch-size", "500"]));
}

#[test]
fn dense_and_fragmented_sets_fit_linux_per_argument_limit() {
    let all = rustscan::ports(Profile::Standard, &BTreeSet::new());
    let args = rustscan::args(TARGET, &all, rustscan::DEFAULT_BATCH_SIZE);
    assert_eq!(&args[14..], ["--range", "1-65535"]);
    let sparse: BTreeSet<u16> = (1..=65535).step_by(2).collect();
    let args = rustscan::args(TARGET, &sparse, rustscan::DEFAULT_BATCH_SIZE);
    let mut recovered = BTreeSet::new();
    let (pairs, remainder) = args[14..].as_chunks::<2>();
    assert!(remainder.is_empty());
    for pair in pairs {
        assert_eq!(pair[0], "--ports");
        let value = pair[1].to_str().unwrap();
        assert!(value.len() < 6000);
        recovered.extend(value.split(',').map(|port| port.parse::<u16>().unwrap()));
    }
    assert_eq!(recovered, sparse);
}

#[test]
fn nmap_range_format_preserves_endpoints_and_fragmented_ports() {
    assert_eq!(
        rustscan::port_ranges(&ports(&[1, 2, 3, 80, 443, 444, 65534, 65535])),
        "1-3,80,443-444,65534-65535"
    );
    assert_eq!(rustscan::port_ranges(&(1..=65535).collect()), "1-65535");
    assert_eq!(rustscan::port_ranges(&BTreeSet::new()), "");
}

#[test]
#[should_panic(expected = "invalid authorized TCP port set")]
fn empty_arguments_cannot_silently_expand_to_default_all_ports() {
    rustscan::args(TARGET, &BTreeSet::new(), rustscan::DEFAULT_BATCH_SIZE);
}
