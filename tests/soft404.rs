#[path = "../src/soft404.rs"]
mod soft404;

use sha2::{Digest, Sha256};
use soft404::{Classification, ResponseFingerprint, classify};

fn response(status: u16, body: &[u8]) -> ResponseFingerprint {
    ResponseFingerprint {
        status,
        body_sha256: Sha256::digest(body)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    }
}

#[test]
fn three_stable_missing_paths_group_matching_response_without_removing_it() {
    let missing = response(200, b"page not found");
    let references = vec![missing.clone(); 3];
    let candidates = [missing.clone(), response(200, b"real resource")];
    let classifications: Vec<_> = candidates
        .iter()
        .map(|candidate| classify(&references, Some(candidate)))
        .collect();
    assert_eq!(
        classifications,
        [Classification::Matched, Classification::Distinct]
    );
    assert_eq!(candidates[0], missing);
    assert_eq!(candidates.len(), 2);
}

#[test]
fn same_length_different_body_and_different_status_remain_candidates() {
    let missing = response(200, b"not found!");
    let references = vec![missing; 3];
    assert_eq!(b"not found!".len(), b"real page!".len());
    assert_eq!(
        classify(&references, Some(&response(200, b"real page!"))),
        Classification::Distinct
    );
    assert_eq!(
        classify(&references, Some(&response(403, b"not found!"))),
        Classification::Distinct
    );
}

#[test]
fn dynamic_or_inconsistent_references_are_not_conclusive() {
    let first = response(200, b"missing nonce one");
    let second = response(200, b"missing nonce two");
    let references = [first.clone(), second, first.clone()];
    assert_eq!(classify(&references, Some(&first)), Classification::Unknown);
    let references = [
        first.clone(),
        response(404, b"missing nonce one"),
        first.clone(),
    ];
    assert_eq!(classify(&references, Some(&first)), Classification::Unknown);
}

#[test]
fn incomplete_reference_or_candidate_measurement_is_unknown() {
    let candidate = response(200, b"missing");
    for count in [0, 1, 2, 4] {
        assert_eq!(
            classify(&vec![candidate.clone(); count], Some(&candidate)),
            Classification::Unknown
        );
    }
    assert_eq!(classify(&vec![candidate; 3], None), Classification::Unknown);
}

#[test]
fn invalid_fingerprints_never_match_even_when_all_identical() {
    for invalid in [
        ResponseFingerprint {
            status: 0,
            body_sha256: "a".repeat(64),
        },
        ResponseFingerprint {
            status: 600,
            body_sha256: "a".repeat(64),
        },
        ResponseFingerprint {
            status: 200,
            body_sha256: String::new(),
        },
        ResponseFingerprint {
            status: 200,
            body_sha256: "a".repeat(63),
        },
        ResponseFingerprint {
            status: 200,
            body_sha256: "g".repeat(64),
        },
    ] {
        assert_eq!(
            classify(&vec![invalid.clone(); 3], Some(&invalid)),
            Classification::Unknown
        );
        assert_eq!(
            classify(&vec![response(200, b"missing"); 3], Some(&invalid)),
            Classification::Unknown
        );
    }
}
