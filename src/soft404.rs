/// A complete response body fingerprint; truncated or failed reads must not produce one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseFingerprint {
    pub status: u16,
    pub body_sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classification {
    Matched,
    Distinct,
    Unknown,
}

/// Classifies without discarding responses or claiming a distinct response is a finding.
pub fn classify(
    references: &[ResponseFingerprint],
    candidate: Option<&ResponseFingerprint>,
) -> Classification {
    let Some(candidate) = candidate else {
        return Classification::Unknown;
    };
    if references.len() != 3
        || !valid(candidate)
        || references.iter().any(|reference| !valid(reference))
        || references
            .iter()
            .any(|reference| reference != &references[0])
    {
        return Classification::Unknown;
    }
    if candidate == &references[0] {
        Classification::Matched
    } else {
        Classification::Distinct
    }
}

fn valid(response: &ResponseFingerprint) -> bool {
    (100..=599).contains(&response.status)
        && response.body_sha256.len() == 64
        && response
            .body_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
}
