use std::{
    collections::BTreeSet,
    ffi::OsString,
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use url::Url;

pub const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

pub struct OriginBudget {
    pub deadline: Instant,
    next_request: Instant,
    interval: Duration,
}

impl OriginBudget {
    pub fn new(timeout: Duration, rate: u32) -> Result<Self, String> {
        if !(1..=50).contains(&rate) {
            return Err("HTTP rate must be between 1 and 50".into());
        }
        let now = Instant::now();
        Ok(Self {
            deadline: now + timeout.min(Duration::from_secs(1800)),
            next_request: now,
            interval: Duration::from_secs_f64(1.0 / f64::from(rate)),
        })
    }

    pub fn remaining(&self) -> Option<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
    }

    pub async fn wait(
        &mut self,
        cancel: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), u8> {
        if *cancel.borrow() {
            return Err(130);
        }
        if self.remaining().is_none() {
            return Err(3);
        }
        let wake = self.next_request.min(self.deadline);
        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => {},
            _ = cancel.changed() => return Err(130),
        }
        if self.remaining().is_none() {
            return Err(3);
        }
        self.next_request = Instant::now() + self.interval;
        Ok(())
    }

    pub async fn before_external(
        &mut self,
        cancel: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), u8> {
        self.next_request = self
            .next_request
            .max(Instant::now() + Duration::from_secs(1));
        self.wait(cancel).await
    }

    pub fn after_external(&mut self) {
        self.next_request = Instant::now() + Duration::from_secs(1);
    }
}

/// Directory levels below the approved starting path; a final file is not another directory.
pub fn directory_depth(root: &Url, candidate: &Url) -> Option<usize> {
    if root.origin() != candidate.origin() {
        return None;
    }
    let prefix = if root.path().ends_with('/') {
        root.path().to_owned()
    } else {
        format!("{}/", root.path())
    };
    if candidate.path() == root.path() {
        return Some(0);
    }
    let relative = candidate.path().strip_prefix(&prefix)?;
    if relative.is_empty() {
        return Some(0);
    }
    let segments = relative
        .strip_suffix('/')
        .unwrap_or(relative)
        .split('/')
        .count();
    Some(if candidate.path().ends_with('/') {
        segments
    } else {
        segments.saturating_sub(1)
    })
}

/// One explicitly approved URL, with config, proxy, redirect, retry and URL expansion disabled.
pub fn curl_args(
    url: &Url,
    address: Ipv4Addr,
    timeout: Duration,
    insecure_tls: bool,
) -> Vec<OsString> {
    let mut args: Vec<_> = [
        "-q",
        "--silent",
        "--show-error",
        "--globoff",
        "--ipv4",
        "--http1.1",
        "--request",
        "GET",
        "--proxy",
        "",
        "--noproxy",
        "*",
        "--retry",
        "0",
        "--max-redirs",
        "0",
        "--proto",
        "=http,https",
        "--dump-header",
        "/dev/stderr",
        "--cacert",
        CA_BUNDLE,
        "--capath",
        "/etc/ssl/certs",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.extend([
        "--max-time".into(),
        format!("{:.3}", timeout.as_secs_f64()).into(),
        "--resolve".into(),
        format!(
            "{}:{}:{address}",
            url.host_str().expect("validated URL"),
            url.port_or_known_default().expect("HTTP(S) URL")
        )
        .into(),
        "--url".into(),
        url.as_str().into(),
    ]);
    if insecure_tls {
        args.push("--insecure".into());
    }
    args
}

pub fn parse_addresses(bytes: &[u8]) -> Result<BTreeSet<Ipv4Addr>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid system resolver output")?;
    let mut addresses = BTreeSet::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let address = fields
            .next()
            .ok_or("empty system resolver record")?
            .parse::<Ipv4Addr>()
            .map_err(|_| "resolver returned a non-IPv4 address")?;
        if !matches!(fields.next(), Some("STREAM" | "DGRAM" | "RAW")) {
            return Err("invalid system resolver record".into());
        }
        addresses.insert(address);
    }
    if addresses.is_empty() {
        return Err("system resolver returned no IPv4 address".into());
    }
    Ok(addresses)
}

/// Curl writes response headers to stderr and the decoded response body to stdout.
pub fn parse_headers(bytes: &[u8]) -> Result<(u16, Option<String>), String> {
    if bytes.len() > 64 * 1024 {
        return Err("HTTP header evidence exceeds 64 KiB".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "non-UTF-8 HTTP header evidence")?;
    let mut remaining = text;
    loop {
        let (block, rest) = remaining
            .split_once("\r\n\r\n")
            .ok_or("incomplete HTTP response headers")?;
        let mut lines = block.split("\r\n");
        let mut status_line = lines.next().ok_or("missing HTTP status")?.splitn(3, ' ');
        if !matches!(status_line.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
            return Err("unexpected HTTP protocol".into());
        }
        let status = status_line
            .next()
            .filter(|value| value.len() == 3)
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|value| (100..=599).contains(value))
            .ok_or("invalid HTTP status")?;
        let mut location = None;
        for line in lines {
            let (name, value) = line.split_once(':').ok_or("invalid HTTP response header")?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
                || value.chars().any(|ch| ch.is_control() && ch != '\t')
            {
                return Err("invalid HTTP response header".into());
            }
            if name.eq_ignore_ascii_case("location") {
                if location.is_some() {
                    return Err("ambiguous duplicate Location header".into());
                }
                location = Some(value.trim().to_owned());
            }
        }
        if (100..200).contains(&status) {
            if status == 101 {
                return Err("protocol upgrade is outside URL verification".into());
            }
            remaining = rest;
            continue;
        }
        return Ok((status, location));
    }
}

/// Passive security header, technology fingerprint, and Set-Cookie flag audit
/// computed strictly from already-captured curl response headers (zero extra requests).
/// Never records raw cookie values — only cookie names and missing attribute names.
pub fn analyze_http_headers(
    bytes: &[u8],
    is_https: bool,
) -> Option<crate::model::HttpSecurityInfo> {
    if bytes.len() > 64 * 1024 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut remaining = text;
    let final_block = loop {
        let (block, rest) = remaining.split_once("\r\n\r\n")?;
        let mut lines = block.split("\r\n");
        let mut status_line = lines.next()?.splitn(3, ' ');
        if !matches!(status_line.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
            return None;
        }
        let status: u16 = status_line.next()?.parse().ok()?;
        if (100..200).contains(&status) {
            if status == 101 {
                return None;
            }
            remaining = rest;
            continue;
        }
        break block;
    };

    let mut present_set: BTreeSet<String> = BTreeSet::new();
    let mut technologies: Vec<String> = Vec::new();
    let mut cookie_issues: Vec<String> = Vec::new();

    for line in final_block.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match lower.as_str() {
            "content-security-policy"
            | "x-frame-options"
            | "x-content-type-options"
            | "referrer-policy"
            | "permissions-policy"
            | "strict-transport-security" => {
                if !val.is_empty() {
                    present_set.insert(lower);
                }
            }
            "server" | "x-powered-by" | "x-aspnet-version" | "x-generator" => {
                if !val.is_empty() {
                    let clipped: String = val.chars().take(128).collect();
                    let label = format!("{}: {clipped}", name.trim());
                    if !technologies.contains(&label) {
                        technologies.push(label);
                    }
                }
            }
            "set-cookie" => {
                let mut parts = val.split(';');
                let first = parts.next().unwrap_or("").trim();
                let cookie_name = first
                    .split_once('=')
                    .map(|(n, _)| n.trim())
                    .unwrap_or(first);
                let safe_name = if cookie_name.is_empty() {
                    "cookie"
                } else {
                    cookie_name
                };
                let mut has_httponly = false;
                let mut has_samesite = false;
                let mut has_secure = false;
                for attr in parts {
                    let attr_lower = attr.trim().to_ascii_lowercase();
                    if attr_lower == "httponly" {
                        has_httponly = true;
                    } else if attr_lower == "secure" {
                        has_secure = true;
                    } else if attr_lower.starts_with("samesite=") || attr_lower == "samesite" {
                        has_samesite = true;
                    }
                }
                let mut missing = Vec::new();
                if is_https && !has_secure {
                    missing.push("Secure");
                }
                if !has_httponly {
                    missing.push("HttpOnly");
                }
                if !has_samesite {
                    missing.push("SameSite");
                }
                if !missing.is_empty() {
                    let clipped: String = safe_name.chars().take(64).collect();
                    cookie_issues.push(format!("{clipped}: missing {}", missing.join(", ")));
                }
            }
            _ => {}
        }
    }

    let mut expected: Vec<&str> = vec![
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    ];
    if is_https {
        expected.push("strict-transport-security");
    }
    let mut present_headers = Vec::new();
    let mut missing_headers = Vec::new();
    for h in expected {
        if present_set.contains(h) {
            present_headers.push(h.to_owned());
        } else {
            missing_headers.push(h.to_owned());
        }
    }

    Some(crate::model::HttpSecurityInfo {
        present_headers,
        missing_headers,
        technologies,
        cookie_issues,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn origin_deadline_is_not_reset_by_pacing_or_phase_barriers() {
        let (_sender, mut cancel) = tokio::sync::watch::channel(false);
        let mut budget = OriginBudget::new(Duration::from_millis(20), 5).unwrap();
        budget.wait(&mut cancel).await.unwrap();
        assert_eq!(budget.wait(&mut cancel).await, Err(3));
        assert!(budget.remaining().is_none());
        let mut budget = OriginBudget::new(Duration::from_millis(20), 1).unwrap();
        assert_eq!(budget.before_external(&mut cancel).await, Err(3));
        let (_sender, mut cancelled) = tokio::sync::watch::channel(true);
        assert_eq!(budget.wait(&mut cancelled).await, Err(130));
        assert!(OriginBudget::new(Duration::from_secs(1), 0).is_err());
    }

    #[test]
    fn depth_counts_wordlist_path_jumps_and_safe_child_paths() {
        let root = Url::parse("http://named.test/app/").unwrap();
        for (word, depth) in [
            ("file", 0),
            ("a/", 1),
            ("a/b/", 2),
            ("a/b/c/", 3),
            ("a/b/file", 2),
            ("a/b/c/file", 3),
        ] {
            let child = crate::scope::child_url(&root, word).unwrap();
            assert_eq!(directory_depth(&root, &child), Some(depth));
        }
        for invalid in [
            "../outside",
            "/outside",
            "https://other.test/",
            "a//b",
            "a//",
            "a%2fb",
            "a?x",
            "a#x",
        ] {
            assert!(
                crate::scope::child_url(&root, invalid).is_err(),
                "{invalid}"
            );
        }
        let scope = crate::scope::Scope::parse(
            Some(root.as_str()),
            Some(r#"exclude = ["http://named.test/app/private/"]"#),
        )
        .unwrap();
        assert!(scope.permits_web(
            &crate::scope::child_url(&root, "a/b/").unwrap(),
            Ipv4Addr::LOCALHOST
        ));
        assert!(!scope.permits_web(
            &crate::scope::child_url(&root, "private/file").unwrap(),
            Ipv4Addr::LOCALHOST
        ));
    }
    #[test]
    fn headers_keep_redirect_without_following_or_conflating_body() {
        assert_eq!(parse_headers(b"HTTP/1.1 103 Early Hints\r\nLink: </other>\r\n\r\nHTTP/1.1 302 Found\r\nLocation: https://outside.test/\r\n\r\n").unwrap(), (302, Some("https://outside.test/".into())));
        for invalid in [
            b"HTTP/1.1 200 OK\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nLocation: /a\r\nLocation: /b\r\n\r\n",
            b"HTTP/1.1 101 Upgrade\r\n\r\n",
        ] {
            assert!(parse_headers(invalid).is_err());
        }
    }
    #[test]
    fn resolver_accepts_only_explicit_ipv4_records() {
        assert_eq!(
            parse_addresses(b"127.0.0.1 STREAM local\n127.0.0.1 DGRAM\n")
                .unwrap()
                .len(),
            1
        );
        for invalid in [
            b"".as_slice(),
            b"::1 STREAM local\n",
            b"127.0.0.1 malformed\n",
        ] {
            assert!(parse_addresses(invalid).is_err());
        }
    }
    #[test]
    fn single_url_arguments_disable_expansion_and_preserve_identity() {
        let url = Url::parse("https://named.test:8443/app/").unwrap();
        let args: Vec<_> = curl_args(&url, Ipv4Addr::LOCALHOST, Duration::from_secs(1), false)
            .into_iter()
            .map(|arg| arg.into_string().unwrap())
            .collect();
        assert_eq!(args[0], "-q");
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--resolve", "named.test:8443:127.0.0.1"])
        );
        assert!(args.windows(2).any(|pair| pair == ["--url", url.as_str()]));
        assert!(
            !args
                .iter()
                .any(|arg| matches!(arg.as_str(), "--location" | "--insecure" | "--next"))
        );
    }

    #[test]
    fn analyzes_http_security_headers_tech_and_cookies_without_leaking_values() {
        let raw = b"HTTP/1.1 200 OK\r\n\
Server: nginx/1.24.0\r\n\
X-Powered-By: PHP/8.2\r\n\
X-Content-Type-Options: nosniff\r\n\
Strict-Transport-Security: max-age=31536000\r\n\
Set-Cookie: sid=SECRETVALUE123; Path=/\r\n\
Set-Cookie: prefs=abc; Secure; HttpOnly; SameSite=Lax\r\n\
\r\n";
        let info = analyze_http_headers(raw, true).unwrap();
        assert!(
            info.present_headers
                .contains(&"x-content-type-options".into())
        );
        assert!(
            info.present_headers
                .contains(&"strict-transport-security".into())
        );
        assert!(
            info.missing_headers
                .contains(&"content-security-policy".into())
        );
        assert!(info.missing_headers.contains(&"x-frame-options".into()));
        assert!(
            info.technologies
                .iter()
                .any(|t| t == "Server: nginx/1.24.0")
        );
        assert!(
            info.technologies
                .iter()
                .any(|t| t == "X-Powered-By: PHP/8.2")
        );
        assert_eq!(info.cookie_issues.len(), 1);
        assert_eq!(
            info.cookie_issues[0],
            "sid: missing Secure, HttpOnly, SameSite"
        );
        assert!(!info.cookie_issues[0].contains("SECRETVALUE123"));
    }
}
