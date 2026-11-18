use std::{collections::BTreeSet, ffi::OsString, net::Ipv4Addr, time::Duration};
use url::Url;

pub const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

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

#[cfg(test)]
mod tests {
    use super::*;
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
}
