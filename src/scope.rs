use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, net::Ipv4Addr};
use url::{Host, Url};

pub const MAX_IPV4_TARGETS: usize = 256;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Scope {
    pub network: BTreeSet<Ipv4Addr>,
    pub web: BTreeSet<WebTarget>,
    pub excluded: Vec<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum WebTarget {
    Hostname(String),
    Url(String),
}

#[derive(Debug)]
pub struct ScopeError(String);

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ScopeError {}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeFile {
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
}

enum Target {
    Network(u32, u32),
    Web(WebTarget),
}

impl Scope {
    pub fn permits_explicit_url(&self, url: &Url, address: Ipv4Addr) -> bool {
        let value = WebTarget::Url(url.as_str().into());
        (self.web.contains(&value)
            || self.web.iter().any(|allowed| {
                matches!(allowed, WebTarget::Url(base) if Url::parse(base).is_ok_and(|base| {
                    base.origin() == url.origin()
                        && base.path() != "/"
                        && !base.path().ends_with("//")
                        && base.path().strip_suffix('/') == Some(url.path())
                }))
            }))
            && self.permits_address(url, address)
    }

    pub fn permits_web(&self, url: &Url, address: Ipv4Addr) -> bool {
        (self.permits_explicit_url(url, address)
            || matches!(url.host(), Some(Host::Ipv4(ip)) if self.network.contains(&ip))
            || self.web.iter().any(|allowed| match allowed {
                WebTarget::Hostname(host) => url
                    .host_str()
                    .is_some_and(|name| name.trim_end_matches('.') == host),
                WebTarget::Url(base) => Url::parse(base).is_ok_and(|base| {
                    base.origin() == url.origin()
                        && (base.path() == url.path()
                            || url.path().strip_prefix(base.path()).is_some_and(|suffix| {
                                base.path().ends_with('/') || suffix.starts_with('/')
                            }))
                }),
            }))
            && self.permits_address(url, address)
    }

    fn permits_address(&self, url: &Url, address: Ipv4Addr) -> bool {
        let value = WebTarget::Url(url.as_str().into());
        matches!(parse_target(url.as_str()), Ok(Target::Web(WebTarget::Url(_))))
            && !matches!(url.host(), Some(Host::Ipv4(ip)) if ip != address)
            && !self.excluded.iter().any(|excluded| {
                parse_target(excluded).is_ok_and(|excluded| {
                    matches!(&excluded, Target::Network(start, end) if (*start..=*end).contains(&u32::from(address)))
                        || excludes_web(&excluded, &value)
                })
            })
    }

    pub fn parse(target: Option<&str>, scope_toml: Option<&str>) -> Result<Self, ScopeError> {
        let mut file: ScopeFile = scope_toml
            .map(toml::from_str)
            .transpose()
            .map_err(|error| ScopeError(format!("invalid scope TOML: {}", error.message())))?
            .unwrap_or_default();
        file.allow.extend(target.map(str::to_owned));
        let excludes = file
            .exclude
            .iter()
            .map(|s| parse_target(s))
            .collect::<Result<Vec<_>, _>>()?;
        let mut scope = Self {
            excluded: file.exclude,
            ..Self::default()
        };

        for value in &file.allow {
            match parse_target(value)? {
                Target::Network(start, end) => {
                    // Remove excluded intervals before expanding a CIDR.
                    let mut intervals = vec![(start, end)];
                    for excluded in &excludes {
                        if let Target::Network(from, to) = *excluded {
                            intervals = subtract(intervals, from, to);
                        }
                    }

                    for (start, end) in intervals {
                        for ip in start..=end {
                            scope.network.insert(Ipv4Addr::from(ip));
                            if scope.network.len() > MAX_IPV4_TARGETS {
                                return Err(ScopeError(format!(
                                    "scope exceeds {MAX_IPV4_TARGETS} unique IPv4 targets"
                                )));
                            }
                        }
                    }
                }
                Target::Web(web) => {
                    if !excludes.iter().any(|excluded| excludes_web(excluded, &web)) {
                        scope.web.insert(web);
                    }
                }
            }
        }

        if scope.network.is_empty() && scope.web.is_empty() {
            return Err(ScopeError("scope has no allowed targets".into()));
        }
        Ok(scope)
    }
}

/// Join only plain relative path segments; callers still authorize the resulting URL.
pub fn child_url(base: &Url, word: &str) -> Result<Url, ScopeError> {
    if word.is_empty()
        || word.len() > 2048
        || word.starts_with('/')
        || word
            .strip_suffix('/')
            .unwrap_or(word)
            .split('/')
            .any(|segment| {
                segment.is_empty()
                    || matches!(segment, "." | "..")
                    || !segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte))
            })
    {
        return Err(ScopeError(
            "wordlist entries must be safe relative path segments".into(),
        ));
    }
    let mut url = base.clone();
    url.set_path(&format!(
        "{}{word}",
        if base.path().ends_with('/') {
            base.path().to_owned()
        } else {
            format!("{}/", base.path())
        }
    ));
    Ok(url)
}

fn subtract(intervals: Vec<(u32, u32)>, from: u32, to: u32) -> Vec<(u32, u32)> {
    let mut result = Vec::new();
    for (start, end) in intervals {
        if to < start || from > end {
            result.push((start, end));
        } else {
            if from > start {
                result.push((start, from - 1));
            }
            if to < end {
                result.push((to + 1, end));
            }
        }
    }
    result
}

fn parse_target(value: &str) -> Result<Target, ScopeError> {
    let invalid = || ScopeError(format!("invalid scope target {value:?}"));
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(invalid());
    }

    if let Some((_, after_scheme)) = value.split_once("://") {
        let url = Url::parse(value).map_err(|_| invalid())?;
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if !matches!(url.scheme(), "http" | "https")
            || authority.is_empty()
            || authority.contains('@')
            || authority.contains('%')
            || url.port() == Some(0)
            || url.query().is_some()
            || url.fragment().is_some()
            || !match url.host() {
                Some(Host::Domain(host)) => valid_hostname(host),
                Some(Host::Ipv4(ip)) => {
                    authority.split(':').next() == Some(ip.to_string().as_str())
                }
                _ => false,
            }
        {
            return Err(invalid());
        }
        // Reject paths a URL parser or server could interpret as a different scope.
        let raw_path = &after_scheme[authority.len()..];
        if (!raw_path.is_empty() && raw_path != url.path()) || url.path().contains('%') {
            return Err(invalid());
        }
        return Ok(Target::Web(WebTarget::Url(url.into())));
    }

    if let Some((address, prefix)) = value.split_once('/') {
        let ip: Ipv4Addr = address.parse().map_err(|_| invalid())?;
        let prefix: u32 = prefix.parse().map_err(|_| invalid())?;
        if !(1..=32).contains(&prefix) {
            return Err(invalid());
        }
        let mask = u32::MAX << (32 - prefix);
        let start = u32::from(ip) & mask;
        return Ok(Target::Network(start, start | !mask));
    }

    if let Ok(ip) = value.parse::<Ipv4Addr>() {
        let address = u32::from(ip);
        return Ok(Target::Network(address, address));
    }

    if value.contains(':') || value.contains('%') {
        return Err(invalid());
    }
    match Host::parse(value) {
        Ok(Host::Domain(host)) if valid_hostname(&host) => Ok(Target::Web(WebTarget::Hostname(
            host.trim_end_matches('.').into(),
        ))),
        _ => Err(invalid()),
    }
}

fn valid_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn excludes_web(excluded: &Target, allowed: &WebTarget) -> bool {
    match (excluded, allowed) {
        (Target::Web(WebTarget::Hostname(excluded)), WebTarget::Hostname(allowed)) => {
            excluded == allowed
        }
        (Target::Web(WebTarget::Hostname(excluded)), WebTarget::Url(allowed)) => {
            let url = Url::parse(allowed).expect("validated URL");
            url.host_str()
                .is_some_and(|host| host.trim_end_matches('.') == excluded)
        }
        (Target::Network(start, end), WebTarget::Url(allowed)) => {
            let url = Url::parse(allowed).expect("validated URL");
            match url.host() {
                Some(Host::Ipv4(ip)) => (*start..=*end).contains(&u32::from(ip)),
                _ => false,
            }
        }
        (Target::Web(WebTarget::Url(excluded)), WebTarget::Url(allowed)) => {
            let excluded = Url::parse(excluded).expect("validated URL");
            let allowed = Url::parse(allowed).expect("validated URL");
            excluded.scheme() == allowed.scheme()
                && excluded.host_str().map(|host| host.trim_end_matches('.'))
                    == allowed.host_str().map(|host| host.trim_end_matches('.'))
                && excluded.port_or_known_default() == allowed.port_or_known_default()
                && (excluded.path() == allowed.path()
                    || allowed
                        .path()
                        .strip_prefix(excluded.path())
                        .is_some_and(|suffix| {
                            excluded.path().ends_with('/') || suffix.starts_with('/')
                        }))
        }
        _ => false,
    }
}
