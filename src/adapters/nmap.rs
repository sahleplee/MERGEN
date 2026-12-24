use crate::model::{Observation, ScriptOutput, ServiceMethod};
use quick_xml::{
    Reader, XmlVersion,
    events::{BytesStart, Event},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::Ipv4Addr,
    num::NonZeroU16,
};

// shortcut: cap event nesting at 128, raise only if a valid Nmap fixture exceeds it.
const MAX_XML_DEPTH: usize = 128;
const MAX_SCRIPTS_PER_PORT: usize = 8;
const MAX_SCRIPT_OUTPUT_CHARS: usize = 2048;

#[derive(Debug)]
pub struct NmapResult {
    pub tool_version: String,
    pub observations: Vec<Observation>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParseError(String);

impl ParseError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ServiceRecord {
    name: String,
    method: Method,
    tls: bool,
    product: Option<String>,
    version: Option<String>,
    extrainfo: Option<String>,
    cpes: Vec<String>,
    scripts: Vec<ScriptOutput>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    Table,
    Probed,
}

#[derive(Debug)]
struct PortRecord {
    number: u16,
    state: Option<String>,
    service_count: u8,
    service: Option<ServiceRecord>,
    scripts: Vec<ScriptOutput>,
}

#[derive(Debug)]
struct Parser<'a> {
    expected_target: Ipv4Addr,
    expected_ports: &'a BTreeSet<u16>,
    stack: Vec<Vec<u8>>,
    root_seen: bool,
    root_closed: bool,
    root_count: u8,
    tool_version: Option<String>,
    host_count: u8,
    expected_address_seen: bool,
    ports_container_count: u8,
    explicit_ports: BTreeSet<u16>,
    extraports_count: u32,
    runstats_count: u8,
    finished_count: u8,
    finished_success: bool,
    current_port: Option<PortRecord>,
    current_cpe: Option<String>,
    ports: BTreeMap<u16, (String, Option<ServiceRecord>)>,
}

impl<'a> Parser<'a> {
    fn new(expected_target: Ipv4Addr, expected_ports: &'a BTreeSet<u16>) -> Self {
        Self {
            expected_target,
            expected_ports,
            stack: Vec::new(),
            root_seen: false,
            root_closed: false,
            root_count: 0,
            tool_version: None,
            host_count: 0,
            expected_address_seen: false,
            ports_container_count: 0,
            explicit_ports: BTreeSet::new(),
            extraports_count: 0,
            runstats_count: 0,
            finished_count: 0,
            finished_success: false,
            current_port: None,
            current_cpe: None,
            ports: BTreeMap::new(),
        }
    }

    fn start(
        &mut self,
        name: &[u8],
        attributes: BTreeMap<String, String>,
    ) -> Result<(), ParseError> {
        if self.stack.len() >= MAX_XML_DEPTH {
            return Err(ParseError::new("Nmap XML nesting exceeds parser limit"));
        }
        if self.stack.is_empty() {
            if self.root_seen || name != b"nmaprun" {
                return Err(ParseError::new("expected one nmaprun root element"));
            }
            self.root_seen = true;
            self.root_count += 1;
            if attributes.get("scanner").map(String::as_str) != Some("nmap") {
                return Err(ParseError::new("nmaprun scanner must be nmap"));
            }
            let version = attributes
                .get("version")
                .filter(|version| !version.is_empty())
                .ok_or_else(|| ParseError::new("nmaprun version is missing"))?;
            self.tool_version = Some(version.clone());
        } else if self.root_closed {
            return Err(ParseError::new("element appears after nmaprun root"));
        } else if path_is(&self.stack, &[b"nmaprun"]) && name == b"host" {
            self.host_count = self
                .host_count
                .checked_add(1)
                .ok_or_else(|| ParseError::new("too many host elements"))?;
            if self.host_count > 1 {
                return Err(ParseError::new("duplicate host element"));
            }
        } else if path_is(&self.stack, &[b"nmaprun", b"host"]) && name == b"address" {
            if attributes.get("addrtype").map(String::as_str) == Some("ipv4") {
                let address = attributes
                    .get("addr")
                    .ok_or_else(|| ParseError::new("IPv4 address is missing addr"))?
                    .parse::<Ipv4Addr>()
                    .map_err(|_| ParseError::new("invalid IPv4 address"))?;
                if address != self.expected_target {
                    return Err(ParseError::new(
                        "Nmap XML contains an out-of-scope IPv4 address",
                    ));
                }
                self.expected_address_seen = true;
            }
        } else if path_is(&self.stack, &[b"nmaprun", b"host"]) && name == b"ports" {
            self.ports_container_count += 1;
            if self.ports_container_count > 1 {
                return Err(ParseError::new("duplicate ports element"));
            }
        } else if path_is(&self.stack, &[b"nmaprun"]) && name == b"runstats" {
            self.runstats_count += 1;
            if self.runstats_count > 1 {
                return Err(ParseError::new("duplicate runstats element"));
            }
        } else if path_is(&self.stack, &[b"nmaprun", b"runstats"]) && name == b"finished" {
            self.finished_count += 1;
            if self.finished_count > 1 {
                return Err(ParseError::new("duplicate finished element"));
            }
            self.finished_success = attributes.get("exit").map(String::as_str) == Some("success");
            if !self.finished_success {
                return Err(ParseError::new("Nmap run did not finish successfully"));
            }
            if let Some(time) = attributes.get("time") {
                time.parse::<u64>()
                    .map_err(|_| ParseError::new("invalid finished time"))?;
            }
            if let Some(elapsed) = attributes.get("elapsed") {
                let elapsed = elapsed
                    .parse::<f64>()
                    .map_err(|_| ParseError::new("invalid finished elapsed time"))?;
                if !elapsed.is_finite() || elapsed < 0.0 {
                    return Err(ParseError::new("invalid finished elapsed time"));
                }
            }
        } else if path_is(&self.stack, &[b"nmaprun", b"runstats"]) && name == b"hosts" {
            for field in ["up", "down", "total"] {
                if let Some(value) = attributes.get(field) {
                    value
                        .parse::<u32>()
                        .map_err(|_| ParseError::new(format!("invalid runstats hosts {field}")))?;
                }
            }
            if attributes
                .get("total")
                .is_some_and(|total| total.parse::<u32>().ok() != Some(1))
            {
                return Err(ParseError::new("runstats must describe exactly one host"));
            }
        } else if path_is(&self.stack, &[b"nmaprun", b"host", b"ports"]) && name == b"extraports" {
            let state = attributes
                .get("state")
                .ok_or_else(|| ParseError::new("extraports element is missing state"))?;
            if !valid_port_state(state) {
                return Err(ParseError::new("unknown Nmap extraports state"));
            }
            if matches!(state.as_str(), "open" | "open|filtered") {
                return Err(ParseError::new(
                    "aggregated Nmap open ports cannot be attributed to port numbers",
                ));
            }
            let count = attributes
                .get("count")
                .ok_or_else(|| ParseError::new("extraports element is missing count"))?
                .parse::<u32>()
                .map_err(|_| ParseError::new("invalid extraports count"))?;
            if count == 0 {
                return Err(ParseError::new("extraports count must be positive"));
            }
            self.extraports_count = self
                .extraports_count
                .checked_add(count)
                .ok_or_else(|| ParseError::new("extraports count overflow"))?;
        } else if path_is(&self.stack, &[b"nmaprun", b"host", b"ports"]) && name == b"port" {
            if self.current_port.is_some() {
                return Err(ParseError::new("nested port element"));
            }
            let number = attributes
                .get("portid")
                .ok_or_else(|| ParseError::new("port element is missing portid"))?
                .parse::<u16>()
                .map_err(|_| ParseError::new("invalid port number"))?;
            if number == 0 {
                return Err(ParseError::new("port number must be between 1 and 65535"));
            }
            let protocol = attributes
                .get("protocol")
                .ok_or_else(|| ParseError::new("port element is missing protocol"))?;
            if protocol != "tcp" {
                return Err(ParseError::new(format!(
                    "Nmap XML contains unexpected protocol {protocol:?}; TCP is required"
                )));
            }
            if !self.expected_ports.contains(&number) {
                return Err(ParseError::new(format!(
                    "Nmap XML contains out-of-scope TCP port {number}"
                )));
            }
            self.current_port = Some(PortRecord {
                number,
                state: None,
                service_count: 0,
                service: None,
                scripts: Vec::new(),
            });
            self.explicit_ports.insert(number);
        } else if path_is(&self.stack, &[b"nmaprun", b"host", b"ports", b"port"])
            && name == b"state"
        {
            let Some(port) = self.current_port.as_mut() else {
                self.stack.push(name.to_vec());
                return Ok(());
            };
            if port.state.is_some() {
                return Err(ParseError::new("duplicate port state element"));
            }
            let state = attributes
                .get("state")
                .ok_or_else(|| ParseError::new("port state is missing state"))?;
            if !valid_port_state(state) {
                return Err(ParseError::new("unknown Nmap port state"));
            }
            port.state = Some(state.clone());
        } else if path_is(&self.stack, &[b"nmaprun", b"host", b"ports", b"port"])
            && name == b"service"
        {
            let Some(port) = self.current_port.as_mut() else {
                self.stack.push(name.to_vec());
                return Ok(());
            };
            port.service_count += 1;
            if port.service_count > 1 {
                return Err(ParseError::new("duplicate service element"));
            }
            let method = match attributes.get("method").map(String::as_str) {
                Some("table") => Some(Method::Table),
                Some("probed") => Some(Method::Probed),
                _ => None,
            };
            if let (Some(name), Some(method)) = (attributes.get("name"), method)
                && !name.is_empty()
            {
                let non_empty = |key: &str| {
                    attributes
                        .get(key)
                        .map(|v| v.trim())
                        .filter(|v| !v.is_empty())
                        .map(str::to_owned)
                };
                port.service = Some(ServiceRecord {
                    name: name.clone(),
                    method,
                    tls: attributes
                        .get("tunnel")
                        .is_some_and(|tunnel| tunnel == "ssl"),
                    product: non_empty("product"),
                    version: non_empty("version"),
                    extrainfo: non_empty("extrainfo"),
                    cpes: Vec::new(),
                    scripts: Vec::new(),
                });
            }
        } else if path_is(&self.stack, &[b"nmaprun", b"host", b"ports", b"port"])
            && name == b"script"
        {
            if let Some(port) = self.current_port.as_mut()
                && port.scripts.len() < MAX_SCRIPTS_PER_PORT
                && let Some(id) = attributes.get("id").filter(|s| !s.trim().is_empty())
                && let Some(output) = attributes.get("output").filter(|s| !s.trim().is_empty())
            {
                let clipped: String = output
                    .trim()
                    .chars()
                    .take(MAX_SCRIPT_OUTPUT_CHARS)
                    .collect();
                port.scripts.push(ScriptOutput {
                    id: id.trim().to_owned(),
                    output: clipped,
                });
            }
        } else if path_is(
            &self.stack,
            &[b"nmaprun", b"host", b"ports", b"port", b"service"],
        ) && name == b"cpe"
        {
            self.current_cpe = Some(String::new());
        }

        self.stack.push(name.to_vec());
        Ok(())
    }

    fn end(&mut self, name: &[u8]) -> Result<(), ParseError> {
        let opened = self
            .stack
            .last()
            .ok_or_else(|| ParseError::new("closing tag without open element"))?;
        if opened.as_slice() != name {
            return Err(ParseError::new("mismatched closing tag"));
        }

        if path_is(
            &self.stack,
            &[b"nmaprun", b"host", b"ports", b"port", b"service", b"cpe"],
        ) {
            if let Some(raw) = self.current_cpe.take() {
                let cpe = raw.trim();
                if !cpe.is_empty()
                    && cpe.starts_with("cpe:")
                    && let Some(port) = self.current_port.as_mut()
                    && let Some(service) = port.service.as_mut()
                    && !service.cpes.iter().any(|existing| existing == cpe)
                {
                    service.cpes.push(cpe.to_owned());
                }
            }
        } else if path_is(&self.stack, &[b"nmaprun", b"host", b"ports", b"port"]) {
            let Some(port) = self.current_port.take() else {
                self.stack.pop();
                return Ok(());
            };
            let state = port
                .state
                .ok_or_else(|| ParseError::new("TCP port is missing state"))?;
            let service = (state == "open")
                .then_some(port.service)
                .flatten()
                .map(|mut svc| {
                    svc.scripts = port.scripts;
                    svc
                });
            let record = (state, service);
            if let Some(existing) = self.ports.get(&port.number) {
                if existing != &record {
                    return Err(ParseError::new("conflicting duplicate port elements"));
                }
            } else {
                self.ports.insert(port.number, record);
            }
        }

        self.stack.pop();
        if self.stack.is_empty() {
            self.root_closed = true;
        }
        Ok(())
    }

    fn finish(self, evidence_id: &str) -> Result<NmapResult, ParseError> {
        if evidence_id.is_empty() {
            return Err(ParseError::new("evidence_id must not be empty"));
        }
        if !self.root_seen || !self.root_closed || self.root_count != 1 || !self.stack.is_empty() {
            return Err(ParseError::new("Nmap XML has no complete nmaprun root"));
        }
        if self.host_count != 1 || !self.expected_address_seen {
            return Err(ParseError::new(
                "Nmap XML must contain exactly one host with the expected IPv4 address",
            ));
        }
        if self.ports_container_count != 1 {
            return Err(ParseError::new(
                "Nmap XML is missing the host ports container",
            ));
        }
        let reported_ports = u32::try_from(self.explicit_ports.len())
            .expect("port set length fits u32")
            .checked_add(self.extraports_count)
            .ok_or_else(|| ParseError::new("reported port count overflow"))?;
        if reported_ports != self.expected_ports.len() as u32 {
            return Err(ParseError::new(
                "Nmap XML port results do not cover the expected TCP port set",
            ));
        }
        if self.runstats_count != 1 || self.finished_count != 1 || !self.finished_success {
            return Err(ParseError::new(
                "Nmap XML must contain one successful runstats/finished element",
            ));
        }

        let mut observations = Vec::new();
        for (number, (state, service)) in self.ports {
            if state != "open" {
                continue;
            }
            let port = NonZeroU16::new(number).expect("validated nonzero port");
            observations.push(Observation::OpenTcpPort {
                address: self.expected_target,
                port,
                evidence_id: evidence_id.to_owned(),
            });
            if let Some(service) = service {
                observations.push(Observation::Service {
                    address: self.expected_target,
                    port,
                    name: service.name,
                    method: match service.method {
                        Method::Table => ServiceMethod::Table,
                        Method::Probed => ServiceMethod::Probed,
                    },
                    tls: service.tls,
                    product: service.product,
                    version: service.version,
                    extrainfo: service.extrainfo,
                    cpes: service.cpes,
                    scripts: service.scripts,
                    evidence_id: evidence_id.to_owned(),
                });
            }
        }

        Ok(NmapResult {
            tool_version: self.tool_version.expect("validated root version"),
            observations,
        })
    }
}

/// Parses one successful Nmap XML run for a single, pre-authorized target and TCP port set.
///
/// DTD events are ignored: this parser supplies no entity resolver and does not load external
/// resources. Numeric and predefined references are accepted; custom entity references fail.
/// Nmap's `table`/`probed` method is preserved when known.
pub fn parse_nmap_xml(
    xml: &[u8],
    expected_target: Ipv4Addr,
    expected_ports: &BTreeSet<u16>,
    evidence_id: &str,
) -> Result<NmapResult, ParseError> {
    if expected_ports.contains(&0) {
        return Err(ParseError::new("expected port set contains port 0"));
    }

    let mut reader = Reader::from_reader(xml);
    reader.config_mut().check_end_names = true;
    let mut parser = Parser::new(expected_target, expected_ports);
    let mut buffer = Vec::new();

    loop {
        buffer.clear();
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(element)) => {
                let name = element.name().as_ref().as_bytes().to_vec();
                let attributes = parse_attributes(&element)?;
                parser.start(&name, attributes)?;
            }
            Ok(Event::Empty(element)) => {
                let name = element.name().as_ref().as_bytes().to_vec();
                let attributes = parse_attributes(&element)?;
                parser.start(&name, attributes)?;
                parser.end(&name)?;
            }
            Ok(Event::End(element)) => parser.end(element.name().as_ref().as_bytes())?,
            Ok(Event::Text(text)) if parser.stack.is_empty() => {
                if !text.as_ref().bytes().all(|byte| byte.is_ascii_whitespace()) {
                    return Err(ParseError::new("text outside nmaprun root"));
                }
            }
            Ok(Event::CData(_)) if parser.stack.is_empty() => {
                return Err(ParseError::new("CDATA outside nmaprun root"));
            }
            Ok(Event::GeneralRef(reference)) => {
                let is_predefined =
                    matches!(reference.as_ref(), "lt" | "gt" | "amp" | "apos" | "quot");
                let is_character = reference
                    .resolve_char_ref()
                    .map_err(|error| {
                        ParseError::new(format!("invalid XML character reference: {error}"))
                    })?
                    .is_some();
                if !is_predefined && !is_character {
                    return Err(ParseError::new(
                        "custom XML entity references are unsupported",
                    ));
                }
                if parser.stack.is_empty() {
                    return Err(ParseError::new("entity reference outside nmaprun root"));
                }
            }
            Ok(Event::DocType(_)) if !parser.stack.is_empty() || parser.root_closed => {
                return Err(ParseError::new("DTD must appear before the nmaprun root"));
            }
            Ok(Event::Eof) => break,
            // DTDs are reported as events but never resolved or fetched by this reader.
            // Script output and unknown extension content is intentionally ignored.
            Ok(Event::Text(text)) if parser.current_cpe.is_some() => {
                if let Some(cpe) = parser.current_cpe.as_mut() {
                    let s: &str = text.as_ref();
                    for ch in s.chars() {
                        if cpe.len() + ch.len_utf8() > 256 {
                            break;
                        }
                        cpe.push(ch);
                    }
                }
            }
            Ok(Event::DocType(_) | Event::Text(_) | Event::CData(_))
            | Ok(Event::Decl(_) | Event::PI(_) | Event::Comment(_)) => {}
            Err(error) => return Err(ParseError::new(format!("invalid Nmap XML: {error}"))),
        }
    }

    parser.finish(evidence_id)
}

fn path_is(stack: &[Vec<u8>], path: &[&[u8]]) -> bool {
    stack.len() == path.len()
        && stack
            .iter()
            .zip(path)
            .all(|(element, expected)| element.as_slice() == *expected)
}

fn valid_port_state(state: &str) -> bool {
    matches!(
        state,
        "open" | "closed" | "filtered" | "unfiltered" | "open|filtered" | "closed|filtered"
    )
}

fn parse_attributes(element: &BytesStart<'_>) -> Result<BTreeMap<String, String>, ParseError> {
    element
        .attributes()
        .with_checks(true)
        .map(|attribute| {
            let attribute = attribute
                .map_err(|error| ParseError::new(format!("invalid XML attribute: {error}")))?;
            let name = attribute.key.as_ref();
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|error| {
                    ParseError::new(format!("invalid XML attribute value: {error}"))
                })?;
            Ok((name.to_owned(), value.into_owned()))
        })
        .collect()
}
