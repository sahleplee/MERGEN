#![cfg(unix)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tempfile::TempDir;

struct Observer {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Observer {
    fn new(response: Vec<u8>, delay: Duration) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let worker = thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        socket
                            .set_read_timeout(Some(Duration::from_secs(1)))
                            .unwrap();
                        let mut request = Vec::new();
                        let mut buffer = [0; 1024];
                        while request.len() < 16 * 1024
                            && !request.windows(4).any(|x| x == b"\r\n\r\n")
                        {
                            match socket.read(&mut buffer) {
                                Ok(0) | Err(_) => break,
                                Ok(size) => request.extend_from_slice(&buffer[..size]),
                            }
                        }
                        captured
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&request).into_owned());
                        thread::sleep(delay);
                        let _ = socket.write_all(&response);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(error) => panic!("observer accept: {error}"),
                }
            }
        });
        Self {
            address,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.worker.take().unwrap().join().unwrap();
    }
}

fn response(status: &str, headers: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

struct Lab {
    root: TempDir,
    data: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("home")).unwrap();
        let data = root.path().join("data");
        Self { root, data }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mergen"));
        command
            .arg("--data-dir")
            .arg(&self.data)
            .args(args)
            .env("HOME", self.root.path().join("home"))
            .env("CURL_HOME", self.root.path().join("home"))
            .stdin(Stdio::null());
        command
    }

    fn ids(&self) -> Vec<String> {
        let output = self.command(&["scans", "list"]).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|scan| scan["id"].as_str().unwrap().to_owned())
            .collect()
    }

    fn report(&self, id: &str) -> Value {
        let output = self.command(&["report", id]).output().unwrap();
        assert!(output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let shown = self.command(&["scans", "show", id]).output().unwrap();
        assert!(shown.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&shown.stdout).unwrap(),
            report
        );
        for evidence in report["evidence"].as_array().unwrap() {
            let bytes = fs::read(self.data.join(evidence["path"].as_str().unwrap())).unwrap();
            let hash: String = Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(evidence["sha256"], hash);
        }
        report
    }
}

fn assert_exit(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn explicit_url_is_one_get_at_the_given_path_without_config_proxy_or_redirect() {
    let outside = Observer::new(response("200 OK", "", "outside"), Duration::ZERO);
    let location = outside.url("/outside/");
    let origin = Observer::new(
        response(
            "302 Found",
            &format!("Location: {location}\r\n"),
            "<a href='/extra/'>link</a>",
        ),
        Duration::ZERO,
    );
    let lab = Lab::new();
    fs::write(
        lab.root.path().join("home/.curlrc"),
        format!(
            "location\nurl = \"{}\"\nproxy = \"{}\"\n",
            outside.url("/config-extra/"),
            outside.url("")
        ),
    )
    .unwrap();
    let url = origin.url("/app/");
    let mut command = lab.command(&["scan", &url, "--profile", "quick", "--yes"]);
    for name in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        command.env(name, outside.url(""));
    }
    command.env("no_proxy", "").env("NO_PROXY", "");
    assert_exit(&command.output().unwrap(), 0);
    let requests = origin.requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /app/ HTTP/1.1\r\n"));
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .contains(&format!("host: {}\r\n", origin.address))
    );
    assert!(outside.requests().is_empty());
    let report = lab.report(&lab.ids()[0]);
    assert_eq!(report["scan"]["status"], "completed");
    let responses: Vec<_> = report["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["kind"] == "http_response")
        .collect();
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0]["url"], url);
    assert_eq!(responses[0]["status"], 302);
    assert_eq!(responses[0]["location"], location);
    assert!(
        report["observations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["kind"] != "service" && o["kind"] != "open_tcp_port")
    );
}

#[test]
fn standard_retains_the_http_result_and_explains_unavailable_directory_work() {
    let origin = Observer::new(
        response("200 OK", "", "<a href='/app/deeper/'>child</a>"),
        Duration::ZERO,
    );
    let lab = Lab::new();
    let url = origin.url("/app/");
    assert_exit(
        &lab.command(&["scan", &url, "--profile", "standard", "--yes"])
            .output()
            .unwrap(),
        3,
    );
    assert_eq!(origin.requests().len(), 1);
    let report = lab.report(&lab.ids()[0]);
    assert_eq!(report["scan"]["status"], "partial");
    assert!(
        report["observations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "http_response"
                && o["status"] == 200
                && o["body_complete"] == true)
    );
    let skipped = report["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["module"] == "directory_discovery")
        .expect("explicit omitted stage");
    assert_eq!(skipped["status"], "skipped");
    assert!(skipped["started_at"].is_null());
    assert!(!skipped["detail"].as_str().unwrap().is_empty());
}

#[test]
fn excluded_resolved_ip_and_excluded_path_receive_no_requests() {
    let origin = Observer::new(response("200 OK", "", "forbidden"), Duration::ZERO);
    let lab = Lab::new();
    let hostname_url = format!("http://localhost:{}/app/", origin.address.port());
    for (url, exclude) in [
        (hostname_url, "127.0.0.1".to_owned()),
        (origin.url("/app/private/"), origin.url("/app/private/")),
    ] {
        let path = lab.root.path().join("scope.toml");
        fs::write(
            &path,
            format!("allow = [\"{url}\"]\nexclude = [\"{exclude}\"]\n"),
        )
        .unwrap();
        let output = lab
            .command(&[
                "scan",
                "--scope",
                path.to_str().unwrap(),
                "--profile",
                "quick",
                "--yes",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
    }
    assert!(origin.requests().is_empty());
}

#[test]
fn timeout_keeps_the_previous_report_and_marks_current_capture_partial() {
    let fast = Observer::new(response("200 OK", "", "saved"), Duration::ZERO);
    let slow = Observer::new(
        response("200 OK", "", "too late"),
        Duration::from_millis(1500),
    );
    let lab = Lab::new();
    assert_exit(
        &lab.command(&["scan", &fast.url("/app/"), "--profile", "quick", "--yes"])
            .output()
            .unwrap(),
        0,
    );
    let previous_id = lab.ids()[0].clone();
    let previous = lab.report(&previous_id);
    assert_exit(
        &lab.command(&[
            "scan",
            &slow.url("/app/"),
            "--profile",
            "quick",
            "--task-timeout",
            "1",
            "--yes",
        ])
        .output()
        .unwrap(),
        3,
    );
    assert_eq!(lab.report(&previous_id), previous);
    let current = lab.ids().into_iter().find(|id| id != &previous_id).unwrap();
    let report = lab.report(&current);
    assert_eq!(report["scan"]["status"], "partial");
    assert!(
        report["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["module"] == "http_verification" && t["status"] == "failed")
    );
    assert!(
        report["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["truncated"] == true)
    );
}

struct TlsObserver {
    root: TempDir,
    child: Child,
    port: u16,
}

impl TlsObserver {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let key = root.path().join("key.pem");
        let certificate = root.path().join("certificate.pem");
        let generated = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&certificate)
            .output()
            .expect("local TLS acceptance requires installed openssl");
        assert!(
            generated.status.success(),
            "{}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let child = Command::new("python3")
            .args([
                "-u",
                "-c",
                r#"
import pathlib, socket, ssl, sys
certificate, key, directory = sys.argv[1:]
directory = pathlib.Path(directory)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certificate, key)
def servername(sock, name, context):
    with (directory / 'requests').open('a') as log:
        log.write('SNI ' + str(name) + '\n')
context.set_servername_callback(servername)
listener = socket.socket()
listener.bind(('127.0.0.1', 0))
listener.listen()
(directory / 'port').write_text(str(listener.getsockname()[1]))
while True:
    connection, _ = listener.accept()
    connection.settimeout(2)
    try:
        with context.wrap_socket(connection, server_side=True) as secure:
            request = b''
            while b'\r\n\r\n' not in request and len(request) < 16384:
                chunk = secure.recv(1024)
                if not chunk:
                    break
                request += chunk
            with (directory / 'requests').open('a') as log:
                log.write(request.decode('ascii'))
            secure.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntls')
    except (ssl.SSLError, OSError):
        connection.close()
"#,
            ])
            .arg(&certificate)
            .arg(&key)
            .arg(root.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("local TLS acceptance requires installed python3");
        let mut observer = Self {
            root,
            child,
            port: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !observer.root.path().join("port").exists() {
            assert!(
                observer.child.try_wait().unwrap().is_none(),
                "TLS observer exited"
            );
            assert!(Instant::now() < deadline, "TLS observer did not start");
            thread::sleep(Duration::from_millis(10));
        }
        observer.port = fs::read_to_string(observer.root.path().join("port"))
            .unwrap()
            .parse()
            .unwrap();
        observer
    }
}

impl Drop for TlsObserver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn self_signed_tls_requires_explicit_choice_and_preserves_hostname_and_sni() {
    let origin = TlsObserver::new();
    let lab = Lab::new();
    let url = format!("https://localhost:{}/app/", origin.port);
    let rejected = lab
        .command(&["scan", &url, "--profile", "quick", "--yes"])
        .env("CURL_CA_BUNDLE", origin.root.path().join("certificate.pem"))
        .env("SSL_CERT_FILE", origin.root.path().join("certificate.pem"))
        .env("SSL_CERT_DIR", origin.root.path())
        .output()
        .unwrap();
    assert!(
        !rejected.status.success(),
        "self-signed certificate was accepted by default"
    );
    assert_exit(
        &lab.command(&[
            "scan",
            &url,
            "--profile",
            "quick",
            "--insecure-tls",
            "--yes",
        ])
        .output()
        .unwrap(),
        0,
    );
    let reports: Vec<_> = lab.ids().iter().map(|id| lab.report(id)).collect();
    let accepted = reports
        .iter()
        .find(|report| report["scan"]["status"] == "completed")
        .unwrap();
    assert_eq!(accepted["scan"]["insecure_tls"], true);
    assert!(
        accepted["observations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "http_response"
                && o["status"] == 200
                && o["address"] == "127.0.0.1")
    );
    let requests = fs::read_to_string(origin.root.path().join("requests")).unwrap();
    assert_eq!(requests.matches("GET /app/ HTTP/1.1").count(), 1);
    assert!(requests.contains("SNI localhost\n"));
    assert!(
        requests
            .to_ascii_lowercase()
            .contains(&format!("host: localhost:{}\r\n", origin.port))
    );
}
