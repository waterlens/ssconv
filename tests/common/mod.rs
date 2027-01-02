//! For the tests that run the built binary: the CLI, a real server on loopback, and the web
//! server that subscriptions and rule files come from. Nothing here needs the internet.

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// The binary, cut off from the environment of whoever runs the tests and from the internet:
/// every HTTPS request goes to a proxy that is not there.
pub fn ssconv(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ssconv"));
    command
        .env_clear()
        .env("HOME", home)
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .stdin(Stdio::null());
    command
}

// ---------------------------------------------------------------------------
// ssconv serve
// ---------------------------------------------------------------------------

/// A running `ssconv serve`, stopped when it goes out of scope.
pub struct Server {
    child: Child,
    pub base: String,
    log: Arc<Mutex<String>>,
    log_reader: Option<thread::JoinHandle<()>>,
}

impl Server {
    /// Start `command`, a `serve` without `--listen`, on a free port.
    pub fn start(command: impl Fn() -> Command) -> Self {
        // Another process can take the port before the server does.
        for _ in 0..5 {
            let port = free_port();
            let mut child = command()
                .args(["--listen", &format!("127.0.0.1:{port}")])
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|e| panic!("the server cannot be run: {e}"));
            let log = Arc::new(Mutex::new(String::new()));
            let mut stderr = BufReader::new(child.stderr.take().unwrap());
            let sink = log.clone();
            let log_reader = thread::spawn(move || {
                let mut line = Vec::new();
                while stderr.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
                    sink.lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&line));
                    line.clear();
                }
            });
            let mut server = Self {
                child,
                base: format!("http://127.0.0.1:{port}"),
                log,
                log_reader: Some(log_reader),
            };
            let deadline = Instant::now() + Duration::from_secs(20);
            while server.child.try_wait().unwrap().is_none() {
                if server.log.lock().unwrap().contains("listening on") {
                    return server;
                }
                // `drop` prints what there is to know.
                assert!(Instant::now() < deadline, "the server does not start");
                thread::sleep(Duration::from_millis(5));
            }
            server.kill();
            let port_taken = server.log.lock().unwrap().contains("in use");
            assert!(port_taken, "the server stopped while starting");
        }
        panic!("no free port");
    }

    /// Stop the server. Returns how it was doing, and everything it wrote to stderr.
    pub fn stop(&mut self) -> String {
        let status = match self.child.try_wait() {
            Ok(Some(status)) => format!("ended by itself ({status})"),
            Ok(None) => "was still running".into(),
            Err(e) => format!("has an unknown state ({e})"),
        };
        self.kill();
        let log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        format!("The server at {} {status}. Its stderr:\n{log}", self.base)
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.log_reader.take() {
            let _ = reader.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!("{}", self.stop());
        }
        self.kill();
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    headers: reqwest::header::HeaderMap,
    pub body: String,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }

    #[track_caller]
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {self:?}"))
    }
}

#[track_caller]
pub fn request(method: &str, url: &str, headers: &[(&str, &str)], body: Option<&str>) -> Reply {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut request = client.request(method.parse().unwrap(), url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if let Some(body) = body {
            request = request.body(body.to_string());
        }
        let response = request.send().await.unwrap();
        Reply {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: response.text().await.unwrap(),
        }
    })
}

// ---------------------------------------------------------------------------
// Upstream
// ---------------------------------------------------------------------------

/// A web server with fixed files. Every other path is a 404. Content that starts with `HTTP/1.1` is the
/// whole answer.
pub struct Upstream {
    pub base: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    /// `files`: path and content. All of them come with the headers of a subscription.
    pub fn start(files: &[(&str, &str)]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let files: Vec<(String, String)> = files
            .iter()
            .map(|(path, content)| (path.to_string(), content.to_string()))
            .collect();
        let seen = requests.clone();
        // Ends with the test process.
        thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let _ = answer(stream, &files, &seen);
            }
        });
        Self { base, requests }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// The paths asked for so far, without their queries
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn answer(
    mut stream: TcpStream,
    files: &[(String, String)],
    seen: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let target = head.split(' ').nth(1).unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default();
    seen.lock().unwrap().push(path.to_string());
    if let Some((_, answer)) = files.iter().find(|(name, _)| name == path)
        && answer.starts_with("HTTP/1.1")
    {
        return stream.write_all(answer.as_bytes());
    }
    let (status, body) = match files.iter().find(|(name, _)| name == path) {
        Some((_, content)) => ("200 OK", content.as_str()),
        None => ("404 Not Found", ""),
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Subscription-Userinfo: upload=1; download=2; total=3\r\n\
         Profile-Update-Interval: 12\r\n\r\n{body}",
        body.len()
    )
}
