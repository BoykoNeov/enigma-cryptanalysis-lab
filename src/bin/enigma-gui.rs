//! Desktop GUI: serves the embedded interactive UI on 127.0.0.1 and answers
//! POST /api with the native Rust core (same text protocol as WASM).
//! Fully offline, zero crates. Closing this console window stops the lab.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

const UI: &str = include_str!("../ui.html");
/// Largest request accepted (headers + body).
const MAX_REQUEST: usize = 16 << 20;

fn handle(mut stream: std::net::TcpStream, port: u16) {
    // A stalled or half-open client must not pin a thread forever.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut buf = vec![0u8; 262144];
    let mut total = 0usize;
    // Read headers, then body per Content-Length.
    let mut header_end = None;
    loop {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if header_end.is_none() {
                    if let Some(p) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(p + 4);
                    }
                }
                if let Some(he) = header_end {
                    let head = String::from_utf8_lossy(&buf[..he]).to_string();
                    let clen: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    if total >= he + clen {
                        break;
                    }
                }
                if total == buf.len() {
                    // Never answer a silently truncated request.
                    if total >= MAX_REQUEST {
                        return;
                    }
                    buf.resize(total * 2, 0);
                }
            }
            Err(_) => return,
        }
    }
    let Some(he) = header_end else {
        return;
    };
    let head = String::from_utf8_lossy(&buf[..he]).to_string();
    let path = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    // DNS-rebinding guard: only answer requests addressed to this local
    // server, so a web page cannot drive the API through a hostile name.
    let host_ok = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("host").then(|| v.trim().to_ascii_lowercase())
        })
        .is_some_and(|h| h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}"));
    let (status, content_type, body) = if !host_ok {
        ("403 Forbidden", "text/plain", "forbidden".to_string())
    } else if path == "/api" {
        // The body is everything after the header terminator (it may itself
        // contain blank lines, so do not split on them).
        let body_text = String::from_utf8_lossy(&buf[he..total]).to_string();
        ("200 OK", "text/plain; charset=utf-8", enigma::call(&body_text))
    } else if path == "/" || path.starts_with("/index") {
        ("200 OK", "text/html; charset=utf-8", UI.to_string())
    } else {
        ("404 Not Found", "text/plain", "not found".to_string())
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let no_open = args.iter().any(|a| a == "--no-open");
    let mut port: u16 = 8766;
    for w in args.windows(2) {
        if w[0] == "--port" {
            port = w[1].parse().unwrap_or(8766);
        }
    }
    let mut listener = None;
    for p in port..=port.saturating_add(29) {
        if let Ok(l) = TcpListener::bind(("127.0.0.1", p)) {
            port = p;
            listener = Some(l);
            break;
        }
    }
    let listener = listener.expect("could not bind a local port");
    let url = format!("http://127.0.0.1:{port}/");
    println!("Enigma + cryptanalysis lab (Rust core, offline)");
    println!("Open {url}  -- close this window to stop.");
    if !no_open {
        open_browser(&url);
    }
    for s in listener.incoming().flatten() {
        std::thread::spawn(move || handle(s, port));
    }
}
