//! Desktop GUI: serves the embedded interactive UI on 127.0.0.1 and answers
//! POST /api with the native Rust core (same text protocol as WASM).
//! Fully offline, zero crates. Closing this console window stops the lab.

use std::io::{Read, Write};
use std::net::TcpListener;

const UI: &str = include_str!("../ui.html");

fn handle(mut stream: std::net::TcpStream) {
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
                if total >= buf.len() {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let req = String::from_utf8_lossy(&buf[..total]).to_string();
    let path = req
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    let (content_type, body) = if path == "/api" {
        let body_text = req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        ("text/plain; charset=utf-8", enigma::call(&body_text))
    } else if path == "/" || path.starts_with("/index") {
        ("text/html; charset=utf-8", UI.to_string())
    } else {
        ("text/plain", "not found".to_string())
    };
    let status = if body == "not found" { "404 Not Found" } else { "200 OK" };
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
    for p in port..port + 30 {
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
    for stream in listener.incoming() {
        if let Ok(s) = stream {
            std::thread::spawn(move || handle(s));
        }
    }
}
