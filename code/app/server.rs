//! A tiny web server for the app's window, reachable only from this PC. Every request needs a secret that is new at each
//! start, so other websites and programs of other users can't use it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

/// Files dropped on the window arrive as request bodies.
pub const MAX_BODY: u64 = 512 << 20;

pub struct Request<'a> {
    pub path: String,
    /// What follows "?" in the address, decoded.
    pub query: String,
    pub size: u64,
    pub body: &'a mut dyn Read,
}

pub struct Server {
    listener: TcpListener,
    pub port: u16,
    pub key: String,
}

impl Server {
    pub fn start(key: String) -> std::io::Result<Server> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        Ok(Server { port: listener.local_addr()?.port(), listener, key })
    }

    /// Answers requests for ever. `page` is the window's page; `answer` handles everything that carries the secret.
    pub fn run(&'static self, page: &'static str, answer: &'static (dyn Fn(Request) -> Option<String> + Sync)) {
        for stream in self.listener.incoming().flatten() {
            let _ = thread::Builder::new().stack_size(256 << 10).spawn(move || {
                let _ = self.handle(stream, page, answer);
            });
        }
    }

    fn handle(&self, stream: TcpStream, page: &str, answer: &dyn Fn(Request) -> Option<String>) -> std::io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        let mut reader = BufReader::new(&stream);
        let mut head = String::new();
        (&mut reader).take(16 << 10).read_line(&mut head)?;
        let mut words = head.split_whitespace();
        let (method, target) = (words.next().unwrap_or("").to_string(), words.next().unwrap_or("").to_string());
        let (mut host, mut key, mut size) = (String::new(), String::new(), 0u64);
        for _ in 0..100 {
            let mut line = String::new();
            (&mut reader).take(16 << 10).read_line(&mut line)?;
            let Some((name, value)) = line.trim_end().split_once(':') else { break };
            match name.to_ascii_lowercase().as_str() {
                "host" => host = value.trim().into(),
                "x-key" => key = value.trim().into(),
                "content-length" => size = value.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        // The name check stops a website whose own address was pointed at this PC.
        if host != format!("127.0.0.1:{}", self.port) || size > MAX_BODY {
            return reply(&stream, "403 Forbidden", "text/plain", b"");
        }
        match (method.as_str(), path) {
            ("GET", "/icon.png") => reply(&stream, "200 OK", "image/png", include_bytes!("on.png")),
            ("GET", "/") if query == format!("key={}", self.key) => reply(&stream, "200 OK", "text/html; charset=utf-8", page.as_bytes()),
            ("POST", _) if key == self.key => {
                let mut body = (&mut reader).take(size);
                let request = Request { path: path.into(), query: decode(query), size, body: &mut body };
                match answer(request) {
                    Some(text) => reply(&stream, "200 OK", "application/json; charset=utf-8", text.as_bytes()),
                    None => reply(&stream, "404 Not Found", "text/plain", b""),
                }
            }
            _ => reply(&stream, "403 Forbidden", "text/plain", b""),
        }
    }
}

fn reply(mut stream: &TcpStream, status: &str, kind: &str, body: &[u8]) -> std::io::Result<()> {
    // The page shows text written by malware: it may only talk to this server, and no other page may frame it.
    let policy = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {policy}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)
}

/// %XX in an address.
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let code = (b[i] == b'%').then(|| b.get(i + 1..i + 3)).flatten().and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(code.unwrap_or(b[i]));
        i += if code.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_window_gets_an_answer() {
        let server: &'static Server = Box::leak(Box::new(Server::start("secret".into()).unwrap()));
        thread::spawn(|| {
            server.run("PAGE", &|r: Request| {
                let mut body = String::new();
                r.body.read_to_string(&mut body).unwrap();
                (r.path == "/api/echo").then(|| format!("{}|{}|{body}", r.query, r.size))
            })
        });
        let ask = |text: &str| {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, server.port)).unwrap();
            s.write_all(text.replace("HOST", &format!("127.0.0.1:{}", server.port)).as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        assert!(ask("GET /?key=secret HTTP/1.1\r\nHost: HOST\r\n\r\n").ends_with("PAGE"));
        assert!(ask("POST /api/echo?a%20b%C3%A9% HTTP/1.1\r\nHost: HOST\r\nX-Key: secret\r\nContent-Length: 2\r\n\r\nhi").ends_with("a bé%|2|hi"));
        for refused in [
            "GET / HTTP/1.1\r\nHost: HOST\r\n\r\n",
            "GET /?key=wrong HTTP/1.1\r\nHost: HOST\r\n\r\n",
            "GET /?key=secret HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            "POST /api/echo HTTP/1.1\r\nHost: HOST\r\n\r\n",
            "POST /api/echo?key=secret HTTP/1.1\r\nHost: HOST\r\n\r\n",
            "POST /api/echo HTTP/1.1\r\nHost: HOST\r\nX-Key: secret\r\nContent-Length: 99999999999\r\n\r\n",
            "nonsense\r\n\r\n",
        ] {
            assert!(ask(refused).starts_with("HTTP/1.1 403"), "{refused}");
        }
        assert!(ask("POST /api/else HTTP/1.1\r\nHost: HOST\r\nX-Key: secret\r\n\r\n").starts_with("HTTP/1.1 404"));
    }
}
