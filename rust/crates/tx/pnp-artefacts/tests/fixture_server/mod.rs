//! A local HTTP/1.1 fixture server over `std::net::TcpListener`: serves a
//! directory laid out like the bucket, honours `Range: bytes=<from>-` with
//! `206` + `Content-Range`, and can be told to cut a connection after N
//! body bytes on the next request for a path (the resume test) or to serve
//! one byte of a file flipped (the corruption test). Every request is
//! logged with its `Range` header. No network beyond `127.0.0.1`.

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub path: String,
    pub range: Option<String>,
}

#[derive(Default)]
struct State {
    /// `path → body bytes to send before closing the socket`, consumed by
    /// the next request for that path.
    cut_after: HashMap<String, u64>,
    /// `path → byte offset` to flip (XOR 0xff) while serving.
    corrupt: HashMap<String, u64>,
    log: Vec<Request>,
}

pub struct Server {
    pub base: String,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Server {
    pub fn serve(dir: PathBuf) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (st, sp, d) = (state.clone(), stop.clone(), dir.clone());
        let handle = thread::spawn(move || {
            while !sp.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (st, d) = (st.clone(), d.clone());
                        thread::spawn(move || handle(stream, &d, &st));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5))
                    }
                    Err(_) => break,
                }
            }
        });
        Server {
            base: format!("http://{addr}"),
            state,
            stop,
            handle: Some(handle),
        }
    }

    /// Cut the next request for `path` after `bytes` body bytes.
    pub fn cut_next(&self, path: &str, bytes: u64) {
        self.state
            .lock()
            .unwrap()
            .cut_after
            .insert(path.to_string(), bytes);
    }

    /// Serve `path` with the byte at `at` flipped, until cleared.
    pub fn corrupt(&self, path: &str, at: u64) {
        self.state
            .lock()
            .unwrap()
            .corrupt
            .insert(path.to_string(), at);
    }

    pub fn clear_corrupt(&self, path: &str) {
        self.state.lock().unwrap().corrupt.remove(path);
    }

    pub fn log(&self) -> Vec<Request> {
        self.state.lock().unwrap().log.clone()
    }

    pub fn requests_for(&self, path: &str) -> Vec<Request> {
        self.log().into_iter().filter(|r| r.path == path).collect()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle(mut stream: TcpStream, dir: &Path, state: &Mutex<State>) {
    stream.set_nonblocking(false).ok();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut range: Option<String> = None;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.trim().eq_ignore_ascii_case("range") {
                range = Some(v.trim().to_string());
            }
        }
    }
    let path = target.trim_start_matches('/').to_string();
    let (cut, corrupt_at) = {
        let mut st = state.lock().unwrap();
        st.log.push(Request {
            path: path.clone(),
            range: range.clone(),
        });
        (st.cut_after.remove(&path), st.corrupt.get(&path).copied())
    };
    if method != "GET" {
        let _ = stream.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    }
    let file = dir.join(&path);
    let Ok(mut data) = fs::read(&file) else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    };
    if let Some(at) = corrupt_at {
        if (at as usize) < data.len() {
            data[at as usize] ^= 0xff;
        }
    }
    let total = data.len() as u64;
    let from = range
        .as_deref()
        .and_then(|r| r.strip_prefix("bytes="))
        .and_then(|r| r.split_once('-'))
        .and_then(|(s, _)| s.parse::<u64>().ok());
    let (status, body_from) = match from {
        Some(f) if f >= total => {
            let _ = stream.write_all(
                format!("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
            );
            return;
        }
        Some(f) => (
            format!(
                "206 Partial Content\r\nContent-Range: bytes {f}-{}/{total}",
                total - 1
            ),
            f,
        ),
        None => ("200 OK".to_string(), 0),
    };
    let body = &data[body_from as usize..];
    let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n", body.len());
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    match cut {
        Some(n) => {
            let n = (n as usize).min(body.len());
            let _ = stream.write_all(&body[..n]);
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
        None => {
            // In 64 KiB pieces, so a slow reader sees a stream, not a burst.
            for chunk in body.chunks(64 * 1024) {
                if stream.write_all(chunk).is_err() {
                    return;
                }
            }
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
            // Drain what the client may still send, then close.
            let mut sink = [0u8; 1024];
            while matches!(reader.read(&mut sink), Ok(n) if n > 0) {}
        }
    }
}
