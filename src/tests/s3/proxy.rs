//! An HTTP proxy between a client and the gateway. It passes requests along
//! and fails the ones it is told to.
//!
//! Clients can reuse an HTTP/1.1 connection. Each forwarded request opens
//! its own upstream connection.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};

const HEAD_END: &[u8] = b"\r\n\r\n";

/// A resolver for a URI without an explicit port. Only the last address
/// accepts connections. Each earlier listener has a full accept queue.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub(crate) struct Blackholes {
    full: Arc<Vec<(TcpListener, TcpStream)>>,
    live: SocketAddr,
}

#[cfg(target_os = "linux")]
impl Blackholes {
    pub(crate) async fn new(addresses: usize, live: SocketAddr) -> Self {
        assert!(addresses >= 2 && live.ip().is_loopback());
        let mut full = Vec::new();
        for _ in 1..addresses {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            // Linux queues one connection with backlog zero and drops
            // further SYNs while that connection waits for accept.
            let listener = socket.listen(0).unwrap();
            let filler = tokio::time::timeout(
                Duration::from_secs(2),
                TcpStream::connect(listener.local_addr().unwrap()),
            )
            .await
            .unwrap()
            .unwrap();
            full.push((listener, filler));
        }
        Self {
            full: Arc::new(full),
            live,
        }
    }
}

#[cfg(target_os = "linux")]
impl tower_service::Service<hyper_util::client::legacy::connect::dns::Name> for Blackholes {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = std::future::Ready<io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        let addresses = self
            .full
            .iter()
            .map(|(listener, _)| listener.local_addr().unwrap())
            .chain([self.live])
            .collect::<Vec<_>>();
        std::future::ready(Ok(addresses.into_iter()))
    }
}

/// What the proxy does with a request it was told to fail.
#[derive(Debug, Clone)]
pub(super) enum Fault {
    /// Answers with this response; the gateway never sees the request.
    Reply(Reply),
    /// Passes the request on, then closes the connection without an answer.
    DropAnswer,
    /// Holds the last byte of the request until released.
    HoldLastByte {
        started: Arc<Notify>,
        release: Arc<Notify>,
        stored: Arc<Notify>,
    },
    /// Signals when the gateway has answered and waits before forwarding it.
    HoldAnswer {
        ready: Arc<Notify>,
        release: Arc<Notify>,
    },
    /// Passes the request on and sends the head of the answer and half of its
    /// body, then closes the connection.
    CutBody,
    /// Passes the request on and sends the head of the answer and half of its
    /// body, then sends nothing more.
    StallBody,
    /// Sends the head of this response and half of its body, then closes the
    /// connection. The gateway never sees the request.
    CutReply(Reply),
    /// Answers with this response as soon as the head of the request is in,
    /// then reads the rest of the request slowly until the client closes the
    /// connection. The recorded request has no body.
    AnswerEarly(Reply),
    /// Reads the request and never answers.
    Stall,
    /// Waits until the `Notify` is notified, then passes the request on as usual.
    Hold(Arc<Notify>),
    /// Waits until the `Notify` is notified, then answers with this response.
    /// The gateway never sees the request.
    HoldReply(Arc<Notify>, Reply),
}

/// A canned response.
#[derive(Debug, Clone)]
pub(super) struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// The `Content-Length` to send when it is not the length of the body, as
    /// for the answer to a HEAD.
    declared_length: Option<usize>,
}

impl Reply {
    pub(super) fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Reply {
            status,
            headers: Vec::new(),
            body: body.into(),
            declared_length: None,
        }
    }

    /// Sends `length` as the `Content-Length`.
    pub(super) fn declaring(mut self, length: usize) -> Self {
        self.declared_length = Some(length);
        self
    }

    pub(super) fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// An S3 error document with `code`.
    pub(super) fn error(status: u16, code: &str) -> Self {
        Reply::new(
            status,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code>\
                 <Message>refused</Message><RequestId>PROXYREQ</RequestId></Error>"
            ),
        )
    }

    fn to_bytes(&self, head: bool, close: bool) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} Canned\r\n", self.status).into_bytes();
        for (name, value) in &self.headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        if close {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        let chunked = self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked")
        });
        if !chunked && self.status >= 200 && self.status != 204 {
            let length = self.declared_length.unwrap_or(self.body.len());
            out.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        if !head && !bodyless(self.status) {
            if chunked {
                if !self.body.is_empty() {
                    out.extend_from_slice(format!("{:x}\r\n", self.body.len()).as_bytes());
                    out.extend_from_slice(&self.body);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"0\r\n\r\n");
            } else {
                out.extend_from_slice(&self.body);
            }
        }
        out
    }
}

/// A request the proxy received.
#[derive(Debug, Clone)]
pub(super) struct Seen {
    pub(super) method: String,
    /// The path and query as sent.
    pub(super) target: String,
    keep_alive: bool,
    /// Header names in lowercase.
    headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
}

impl Seen {
    fn parse(head: &[u8]) -> Seen {
        let text = String::from_utf8_lossy(head);
        let mut lines = text.split("\r\n");
        let mut request_line = lines.next().unwrap_or_default().split(' ');
        let method = request_line.next().unwrap_or_default().to_owned();
        let target = request_line.next().unwrap_or_default().to_owned();
        let headers: Vec<_> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
            .collect();
        let keep_alive = request_line.next() == Some("HTTP/1.1")
            && !headers
                .iter()
                .any(|(name, value)| name == "connection" && token(value, "close"));
        Seen {
            keep_alive,
            method,
            target,
            headers,
            body: Vec::new(),
        }
    }

    /// The value of the header `name`, given in lowercase.
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }

    /// Every header as a lowercase name and its value.
    pub(super) fn headers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    pub(super) fn query(&self) -> &str {
        self.target.split_once('?').map_or("", |(_, query)| query)
    }

    /// Whether the query has the parameter `name`, with or without a value.
    pub(super) fn has_param(&self, name: &str) -> bool {
        self.query()
            .split('&')
            .any(|pair| pair.split_once('=').map_or(pair, |(key, _)| key) == name)
    }
}

struct Rule {
    matches: Box<dyn Fn(&Seen) -> bool + Send + Sync>,
    fault: Fault,
    remaining: usize,
}

struct State {
    upstream: SocketAddr,
    seen: Mutex<Vec<Seen>>,
    rules: Mutex<Vec<Rule>>,
    accepted: AtomicUsize,
    /// Connections whose request the client did not finish.
    aborted: AtomicUsize,
}

impl State {
    /// The fault for `seen`, if a rule has one left.
    fn take_fault(&self, seen: &Seen) -> Option<Fault> {
        let mut rules = self.rules.lock().unwrap();
        rules
            .iter_mut()
            .find(|rule| rule.remaining > 0 && (rule.matches)(seen))
            .map(|rule| {
                rule.remaining -= 1;
                rule.fault.clone()
            })
    }
}

/// A proxy on loopback that forwards to one upstream address. It stops when
/// dropped.
pub(super) struct Proxy {
    pub(super) addr: SocketAddr,
    state: Arc<State>,
    accepting: JoinHandle<()>,
}

impl Proxy {
    pub(super) async fn start(upstream: SocketAddr) -> Proxy {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(State {
            upstream,
            seen: Mutex::new(Vec::new()),
            rules: Mutex::new(Vec::new()),
            accepted: AtomicUsize::new(0),
            aborted: AtomicUsize::new(0),
        });
        let accepting = tokio::spawn(accept(listener, state.clone()));
        Proxy {
            addr,
            state,
            accepting,
        }
    }

    /// Applies `fault` to the next `times` requests that `matches`, on top of
    /// the faults of earlier rules.
    pub(super) fn inject(
        &self,
        matches: impl Fn(&Seen) -> bool + Send + Sync + 'static,
        fault: Fault,
        times: usize,
    ) {
        self.state.rules.lock().unwrap().push(Rule {
            matches: Box::new(matches),
            fault,
            remaining: times,
        });
    }

    /// Drops every rule, spent or not.
    pub(super) fn clear_rules(&self) {
        self.state.rules.lock().unwrap().clear();
    }

    /// Every request received so far, in order of arrival.
    pub(super) fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    pub(super) fn connections(&self) -> usize {
        self.state.accepted.load(Ordering::SeqCst)
    }

    /// The number of connections on which the client closed before it had sent
    /// a whole request. Such a request is neither recorded nor passed on.
    pub(super) fn aborted(&self) -> usize {
        self.state.aborted.load(Ordering::SeqCst)
    }

    /// The number of requests received so far that `matches`.
    pub(super) fn count(&self, matches: impl Fn(&Seen) -> bool) -> usize {
        self.seen().iter().filter(|seen| matches(seen)).count()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

/// Accepts connections until aborted. The connections end with it.
async fn accept(listener: TcpListener, state: Arc<State>) {
    let mut connections = JoinSet::new();
    while let Ok((stream, _)) = listener.accept().await {
        state.accepted.fetch_add(1, Ordering::SeqCst);
        let state = state.clone();
        connections.spawn(async move {
            let _ = serve(&state, stream).await;
        });
        while connections.try_join_next().is_some() {}
    }
}

async fn serve(state: &State, client: TcpStream) -> io::Result<()> {
    let mut client = BufReader::new(client);
    loop {
        let head = match read_head(&mut client).await {
            Ok(Some(head)) => head,
            Ok(None) => return Ok(()),
            Err(e) => {
                state.aborted.fetch_add(1, Ordering::SeqCst);
                return Err(e);
            }
        };
        let mut seen = Seen::parse(&head);
        let is_head = seen.method == "HEAD";
        let fault = state.take_fault(&seen);
        let close = !seen.keep_alive || matches!(fault, Some(Fault::CutBody | Fault::CutReply(_)));

        let mut body = Vec::new();
        if !matches!(fault, Some(Fault::AnswerEarly(_))) {
            let framing = framing(&head)?.unwrap_or(Framing::Length(0));
            if let Err(e) = read_body(&mut client, framing, &mut body, Some(&mut seen.body)).await {
                state.aborted.fetch_add(1, Ordering::SeqCst);
                return Err(e);
            }
        }
        state.seen.lock().unwrap().push(seen);
        if let Some(Fault::Hold(gate) | Fault::HoldReply(gate, _)) = &fault {
            gate.notified().await;
        }
        let answer = match &fault {
            Some(Fault::Reply(reply) | Fault::HoldReply(_, reply) | Fault::CutReply(reply)) => {
                reply.to_bytes(is_head, close)
            }
            Some(Fault::AnswerEarly(reply)) => {
                client.write_all(&reply.to_bytes(is_head, true)).await?;
                return read_slowly(client.get_mut()).await;
            }
            Some(Fault::Stall) => return wait_for_close(client.get_mut()).await,
            _ => pass(state.upstream, &head, &body, is_head, close, fault.as_ref()).await?,
        };
        match fault {
            Some(Fault::DropAnswer) => return Ok(()),
            Some(Fault::HoldAnswer { ready, release }) => {
                ready.notify_one();
                release.notified().await;
                client.write_all(&answer).await?;
            }
            Some(Fault::CutBody | Fault::CutReply(_) | Fault::StallBody) => {
                client.write_all(&answer[..halfway(&answer)]).await?;
                if matches!(fault, Some(Fault::StallBody)) {
                    return wait_for_close(client.get_mut()).await;
                }
            }
            _ => client.write_all(&answer).await?,
        }
        if close {
            return client.shutdown().await;
        }
    }
}

/// The length of the head of `answer` and the first half of its body.
fn halfway(answer: &[u8]) -> usize {
    let body_start = find(answer, HEAD_END).map_or(0, |i| i + HEAD_END.len());
    body_start + (answer.len() - body_start) / 2
}

async fn wait_for_close(client: &mut TcpStream) -> io::Result<()> {
    while client.read(&mut [0; 1]).await? > 0 {}
    Ok(())
}

/// Reads what the client sends, 16 KiB every 20 ms, until it closes.
async fn read_slowly(client: &mut TcpStream) -> io::Result<()> {
    let mut chunk = [0; 16 * 1024];
    while client.read(&mut chunk).await? > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// An empty read between messages is a normal disconnect.
async fn read_head(stream: &mut BufReader<TcpStream>) -> io::Result<Option<Vec<u8>>> {
    let mut head = Vec::new();
    while !head.ends_with(HEAD_END) {
        if stream.read_until(b'\n', &mut head).await? == 0 {
            if head.is_empty() {
                return Ok(None);
            }
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(Some(head))
}

fn bodyless(status: u16) -> bool {
    matches!(status, 100..=199 | 204 | 304)
}

fn token(value: &str, wanted: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(wanted))
}

enum Framing {
    Length(u64),
    Chunked,
}

fn framing(head: &[u8]) -> io::Result<Option<Framing>> {
    let text = String::from_utf8_lossy(head);
    let mut framing = None;
    for (name, value) in text
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
    {
        if name.eq_ignore_ascii_case("transfer-encoding") && token(value, "chunked") {
            return Ok(Some(Framing::Chunked));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let len = value
                .trim()
                .parse()
                .map_err(|_| io::ErrorKind::InvalidData)?;
            framing = Some(Framing::Length(len));
        }
    }
    Ok(framing)
}

/// Keeps the wire bytes for forwarding and records just the payload for Seen.
async fn read_body(
    stream: &mut BufReader<TcpStream>,
    framing: Framing,
    wire: &mut Vec<u8>,
    mut payload: Option<&mut Vec<u8>>,
) -> io::Result<()> {
    loop {
        let length = match framing {
            Framing::Length(n) => n,
            Framing::Chunked => {
                let start = wire.len();
                read_line(stream, wire).await?;
                let size = wire[start..].split(|&b| b == b';').next().unwrap();
                let n = u64::from_str_radix(String::from_utf8_lossy(size).trim(), 16)
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                if n == 0 {
                    while read_line(stream, wire).await? != 2 {}
                    return Ok(());
                }
                n
            }
        };
        let start = wire.len();
        if stream.take(length).read_to_end(wire).await? as u64 != length {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Some(payload) = &mut payload {
            payload.extend_from_slice(&wire[start..]);
        }
        if matches!(framing, Framing::Length(_)) {
            return Ok(());
        }
        if read_line(stream, wire).await? != 2 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
}

async fn read_line(stream: &mut BufReader<TcpStream>, wire: &mut Vec<u8>) -> io::Result<usize> {
    let n = stream.read_until(b'\n', wire).await?;
    if n < 2 || !wire.ends_with(b"\r\n") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(n)
}

async fn pass(
    upstream: SocketAddr,
    head: &[u8],
    body: &[u8],
    is_head: bool,
    close: bool,
    fault: Option<&Fault>,
) -> io::Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut stream = BufReader::new(TcpStream::connect(upstream).await?);
        stream.write_all(&connection(head, true)).await?;
        if let Some(Fault::HoldLastByte {
            started, release, ..
        }) = fault
        {
            let (prefix, last) = body.split_at(body.len() - 1);
            stream.write_all(prefix).await?;
            started.notify_one();
            release.notified().await;
            stream.write_all(last).await?;
        } else {
            stream.write_all(body).await?;
        }
        loop {
            let head = read_head(&mut stream)
                .await?
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            let status = String::from_utf8_lossy(&head)
                .split_ascii_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or(io::ErrorKind::InvalidData)?;
            if status < 200 {
                continue;
            }
            let mut answer = connection(&head, close);
            if !is_head && !bodyless(status) {
                if let Some(framing) = framing(&head)? {
                    read_body(&mut stream, framing, &mut answer, None).await?;
                } else {
                    let mut body = Vec::new();
                    stream.read_to_end(&mut body).await?;
                    answer.truncate(answer.len() - 2);
                    answer.extend_from_slice(
                        format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes(),
                    );
                    answer.extend_from_slice(&body);
                }
            }
            if status == 200
                && let Some(Fault::HoldLastByte { stored, .. }) = fault
            {
                stored.notify_one();
            }
            return Ok(answer);
        }
    })
    .await?
}

fn connection(head: &[u8], close: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 20);
    for line in head.split_inclusive(|&b| b == b'\n') {
        if line != b"\r\n"
            && !line
                .split(|&b| b == b':')
                .next()
                .unwrap()
                .eq_ignore_ascii_case(b"connection")
        {
            out.extend_from_slice(line);
        }
    }
    if close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

mod tests {
    use super::*;

    #[tokio::test]
    async fn one_connection_carries_pipelined_requests_and_framed_replies() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy = Proxy::start(upstream.local_addr().unwrap()).await;
        proxy.inject(
            |seen| seen.method == "HEAD",
            Fault::Reply(Reply::new(200, "abc")),
            1,
        );
        proxy.inject(
            |seen| seen.target == "/end",
            Fault::Reply(Reply::new(204, "")),
            1,
        );
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        let gateway = async {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let request =
                b"PUT /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                            2;ext=x\r\nab\r\n1\r\nc\r\n0\r\nTrailer: value\r\n\r\n";
            let mut received = vec![0; request.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            stream
                .write_all(
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\
                               Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                               2\r\nok\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
            // Keep the socket open until the proxy finishes reading the chunks.
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        let exchange = async {
            client.write_all(b"HEAD /a HTTP/1.1\r\n\r\n\
                               PUT /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                               2;ext=x\r\nab\r\n1\r\nc\r\n0\r\nTrailer: value\r\n\r\n\
                               PUT /end HTTP/1.1\r\nContent-Length: 2\r\nConnection: keep-alive, Close\r\n\r\nxy")
                .await.unwrap();
            let mut replies = Vec::new();
            client.read_to_end(&mut replies).await.unwrap();
            assert_eq!(
                replies,
                b"HTTP/1.1 200 Canned\r\nContent-Length: 3\r\n\r\n\
                                  HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                                  2\r\nok\r\n0\r\n\r\n\
                                  HTTP/1.1 204 Canned\r\nConnection: close\r\n\r\n"
            );
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(gateway, exchange)
        })
        .await
        .unwrap();
        assert_eq!(proxy.connections(), 1);
        assert_eq!(proxy.aborted(), 0);
        let seen = proxy.seen();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[1].body, b"abc");
        assert_eq!(seen[2].body, b"xy");
    }

    #[tokio::test]
    async fn the_s3_client_reuses_a_connection_after_chunked_and_bodyless_replies() {
        use crate::s3::payload::Payload;
        use crate::s3::transport::{Activity, RequestBody, client};
        use http_body_util::BodyExt as _;

        let proxy = Proxy::start((Ipv4Addr::LOCALHOST, 0).into()).await;
        let client = client().unwrap();
        let url = format!("http://{}/", proxy.addr);
        let empty = Payload::from(bytes::Bytes::new());
        for reply in [
            Reply::new(200, "chunk").header("Transfer-Encoding", "chunked"),
            Reply::new(304, "").declaring(5),
            Reply::new(200, "end"),
        ] {
            proxy.inject(|_| true, Fault::Reply(reply.clone()), 1);
            let request = http::Request::get(&url)
                .body(RequestBody::new(&empty, Activity::new()))
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                let response = client.request(request).await.unwrap();
                assert_eq!(response.status(), reply.status);
                let body = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, reply.body);
            })
            .await
            .unwrap();
        }
        assert_eq!(proxy.connections(), 1);
    }

    #[tokio::test]
    async fn a_cut_reply_ends_a_reused_connection() {
        let proxy = Proxy::start((Ipv4Addr::LOCALHOST, 0).into()).await;
        proxy.inject(|_| true, Fault::Reply(Reply::new(200, "first")), 1);
        proxy.inject(|_| true, Fault::CutReply(Reply::new(200, "last")), 1);
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        let request = b"GET / HTTP/1.1\r\n\r\n";
        client.write_all(request).await.unwrap();
        let first = b"HTTP/1.1 200 Canned\r\nContent-Length: 5\r\n\r\nfirst";
        let mut response = vec![0; first.len()];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, first);
        client.write_all(request).await.unwrap();
        response.clear();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response,
            b"HTTP/1.1 200 Canned\r\nConnection: close\r\nContent-Length: 4\r\n\r\nla"
        );
        assert_eq!(proxy.connections(), 1);
    }

    #[test]
    fn parses_a_request_head() {
        let head = b"PUT /bucket/a%20b?partNumber=1&uploadId=x&flag HTTP/1.1\r\nHost: h\r\nX-Amz-Date: d\r\n\r\n";
        let seen = Seen::parse(head);
        assert_eq!(seen.method, "PUT");
        assert_eq!(seen.query(), "partNumber=1&uploadId=x&flag");
        assert_eq!(seen.header("x-amz-date"), Some("d"));
        assert_eq!(seen.header("missing"), None);
        assert!(seen.has_param("uploadId") && seen.has_param("flag"));
        assert!(!seen.has_param("upload") && !seen.has_param("x"));
    }
}
