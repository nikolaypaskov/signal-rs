//! A fake Signal server for tests.
//!
//! It answers HTTP requests with canned responses, records every request it
//! receives, and accepts WebSocket upgrades on which a test plays the server
//! side of Signal's request/response framing (`WebSocketMessage`). It listens
//! on `127.0.0.1` over plain HTTP; point a client's service, storage and CDN
//! URLs at [`FakeServer::url`].
//!
//! ```no_run
//! # async fn example() {
//! use signal_rs_fake_server::{FakeServer, Response};
//!
//! let server = FakeServer::start().await;
//! server.respond("GET", "/v1/storage/manifest", Response::bytes(vec![1, 2, 3]));
//! // ... run the client against server.url() ...
//! assert_eq!(server.requests()[0].path, "/v1/storage/manifest");
//! # }
//! ```

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use prost::Message as _;
use signal_rs_protos::{
    WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage, web_socket_message,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::protocol::frame::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

/// How long the helpers wait for something the client should do.
const WAIT: Duration = Duration::from_secs(10);

/// A canned HTTP response.
#[derive(Debug, Clone)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    /// An empty response with this status.
    pub fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// 200 with a JSON body.
    pub fn json(json: &str) -> Self {
        Self::status(200)
            .with_header("Content-Type", "application/json")
            .with_body(json.as_bytes().to_vec())
    }

    /// 200 with a binary body.
    pub fn bytes(body: Vec<u8>) -> Self {
        Self::status(200)
            .with_header("Content-Type", "application/octet-stream")
            .with_body(body)
    }

    /// The same response with another status.
    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    /// The same response with one more header.
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// The same response with this body.
    pub fn with_body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }
}

/// A request the server received.
#[derive(Debug, Clone)]
pub struct Request {
    /// The method, such as `GET`.
    pub method: String,
    /// The path, without the query.
    pub path: String,
    /// The query string, if any.
    pub query: Option<String>,
    /// The headers, names in lower case.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Request {
    /// The value of the first header called `name` (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

struct Route {
    method: String,
    path: String,
    response: Response,
}

#[derive(Default)]
struct State {
    routes: Vec<Route>,
    requests: Vec<Request>,
    websocket_refusal: Option<Response>,
}

/// A running fake server; it stops when dropped.
pub struct FakeServer {
    url: String,
    state: Arc<Mutex<State>>,
    sockets: tokio::sync::Mutex<mpsc::UnboundedReceiver<FakeSocket>>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeServer {
    /// Start a server on a free local port.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let state = Arc::new(Mutex::new(State::default()));
        let (socket_tx, socket_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve(listener, Arc::clone(&state), socket_tx));
        Self {
            url,
            state,
            sockets: tokio::sync::Mutex::new(socket_rx),
            task,
        }
    }

    /// The base URL, `http://127.0.0.1:<port>`.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Answer `method path` with `response` from now on. A later call for
    /// the same method and path replaces it. Unknown paths get 404.
    pub fn respond(&self, method: &str, path: &str, response: Response) {
        let mut state = self.state.lock().unwrap();
        state
            .routes
            .retain(|r| !(r.method == method && r.path == path));
        state.routes.push(Route {
            method: method.to_owned(),
            path: path.to_owned(),
            response,
        });
    }

    /// Every request received so far, in order, WebSocket upgrades included.
    pub fn requests(&self) -> Vec<Request> {
        self.state.lock().unwrap().requests.clone()
    }

    /// Answer WebSocket upgrades with `response` instead of accepting them
    /// (`None` accepts them again).
    pub fn refuse_websockets(&self, response: Option<Response>) {
        self.state.lock().unwrap().websocket_refusal = response;
    }

    /// The next WebSocket the client opens. Panics after ten seconds.
    pub async fn accept_websocket(&self) -> FakeSocket {
        let mut sockets = self.sockets.lock().await;
        tokio::time::timeout(WAIT, sockets.recv())
            .await
            .expect("the client did not open a WebSocket")
            .expect("server stopped")
    }

    /// Whether the client opened a WebSocket within `wait`.
    pub async fn websocket_within(&self, wait: Duration) -> Option<FakeSocket> {
        let mut sockets = self.sockets.lock().await;
        tokio::time::timeout(wait, sockets.recv())
            .await
            .ok()
            .flatten()
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(
    listener: TcpListener,
    state: Arc<Mutex<State>>,
    sockets: mpsc::UnboundedSender<FakeSocket>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let (state, sockets) = (Arc::clone(&state), sockets.clone());
        tokio::spawn(async move {
            let service =
                service_fn(move |request| handle(Arc::clone(&state), sockets.clone(), request));
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}

async fn handle(
    state: Arc<Mutex<State>>,
    sockets: mpsc::UnboundedSender<FakeSocket>,
    mut request: hyper::Request<Incoming>,
) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
    let is_upgrade = request
        .headers()
        .get("upgrade")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let recorded = Request {
        method: request.method().to_string(),
        path: request.uri().path().to_owned(),
        query: request.uri().query().map(str::to_owned),
        headers: request
            .headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body: Vec::new(),
    };

    if is_upgrade {
        state.lock().unwrap().requests.push(recorded.clone());
        if let Some(refusal) = state.lock().unwrap().websocket_refusal.clone() {
            return Ok(to_hyper(refusal));
        }
        let key = request
            .headers()
            .get("sec-websocket-key")
            .map(|k| derive_accept_key(k.as_bytes()))
            .unwrap_or_default();
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            if let Ok(upgraded) = upgrade.await {
                let stream =
                    WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None)
                        .await;
                let _ = sockets.send(FakeSocket {
                    upgrade: recorded,
                    stream,
                    next_id: 1_000_000,
                });
            }
        });
        let response = hyper::Response::builder()
            .status(101)
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade")
            .header("Sec-WebSocket-Accept", key)
            .body(Full::new(Bytes::new()))
            .expect("response");
        return Ok(response);
    }

    let body = request
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes().to_vec())
        .unwrap_or_default();
    let mut state = state.lock().unwrap();
    let response = state
        .routes
        .iter()
        .find(|r| r.method == recorded.method && r.path == recorded.path)
        .map(|r| r.response.clone())
        .unwrap_or_else(|| Response::status(404));
    state.requests.push(Request { body, ..recorded });
    Ok(to_hyper(response))
}

fn to_hyper(response: Response) -> hyper::Response<Full<Bytes>> {
    let mut builder = hyper::Response::builder().status(response.status);
    for (name, value) in &response.headers {
        builder = builder.header(name, value);
    }
    builder
        .body(Full::new(Bytes::from(response.body)))
        .expect("response")
}

/// The server side of one WebSocket connection.
pub struct FakeSocket {
    upgrade: Request,
    stream: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    next_id: u64,
}

impl FakeSocket {
    /// The HTTP upgrade request that opened this socket.
    pub fn upgrade_request(&self) -> &Request {
        &self.upgrade
    }

    /// Send the client a request, as the server does to deliver a message;
    /// returns its id.
    pub async fn send_request(&mut self, verb: &str, path: &str, body: Vec<u8>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let message = WebSocketMessage {
            r#type: Some(web_socket_message::Type::Request as i32),
            request: Some(WebSocketRequestMessage {
                verb: Some(verb.to_owned()),
                path: Some(path.to_owned()),
                body: Some(body),
                headers: Vec::new(),
                id: Some(id),
            }),
            response: None,
        };
        self.send(message).await;
        id
    }

    /// Answer the client's request `id` with `status` and `body`.
    pub async fn respond(&mut self, id: u64, status: u32, body: Vec<u8>) {
        let message = WebSocketMessage {
            r#type: Some(web_socket_message::Type::Response as i32),
            request: None,
            response: Some(WebSocketResponseMessage {
                id: Some(id),
                status: Some(status),
                message: Some(String::new()),
                headers: Vec::new(),
                body: Some(body),
            }),
        };
        self.send(message).await;
    }

    async fn send(&mut self, message: WebSocketMessage) {
        self.stream
            .send(Message::Binary(message.encode_to_vec()))
            .await
            .expect("send to the client");
    }

    /// The next framed message from the client, or `None` once the client
    /// has closed the socket or `wait` has passed. Keep-alive requests
    /// (`GET /v1/keepalive`) are answered with 200 and skipped, as the
    /// server does.
    pub async fn next_message(&mut self, wait: Duration) -> Option<WebSocketMessage> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let frame = tokio::time::timeout_at(deadline, self.stream.next())
                .await
                .ok()??;
            match frame {
                Ok(Message::Binary(bytes)) => {
                    let message = WebSocketMessage::decode(bytes.as_slice()).expect("framing");
                    if let Some(request) = &message.request
                        && request.path.as_deref() == Some("/v1/keepalive")
                    {
                        let id = request.id.unwrap_or(0);
                        self.respond(id, 200, Vec::new()).await;
                        continue;
                    }
                    return Some(message);
                }
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => continue,
            }
        }
    }

    /// The response the client sent to request `id`, skipping anything else.
    pub async fn response_to(
        &mut self,
        id: u64,
        wait: Duration,
    ) -> Option<WebSocketResponseMessage> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let message = self.next_message(left).await?;
            if let Some(response) = message.response
                && response.id == Some(id)
            {
                return Some(response);
            }
        }
    }

    /// Close the socket with `code`, as the server does (4409: connected
    /// elsewhere).
    pub async fn close(&mut self, code: u16, reason: &str) {
        let _ = self
            .stream
            .close(Some(CloseFrame {
                code: CloseCode::from(code),
                reason: reason.to_owned().into(),
            }))
            .await;
    }

    /// Wait until the client has closed the socket; `false` if it is still
    /// open after `wait`.
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, self.stream.next()).await {
                Err(_) => return false,
                Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => return true,
                Ok(Some(Ok(_))) => continue,
            }
        }
    }
}

/// Wait for `WAIT` at most; for tests that need the default.
pub fn default_wait() -> Duration {
    WAIT
}
