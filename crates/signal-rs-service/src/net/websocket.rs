//! WebSocket client for the Signal message pipe.
//!
//! Signal uses a WebSocket connection for real-time message delivery.
//! The client sends and receives `WebSocketMessage` protobufs over
//! binary WebSocket frames.
//!
//! Endpoints:
//! - Authenticated:   `wss://chat.signal.org/v1/websocket/?login=<uuid.device>&password=<pw>`
//! - Unauthenticated: `wss://chat.signal.org/v1/websocket/`
//! - Provisioning:    `wss://chat.signal.org/v1/websocket/provisioning/`

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use prost::Message;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, trace, warn};

use signal_rs_protos::{
    WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage as ProtoResponse,
    web_socket_message,
};

use crate::config::ServiceConfig;
use crate::credentials::ServiceCredentials;
use crate::error::{Result, ServiceError};

/// Keepalive ping interval.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Timeout for waiting on a correlated response.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for the initial WebSocket connection attempt.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for receiving a pong response to a keepalive ping.
const PONG_TIMEOUT: Duration = Duration::from_secs(10);

/// How long closing may take before the connection is simply dropped.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of reconnection attempts before giving up.
const MAX_RECONNECT_ATTEMPTS: u32 = 10;

/// Base delay for exponential backoff (doubles each attempt).
const RECONNECT_BASE_DELAY: Duration = Duration::from_secs(1);

/// Maximum delay between reconnection attempts (cap for exponential backoff).
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(60);

/// The close code the server sends when another connection with the same
/// credentials replaced this one.
const CONNECTED_ELSEWHERE: u16 = 4409;

type WsSink = SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, WsMessage>;
type WsStream = SplitStream<WebSocketStream<MaybeTlsStream<TcpStream>>>;

/// A response received over the WebSocket.
#[derive(Debug, Clone)]
pub struct WebSocketResponseMessage {
    /// The HTTP-like status code of the response.
    pub status: u32,
    /// The response body (protobuf-encoded or empty).
    pub body: Option<Vec<u8>>,
    /// Headers attached to the response.
    pub headers: Vec<String>,
    /// The request ID this response corresponds to.
    pub request_id: Option<u64>,
}

/// A request received from the server (server-push).
#[derive(Debug)]
pub struct WebSocketIncomingRequest {
    /// The request ID.
    pub id: u64,
    /// The HTTP verb.
    pub verb: String,
    /// The request path.
    pub path: String,
    /// The request body.
    pub body: Option<Vec<u8>>,
    /// Request headers.
    pub headers: Vec<String>,
    /// The acknowledgement the server waits for. Send it once the request
    /// has been handled (for a message: stored).
    pub ack: Acknowledgement,
}

/// The acknowledgement owed for one request from the server.
///
/// [`Acknowledgement::send`] answers the request. Dropping it unanswered
/// sends nothing, so the server delivers the request again later: what a
/// consumer that failed to handle it wants. An acknowledgement for a
/// connection that has since been replaced is not sent either; the server
/// delivers the request again on the new one.
#[derive(Debug)]
#[must_use = "an unacknowledged request is delivered again"]
pub struct Acknowledgement {
    id: u64,
    connection: u64,
    write_tx: mpsc::Sender<Outgoing>,
}

impl Acknowledgement {
    /// Answer the request with `status` (200 when it was handled).
    pub async fn send(self, status: u32) -> Result<()> {
        let msg = WebSocketMessage {
            r#type: Some(web_socket_message::Type::Response as i32),
            request: None,
            response: Some(ProtoResponse {
                id: Some(self.id),
                status: Some(status),
                message: Some("OK".to_string()),
                headers: Vec::new(),
                body: None,
            }),
        };
        self.write_tx
            .send(Outgoing {
                frame: msg.encode_to_vec(),
                connection: Some(self.connection),
            })
            .await
            .map_err(|_| ServiceError::WebSocket("connection closed".into()))
    }
}

/// A frame for the background task to write.
#[derive(Debug)]
struct Outgoing {
    frame: Vec<u8>,
    /// Only on this connection (an acknowledgement); `None` for any.
    connection: Option<u64>,
}

/// The state of a WebSocket connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebSocketState {
    /// The connection is being established.
    Connecting,
    /// The connection is open and ready for messages.
    Connected,
    /// The connection is being gracefully closed.
    Disconnecting,
    /// The connection is closed for good; see [`SignalWebSocket::receive_request`]
    /// for why.
    Disconnected,
}

/// Why a connection ended for good.
#[derive(Debug, Clone, PartialEq, Eq)]
enum End {
    /// We closed it, or its owner was dropped.
    Closed,
    /// The server closed it with 4409: another connection replaced it.
    ConnectedElsewhere,
    /// The server refused the credentials (401 on the upgrade).
    Unauthorized,
    /// The server refused the request (403 on the upgrade).
    Forbidden,
    /// The server refused the upgrade with another client error.
    Rejected(u16),
    /// Reconnecting failed too many times.
    GaveUp(String),
}

impl End {
    fn error(&self) -> ServiceError {
        match self {
            End::Closed => ServiceError::WebSocket("connection closed".into()),
            End::ConnectedElsewhere => ServiceError::ConnectedElsewhere,
            End::Unauthorized => ServiceError::Unauthorized,
            End::Forbidden => ServiceError::Forbidden,
            End::Rejected(code) => ServiceError::Http(*code, "WebSocket upgrade refused".into()),
            End::GaveUp(last) => ServiceError::WebSocket(format!(
                "gave up reconnecting after {MAX_RECONNECT_ATTEMPTS} attempts: {last}"
            )),
        }
    }

    /// How a failed connection attempt ends the socket, if it does: an
    /// error retrying cannot fix.
    fn from_connect_error(error: &ServiceError) -> Option<Self> {
        match error {
            ServiceError::Unauthorized => Some(End::Unauthorized),
            ServiceError::Forbidden => Some(End::Forbidden),
            ServiceError::Http(code, _)
                if (400..500).contains(code) && ![408, 429].contains(code) =>
            {
                Some(End::Rejected(*code))
            }
            _ => None,
        }
    }
}

/// Pending response map: maps request IDs to oneshot senders.
type PendingMap = Arc<StdMutex<HashMap<u64, oneshot::Sender<WebSocketResponseMessage>>>>;

/// Removes a request from the pending map however its wait ends.
struct PendingGuard<'a> {
    pending: &'a PendingMap,
    id: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.pending.lock().unwrap().remove(&self.id);
    }
}

/// A WebSocket connection to the Signal service.
///
/// A background task reads and writes frames, correlates responses with
/// requests, sends keepalives and reconnects with exponential backoff when
/// the connection drops. It stops for good when:
///
/// - [`SignalWebSocket::close`] is called or the value is dropped;
/// - the server closes with 4409 (another connection replaced this one);
/// - the server refuses the upgrade with 401, 403 or another client error;
/// - reconnecting fails too many times.
///
/// Reading never waits for the consumer: requests from the server queue up
/// until [`SignalWebSocket::receive_request`] takes them, so a slow consumer
/// does not stall keepalives.
pub struct SignalWebSocket {
    /// Channel for sending outgoing frames.
    write_tx: mpsc::Sender<Outgoing>,
    /// Pending request/response correlation map.
    pending: PendingMap,
    /// Channel for receiving server-push requests.
    incoming_rx: Mutex<mpsc::UnboundedReceiver<WebSocketIncomingRequest>>,
    /// Atomic counter for generating request IDs.
    next_id: AtomicU64,
    /// The background task.
    task: JoinHandle<()>,
    /// Current connection state, set by the background task.
    state: watch::Receiver<WebSocketState>,
    /// Set to ask the background task to close. Dropping it, with the
    /// socket, asks the same: the task sends a close frame and stops,
    /// whatever it was doing (even waiting to reconnect).
    close: watch::Sender<bool>,
    /// Why the connection ended, once it has.
    end: Arc<StdMutex<Option<End>>>,
}

/// Perform a single WebSocket connection attempt with a timeout.
async fn connect_once(
    request: tokio_tungstenite::tungstenite::http::Request<()>,
    tls: &Arc<rustls::ClientConfig>,
) -> std::result::Result<WebSocketStream<MaybeTlsStream<TcpStream>>, ServiceError> {
    use tokio_tungstenite::tungstenite::Error as WsError;

    let connector = tokio_tungstenite::Connector::Rustls(Arc::clone(tls));
    let result = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(connector)),
    )
    .await;

    match result {
        Ok(Ok((ws_stream, response))) => {
            debug!(status = %response.status(), "WebSocket upgrade response");
            Ok(ws_stream)
        }
        Ok(Err(WsError::Http(response))) => Err(match response.status().as_u16() {
            401 => ServiceError::Unauthorized,
            403 => ServiceError::Forbidden,
            code => ServiceError::Http(code, "WebSocket upgrade refused".into()),
        }),
        Ok(Err(e)) => Err(ServiceError::WebSocket(format!("connection failed: {e}"))),
        Err(_) => Err(ServiceError::Timeout),
    }
}

/// Calculate the backoff delay for a given attempt number.
fn backoff_delay(attempt: u32) -> Duration {
    let delay = RECONNECT_BASE_DELAY.saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX));
    delay.min(RECONNECT_MAX_DELAY)
}

/// Build the upgrade request, with an `Authorization` header when there are
/// credentials. Credentials without a user name or password are an error,
/// not a reason to connect unauthenticated.
fn build_request(
    url: &str,
    credentials: Option<&ServiceCredentials>,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    use base64::Engine as _;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;

    let mut request = url
        .into_client_request()
        .map_err(|e| ServiceError::WebSocket(format!("failed to build request: {e}")))?;
    request.headers_mut().insert(
        "User-Agent",
        HeaderValue::from_static(crate::net::http::USER_AGENT),
    );

    if let Some(creds) = credentials {
        let username = creds
            .username()
            .ok_or(ServiceError::IncompleteCredentials("no account identifier"))?;
        let password = creds
            .password
            .as_ref()
            .ok_or(ServiceError::IncompleteCredentials("no password"))?;
        let auth_value =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        request.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Basic {auth_value}"))
                .map_err(|e| ServiceError::WebSocket(format!("invalid auth header: {e}")))?,
        );
    }

    Ok(request)
}

impl SignalWebSocket {
    /// Connect to the WebSocket at `path` on `config`'s service, trusting
    /// the roots `config` names (see [`ServiceConfig::extra_root_certificates`]).
    ///
    /// If credentials are provided, an `Authorization: Basic` header is included
    /// in the WebSocket upgrade request (this is how Signal-Server authenticates).
    pub async fn connect(
        config: &ServiceConfig,
        path: &str,
        credentials: Option<&ServiceCredentials>,
    ) -> Result<Self> {
        let url = config.ws_url(path);
        let tls = crate::net::tls::client_config(config)?;
        debug!(url = %url, authenticated = credentials.is_some(), "connecting WebSocket");

        let request = build_request(&url, credentials)?;
        let ws_stream = connect_once(request, &tls).await?;
        debug!("WebSocket connected");

        let (write_tx, write_rx) = mpsc::channel::<Outgoing>(64);
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let pending: PendingMap = Arc::new(StdMutex::new(HashMap::new()));
        let (state_tx, state_rx) = watch::channel(WebSocketState::Connected);
        let (close_tx, close_rx) = watch::channel(false);
        let end = Arc::new(StdMutex::new(None));

        let driver = Driver {
            connection: 0,
            acks: write_tx.clone(),
            url,
            credentials: credentials.cloned(),
            tls,
            write_rx,
            incoming_tx,
            pending: Arc::clone(&pending),
            state: state_tx,
            close: close_rx,
            end: Arc::clone(&end),
        };
        let task = tokio::spawn(driver.run(ws_stream));

        Ok(Self {
            write_tx,
            pending,
            incoming_rx: Mutex::new(incoming_rx),
            next_id: AtomicU64::new(1),
            task,
            state: state_rx,
            close: close_tx,
            end,
        })
    }

    /// Return the current connection state.
    pub fn state(&self) -> WebSocketState {
        *self.state.borrow()
    }

    /// The error that describes why the connection ended.
    fn end_error(&self) -> ServiceError {
        self.end
            .lock()
            .unwrap()
            .as_ref()
            .map(End::error)
            .unwrap_or_else(|| ServiceError::WebSocket("connection closed".into()))
    }

    /// Send a request over the WebSocket and wait for the matching response.
    ///
    /// Fails at once if the connection drops before the response arrives.
    pub async fn send_request(
        &self,
        verb: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<WebSocketResponseMessage> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);

        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let _guard = PendingGuard {
            pending: &self.pending,
            id,
        };

        let msg = WebSocketMessage {
            r#type: Some(web_socket_message::Type::Request as i32),
            request: Some(WebSocketRequestMessage {
                verb: Some(verb.to_string()),
                path: Some(path.to_string()),
                body,
                headers: Vec::new(),
                id: Some(id),
            }),
            response: None,
        };
        self.write_tx
            .send(Outgoing {
                frame: msg.encode_to_vec(),
                connection: None,
            })
            .await
            .map_err(|_| self.end_error())?;

        match tokio::time::timeout(REQUEST_TIMEOUT, rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err(match self.state() {
                WebSocketState::Disconnected => self.end_error(),
                _ => ServiceError::WebSocket("connection lost before the response".into()),
            }),
            Err(_) => Err(ServiceError::Timeout),
        }
    }

    /// Receive a server-push request (e.g., provisioning UUID or envelope).
    ///
    /// Requests that arrived before the connection ended are still returned;
    /// after them, the error says why it ended (for example
    /// [`ServiceError::ConnectedElsewhere`] or [`ServiceError::Unauthorized`]).
    pub async fn receive_request(&self) -> Result<WebSocketIncomingRequest> {
        let mut rx = self.incoming_rx.lock().await;
        rx.recv().await.ok_or_else(|| self.end_error())
    }

    /// Close the connection: send a close frame, stop reconnecting, and
    /// wait for the server's close frame (up to five seconds) and for the
    /// background task to finish.
    pub async fn close(&self) -> Result<()> {
        self.close.send_replace(true);
        let mut state = self.state.clone();
        let closed = state.wait_for(|s| *s == WebSocketState::Disconnected);
        // The task gives up on the server after CLOSE_TIMEOUT; this is the
        // backstop.
        let backstop = CLOSE_TIMEOUT + std::time::Duration::from_secs(1);
        if tokio::time::timeout(backstop, closed).await.is_err() {
            self.task.abort();
        }
        Ok(())
    }
}

/// How one connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disconnect {
    /// Asked to close, or the owner is gone.
    Closing,
    /// The server closed with 4409.
    ConnectedElsewhere,
    /// Anything else: an error, a close from the server, a pong timeout.
    Lost,
}

/// The background task: owns the connection and reconnects it.
struct Driver {
    /// Counts connections, so acknowledgements stay on theirs.
    connection: u64,
    /// For the acknowledgements handed out with requests.
    acks: mpsc::Sender<Outgoing>,
    url: String,
    credentials: Option<ServiceCredentials>,
    tls: Arc<rustls::ClientConfig>,
    write_rx: mpsc::Receiver<Outgoing>,
    incoming_tx: mpsc::UnboundedSender<WebSocketIncomingRequest>,
    pending: PendingMap,
    state: watch::Sender<WebSocketState>,
    close: watch::Receiver<bool>,
    end: Arc<StdMutex<Option<End>>>,
}

impl Driver {
    async fn run(mut self, ws: WebSocketStream<MaybeTlsStream<TcpStream>>) {
        let (mut write, mut read) = ws.split();
        loop {
            self.state.send_replace(WebSocketState::Connected);
            let disconnect = self.serve(&mut write, &mut read).await;
            // Whoever waits for a response on this connection fails now.
            self.pending.lock().unwrap().clear();

            match disconnect {
                Disconnect::Closing => {
                    self.state.send_replace(WebSocketState::Disconnecting);
                    // What was queued before the close (an acknowledgement
                    // sent just before dropping the socket) goes out first.
                    let connection = self.connection;
                    let mut queued = Vec::new();
                    while let Ok(outgoing) = self.write_rx.try_recv() {
                        if outgoing.connection.is_none_or(|c| c == connection) {
                            queued.push(WsMessage::Binary(outgoing.frame));
                        }
                    }
                    let goodbye = CloseFrame {
                        code: CloseCode::Normal,
                        reason: "".into(),
                    };
                    queued.push(WsMessage::Close(Some(goodbye)));
                    // The close handshake: after our close frame, read until
                    // the server's. Dropping a connection with unread data
                    // in it resets it, and the reset can discard what the
                    // server has not read yet, such as those frames.
                    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
                        for message in queued {
                            write.send(message).await?;
                        }
                        while let Some(frame) = read.next().await {
                            if let WsMessage::Close(_) = frame? {
                                break;
                            }
                        }
                        Ok::<_, tokio_tungstenite::tungstenite::Error>(())
                    })
                    .await;
                    return self.finish(End::Closed);
                }
                Disconnect::ConnectedElsewhere => {
                    warn!(
                        "another connection with this device's credentials replaced this one \
                         (4409 \"connected elsewhere\"); not reconnecting"
                    );
                    return self.finish(End::ConnectedElsewhere);
                }
                Disconnect::Lost => {
                    let _ = tokio::time::timeout(CLOSE_TIMEOUT, write.close()).await;
                }
            }

            self.state.send_replace(WebSocketState::Connecting);
            match self.reconnect().await {
                Ok(ws) => {
                    info!("WebSocket reconnected");
                    self.connection += 1;
                    (write, read) = ws.split();
                }
                Err(end) => return self.finish(end),
            }
        }
    }

    fn finish(self, end: End) {
        debug!(?end, "WebSocket ended");
        *self.end.lock().unwrap() = Some(end);
        self.state.send_replace(WebSocketState::Disconnected);
        // Dropping `self` drops `incoming_tx`: the consumer gets the queued
        // requests, then the reason.
    }

    /// Resolves when the owner asks to close or is gone.
    async fn closing(close: &mut watch::Receiver<bool>) {
        let _ = close.wait_for(|closing| *closing).await;
    }

    /// Reconnect with exponential backoff, unless asked to close or the
    /// server refuses in a way retrying cannot fix.
    async fn reconnect(
        &mut self,
    ) -> std::result::Result<WebSocketStream<MaybeTlsStream<TcpStream>>, End> {
        let request = build_request(&self.url, self.credentials.as_ref())
            .map_err(|e| End::GaveUp(e.to_string()))?;
        let mut last_error = String::new();
        for attempt in 0..MAX_RECONNECT_ATTEMPTS {
            if attempt > 0 {
                let delay = backoff_delay(attempt);
                info!(
                    attempt = attempt + 1,
                    delay_ms = delay.as_millis() as u64,
                    "reconnecting WebSocket"
                );
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = Self::closing(&mut self.close) => return Err(End::Closed),
                }
            }
            tokio::select! {
                result = connect_once(request.clone(), &self.tls) => match result {
                    Ok(ws) => return Ok(ws),
                    Err(error) => {
                        if let Some(end) = End::from_connect_error(&error) {
                            warn!(%error, "reconnecting refused; not retrying");
                            return Err(end);
                        }
                        warn!(attempt = attempt + 1, %error, "reconnection attempt failed");
                        last_error = error.to_string();
                    }
                },
                _ = Self::closing(&mut self.close) => return Err(End::Closed),
            }
        }
        Err(End::GaveUp(last_error))
    }

    /// Run one connection until it ends.
    async fn serve(&mut self, write: &mut WsSink, read: &mut WsStream) -> Disconnect {
        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut pong_deadline: Option<tokio::time::Instant> = None;

        loop {
            let pong_sleep = tokio::time::sleep_until(
                pong_deadline.unwrap_or_else(|| tokio::time::Instant::now() + KEEPALIVE_INTERVAL),
            );
            tokio::pin!(pong_sleep);

            tokio::select! {
                frame = read.next() => match frame {
                    Some(Ok(WsMessage::Binary(data))) => {
                        trace!(len = data.len(), "WS received binary frame");
                        self.handle_frame(&data);
                    }
                    Some(Ok(WsMessage::Ping(data))) => {
                        if let Err(e) = write.send(WsMessage::Pong(data)).await {
                            warn!("failed to send pong: {e}");
                            return Disconnect::Lost;
                        }
                    }
                    Some(Ok(WsMessage::Pong(_))) => {
                        trace!("received pong");
                        pong_deadline = None;
                    }
                    Some(Ok(WsMessage::Close(frame))) => {
                        debug!(?frame, "WebSocket closed by server");
                        let elsewhere = frame
                            .as_ref()
                            .is_some_and(|f| u16::from(f.code) == CONNECTED_ELSEWHERE);
                        return if elsewhere {
                            Disconnect::ConnectedElsewhere
                        } else {
                            Disconnect::Lost
                        };
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        warn!("WebSocket read error: {e}");
                        return Disconnect::Lost;
                    }
                    None => {
                        debug!("WebSocket stream ended");
                        return Disconnect::Lost;
                    }
                },

                outgoing = self.write_rx.recv() => match outgoing {
                    Some(Outgoing { connection: Some(c), .. }) if c != self.connection => {
                        debug!("acknowledgement for a replaced connection not sent");
                    }
                    Some(Outgoing { frame, .. }) => {
                        if let Err(e) = write.send(WsMessage::Binary(frame)).await {
                            warn!("WebSocket write error: {e}");
                            return Disconnect::Lost;
                        }
                    }
                    // Not while the task holds a sender itself.
                    None => return Disconnect::Closing,
                },

                _ = keepalive.tick() => {
                    trace!("sending keepalive ping");
                    if let Err(e) = write.send(WsMessage::Ping(Vec::new())).await {
                        warn!("keepalive ping failed: {e}");
                        return Disconnect::Lost;
                    }
                    pong_deadline.get_or_insert_with(|| tokio::time::Instant::now() + PONG_TIMEOUT);
                }

                _ = &mut pong_sleep, if pong_deadline.is_some() => {
                    warn!("no pong within {}s, reconnecting", PONG_TIMEOUT.as_secs());
                    return Disconnect::Lost;
                }

                _ = Self::closing(&mut self.close) => return Disconnect::Closing,
            }
        }
    }

    /// Handle a binary frame: route a response to its waiter, queue a
    /// request for the consumer. Never waits.
    fn handle_frame(&self, data: &[u8]) {
        let ws_msg = match WebSocketMessage::decode(data) {
            Ok(msg) => msg,
            Err(e) => {
                warn!("failed to decode WebSocketMessage: {e}");
                return;
            }
        };

        match ws_msg
            .r#type
            .and_then(|t| web_socket_message::Type::try_from(t).ok())
        {
            Some(web_socket_message::Type::Response) => {
                if let Some(response) = ws_msg.response {
                    let id = response.id.unwrap_or(0);
                    let waiter = self.pending.lock().unwrap().remove(&id);
                    match waiter {
                        Some(tx) => {
                            let _ = tx.send(WebSocketResponseMessage {
                                status: response.status.unwrap_or(0),
                                body: response.body,
                                headers: response.headers,
                                request_id: Some(id),
                            });
                        }
                        None => debug!(id, "response for an unknown or abandoned request"),
                    }
                }
            }
            Some(web_socket_message::Type::Request) => {
                if let Some(request) = ws_msg.request {
                    debug!(
                        verb = request.verb.as_deref().unwrap_or("?"),
                        path = request.path.as_deref().unwrap_or("?"),
                        body_len = request.body.as_ref().map(|b| b.len()).unwrap_or(0),
                        "WS incoming server-push request"
                    );
                    let id = request.id.unwrap_or(0);
                    let incoming = WebSocketIncomingRequest {
                        id,
                        verb: request.verb.unwrap_or_default(),
                        path: request.path.unwrap_or_default(),
                        body: request.body,
                        headers: request.headers,
                        ack: Acknowledgement {
                            id,
                            connection: self.connection,
                            write_tx: self.acks.clone(),
                        },
                    };
                    // Fails only once the owner is gone.
                    let _ = self.incoming_tx.send(incoming);
                }
            }
            _ => debug!("received unknown WebSocket message type"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use signal_rs_fake_server::FakeServer;

    #[tokio::test]
    async fn an_abandoned_request_leaves_nothing_pending() {
        let server = FakeServer::start().await;
        let config = ServiceConfig {
            service_url: server.url().to_owned(),
            ..ServiceConfig::production()
        };
        let client = SignalWebSocket::connect(&config, "/v1/websocket/", None)
            .await
            .unwrap();
        let _socket = server.accept_websocket().await;

        // The caller gives up before the response (the server never answers).
        let gave_up = tokio::time::timeout(
            Duration::from_millis(200),
            client.send_request("GET", "/v1/never", None),
        )
        .await;
        assert!(gave_up.is_err());
        assert!(client.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn refusals_retrying_cannot_fix_end_the_socket() {
        assert_eq!(
            End::from_connect_error(&ServiceError::Unauthorized),
            Some(End::Unauthorized)
        );
        assert_eq!(
            End::from_connect_error(&ServiceError::Http(499, String::new())),
            Some(End::Rejected(499))
        );
        for transient in [
            ServiceError::Http(429, String::new()),
            ServiceError::Http(503, String::new()),
            ServiceError::Timeout,
            ServiceError::WebSocket("connection failed".into()),
        ] {
            assert_eq!(End::from_connect_error(&transient), None, "{transient:?}");
        }
    }
}
