//! Concrete bounded blocking HTTP/TLS transport for the TR-064 engine.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    sync::{
        Arc, Once,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use rustls::{
    ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use symfritz_core::pins::{PinStore, calculate_spki_pin};
use url::Url;

use crate::safeurl::{SafeUrlError, redact_raw_url, redact_url, validate_request_url};
use crate::{Method, Request, Response, Transport, TransportError};

/// Default maximum response size for a concrete transport.
pub const DEFAULT_RESPONSE_LIMIT: usize = 8 << 20;

/// The longest wait for an address while another one is left to try.
const ADDRESS_PATIENCE: Duration = Duration::from_secs(2);

/// The box announces that it keeps an idle connection for 60 seconds and
/// serves 300 requests on it. Staying far below both means that it never hangs
/// up while a request is on its way.
const MAX_IDLE: Duration = Duration::from_secs(5);
const MAX_REQUESTS_PER_CONNECTION: u32 = 100;

/// Error text for a request refused at the cancellation boundary.
const CANCELLED_REQUEST: &str = "request cancelled";

/// Optional diagnostic sink used for the single fallback warning.
pub type WarningSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Cooperative cancellation probe consulted before dispatch and after a response.
///
/// The CLI installs one probe backed by the shared flag its
/// SIGINT/SIGTERM/SIGHUP handler sets, so TR-064 and web/AHA requests made
/// after cancellation — including the authenticated retry that follows a
/// pending Digest challenge — are refused at this boundary instead of being
/// sent.
pub type CancellationCheck = Arc<dyn Fn() -> bool + Send + Sync>;

/// Configuration for [`BlockingHttpTransport`].
#[derive(Clone)]
pub struct HttpTransportConfig {
    pub origin: Url,
    pub pin_store: PinStore,
    pub insecure_tls: bool,
    pub allow_http_fallback: bool,
    pub timeout: Duration,
    pub warning_sink: Option<WarningSink>,
}

impl HttpTransportConfig {
    #[must_use]
    pub fn new(origin: Url, pin_store: PinStore) -> Self {
        Self {
            origin,
            pin_store,
            insecure_tls: false,
            allow_http_fallback: false,
            timeout: Duration::from_secs(15),
            warning_sink: None,
        }
    }

    #[must_use]
    pub fn with_warning_sink(mut self, sink: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        self.warning_sink = Some(sink);
        self
    }
}

impl fmt::Debug for HttpTransportConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpTransportConfig")
            .field("origin", &redact_url(&self.origin))
            .field("pin_store", &self.pin_store.path())
            .field("insecure_tls", &self.insecure_tls)
            .field("allow_http_fallback", &self.allow_http_fallback)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Errors produced before the protocol engine sees a response.
#[derive(Debug)]
pub enum HttpTransportError {
    InvalidOrigin(SafeUrlError),
    /// The configured host name has no address.
    UnknownHost(String),
    InvalidRequestUrl {
        url: String,
        source: SafeUrlError,
    },
    EndpointUnavailable {
        url: String,
        message: String,
    },
    Request {
        url: String,
        message: String,
    },
}

impl fmt::Display for HttpTransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOrigin(error) => write!(formatter, "invalid configured origin: {error}"),
            Self::UnknownHost(message) => {
                write!(formatter, "could not resolve configured origin: {message}")
            }
            Self::InvalidRequestUrl { url, source } => {
                write!(formatter, "unsafe request URL {url}: {source}")
            }
            Self::EndpointUnavailable { url, message } | Self::Request { url, message } => {
                write!(formatter, "request to {url} failed: {message}")
            }
        }
    }
}

impl std::error::Error for HttpTransportError {}

/// A synchronous HTTP/1 transport with strict origin checks, TOFU and fallback.
pub struct BlockingHttpTransport {
    origin: Url,
    resolved_ips: Vec<IpAddr>,
    timeout: Duration,
    tls_config: Arc<rustls::ClientConfig>,
    pin_store: PinStore,
    pin_key: String,
    insecure_tls: bool,
    allow_http_fallback: bool,
    tls_enabled: AtomicBool,
    fallback_warned: Once,
    warning_sink: Option<WarningSink>,
    cancellation: Option<CancellationCheck>,
    idle: Option<IdleConnection>,
}

impl fmt::Debug for BlockingHttpTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlockingHttpTransport")
            .field("origin", &redact_url(&self.origin))
            .field("insecure_tls", &self.insecure_tls)
            .field("allow_http_fallback", &self.allow_http_fallback)
            .field("tls_enabled", &self.tls_enabled.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// The rustls crypto provider used for every FRITZ!Box TLS connection.
///
/// ponytail: rustls 0.23.48 deprecates the *ring* provider because it lacks
/// post-quantum key exchange. FRITZ!Box LAN TLS is pinned (TOFU) and offers no
/// post-quantum groups, so *ring* stays to avoid the aws-lc-rs C build. Upgrade
/// path: enable rustls' `aws_lc_rs` feature and return
/// `crypto::aws_lc_rs::default_provider()` here; all callers use this function.
#[must_use]
#[allow(deprecated)]
pub fn crypto_provider() -> crypto::CryptoProvider {
    crypto::ring::default_provider()
}

impl BlockingHttpTransport {
    /// Builds a transport. HTTPS always uses either TOFU or explicit insecure mode.
    pub fn new(config: HttpTransportConfig) -> Result<Self, HttpTransportError> {
        validate_origin(&config.origin)?;
        let (_resolved_host, resolved_addresses) = resolve_local_origin(&config.origin)?;
        let resolved_ips = resolved_addresses
            .iter()
            .map(SocketAddr::ip)
            .collect::<Vec<_>>();
        let pin_key = pin_key(&config.origin);
        let provider = Arc::new(crypto_provider());
        let verifier: Arc<dyn ServerCertVerifier> = if config.insecure_tls {
            Arc::new(InsecureVerifier {
                provider: provider.clone(),
            })
        } else {
            Arc::new(TofuVerifier {
                provider: provider.clone(),
                pin_store: config.pin_store.clone(),
                pin_key: pin_key.clone(),
            })
        };
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|error| {
                request_error(&config.origin, format!("TLS configuration failed: {error}"))
            })?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(Self {
            origin: config.origin.clone(),
            resolved_ips,
            timeout: config.timeout,
            tls_config: Arc::new(tls_config),
            pin_store: config.pin_store,
            pin_key,
            insecure_tls: config.insecure_tls,
            allow_http_fallback: config.allow_http_fallback,
            tls_enabled: AtomicBool::new(config.origin.scheme() == "https"),
            fallback_warned: Once::new(),
            warning_sink: config.warning_sink,
            cancellation: None,
            idle: None,
        })
    }

    #[must_use]
    pub fn tls_enabled(&self) -> bool {
        self.tls_enabled.load(Ordering::Acquire)
    }

    /// Install the shared cancellation probe checked at request boundaries.
    ///
    /// Cancellation is observed at request boundaries only: a request
    /// already in flight is never torn down mid-read and stays bounded by
    /// [`HttpTransportConfig::timeout`] (box `timeout_seconds`, default 15 s).
    pub fn set_cancellation(&mut self, cancelled: CancellationCheck) {
        self.cancellation = Some(cancelled);
    }

    fn cancelled(&self) -> bool {
        self.cancellation
            .as_ref()
            .is_some_and(|cancelled| cancelled())
    }

    fn warn_once(&self) {
        self.fallback_warned.call_once(|| {
            let warning = format!(
                "warning: TLS endpoint on {} did not answer, falling back to HTTP because [box].allow_http_fallback is enabled",
                self.origin.host_str().unwrap_or("router")
            );
            if let Some(sink) = &self.warning_sink {
                sink(&warning);
            } else {
                eprintln!("{warning}");
            }
        });
    }

    fn execute(&mut self, request: &Request, url: &Url) -> Result<Response, HttpTransportError> {
        let deadline = Instant::now() + self.timeout;
        let idle = self.idle.take().filter(|idle| idle.can_serve(url));
        let (mut connection, served) = match idle {
            Some(idle) => (idle.connection, idle.served),
            None => (BufReader::new(self.open(url, deadline)?), 0),
        };
        connection.get_mut().socket_mut().deadline = deadline;
        let (response, reusable) = exchange(&mut connection, request, url, deadline)?;
        if reusable {
            self.idle = Some(IdleConnection {
                connection,
                served: served + 1,
                since: Instant::now(),
            });
        }
        Ok(response)
    }

    /// Opens a connection and, for HTTPS, checks the certificate pin.
    fn open(&mut self, url: &Url, deadline: Instant) -> Result<Connection, HttpTransportError> {
        let stream = self.connect(url, deadline)?;
        if url.scheme() != "https" {
            return Ok(Connection::Plain(stream));
        }
        let server_name = server_name(url).map_err(|message| request_error(url, message))?;
        let connection = ClientConnection::new(self.tls_config.clone(), server_name)
            .map_err(|error| request_error(url, format!("TLS handshake failed: {error}")))?;
        let mut tls = StreamOwned::new(connection, stream);
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|error| classify_io_error(error, url, "completing TLS handshake"))?;
        if !self.insecure_tls {
            let certificate = tls
                .conn
                .peer_certificates()
                .and_then(|certificates| certificates.first())
                .ok_or_else(|| request_error(url, "TLS peer certificate is unavailable"))?;
            self.record_peer_pin(url, certificate)?;
        }
        Ok(Connection::Tls(Box::new(tls)))
    }

    fn connect(
        &mut self,
        url: &Url,
        deadline: Instant,
    ) -> Result<DeadlineStream, HttpTransportError> {
        let port = url
            .port_or_known_default()
            .ok_or_else(|| request_error(url, "request URL has no port"))?;
        let mut last_error = None;
        for index in 0..self.resolved_ips.len() {
            let mut patience = remaining(deadline);
            if index + 1 < self.resolved_ips.len() {
                // An address that does not answer must leave time for the next.
                patience = (patience / 2).min(ADDRESS_PATIENCE);
            }
            let address = SocketAddr::new(self.resolved_ips[index], port);
            match TcpStream::connect_timeout(&address, patience) {
                Ok(stream) => {
                    // Later connections start with the address that answered.
                    self.resolved_ips.swap(0, index);
                    return Ok(DeadlineStream { stream, deadline });
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(classify_io_error(
            last_error.unwrap_or_else(|| io::Error::other("no resolved addresses")),
            url,
            "connecting",
        ))
    }

    fn record_peer_pin(
        &self,
        url: &Url,
        certificate: &CertificateDer<'_>,
    ) -> Result<(), HttpTransportError> {
        let pin = calculate_spki_pin(certificate.as_ref())
            .map_err(|error| request_error(url, format!("invalid server certificate: {error}")))?;
        match self.pin_store.get(&self.pin_key) {
            Some(expected) if expected != pin => Err(request_error(
                url,
                format!("certificate pin mismatch for {}", self.pin_key),
            )),
            Some(_) => Ok(()),
            None => self
                .pin_store
                .set(self.pin_key.clone(), pin)
                .map_err(|error| {
                    request_error(url, format!("failed to record certificate pin: {error}"))
                }),
        }
    }
}

impl Transport for BlockingHttpTransport {
    fn send(&mut self, request: Request) -> Result<Response, TransportError> {
        // Cooperative cancellation boundary: nothing dispatched after the
        // signal — in particular no authenticated retry after a Digest
        // challenge that was pending when cancellation was requested.
        if self.cancelled() {
            return Err(TransportError(CANCELLED_REQUEST.to_owned()));
        }
        let requested = Url::parse(&request.url).map_err(|error| {
            TransportError(
                HttpTransportError::Request {
                    url: redact_raw_url(&request.url),
                    message: error.to_string(),
                }
                .to_string(),
            )
        })?;
        validate_request_url(&self.origin, &requested).map_err(|source| {
            TransportError(
                HttpTransportError::InvalidRequestUrl {
                    url: redact_url(&requested),
                    source,
                }
                .to_string(),
            )
        })?;
        let tls_attempt = self.tls_enabled() && requested.scheme() == "https";
        let target = if tls_attempt || !self.allow_http_fallback {
            requested.clone()
        } else if requested.scheme() == "https" {
            fallback_url(&requested).map_err(|error| TransportError(error.to_string()))?
        } else {
            requested.clone()
        };
        let result = match self.execute(&request, &target) {
            Ok(response) => Ok(response),
            Err(error)
                if tls_attempt && is_endpoint_unreachable(&error) && self.allow_http_fallback =>
            {
                // The HTTP fallback is another dispatch: honor cancellation
                // here too instead of retrying after the signal.
                if self.cancelled() {
                    return Err(TransportError(CANCELLED_REQUEST.to_owned()));
                }
                let fallback =
                    fallback_url(&requested).map_err(|error| TransportError(error.to_string()))?;
                self.warn_once();
                self.tls_enabled.store(false, Ordering::Release);
                self.execute(&request, &fallback)
                    .map_err(|error| TransportError(error.to_string()))
            }
            Err(error) if tls_attempt && is_endpoint_unreachable(&error) => {
                Err(TransportError(format!(
                    "{error}; refusing unencrypted HTTP fallback; set [box].allow_http_fallback = true to opt in, or set [box].use_tls = false to use HTTP directly"
                )))
            }
            Err(error) => Err(TransportError(error.to_string())),
        };
        // A signal received while reading a successful response must not
        // turn into a success payload from any ordinary CLI handler.
        if self.cancelled() {
            return Err(TransportError(CANCELLED_REQUEST.to_owned()));
        }
        result
    }
}

/// Gives every socket operation only the time left until the deadline, so a
/// peer that trickles single bytes cannot stretch a request beyond its budget.
struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn time_left(&self) -> io::Result<Option<Duration>> {
        let left = remaining(self.deadline);
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "request timeout"));
        }
        Ok(Some(left))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.time_left()?)?;
        self.stream.read(buffer).map_err(expired)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.time_left()?)?;
        self.stream.write(buffer).map_err(expired)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// An expired socket timeout reads "would block", which rustls takes for a
/// handshake that may continue later.
fn expired(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
        _ => error,
    }
}

/// A connection to the router.
enum Connection {
    Plain(DeadlineStream),
    Tls(Box<StreamOwned<ClientConnection, DeadlineStream>>),
}

impl Connection {
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Plain(stream) => &stream.stream,
            Self::Tls(stream) => &stream.sock.stream,
        }
    }

    fn socket_mut(&mut self) -> &mut DeadlineStream {
        match self {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => &mut stream.sock,
        }
    }
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buffer),
            Self::Tls(stream) => stream.read(buffer),
        }
    }
}

impl Write for Connection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buffer),
            Self::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

/// A connection that the box offered to keep open after its last response.
struct IdleConnection {
    connection: BufReader<Connection>,
    served: u32,
    since: Instant,
}

impl IdleConnection {
    /// Reports whether the next request can use this connection: it must have
    /// the right encryption, and the box must neither have closed it nor sent
    /// anything since the last response.
    fn can_serve(&self, url: &Url) -> bool {
        let connection = self.connection.get_ref();
        let socket = connection.socket();
        matches!(connection, Connection::Tls(_)) == (url.scheme() == "https")
            && self.served < MAX_REQUESTS_PER_CONNECTION
            && self.since.elapsed() < MAX_IDLE
            && socket.set_nonblocking(true).is_ok()
            && matches!(socket.peek(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            && socket.set_nonblocking(false).is_ok()
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn server_name(url: &Url) -> Result<ServerName<'static>, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "request URL has no host".to_owned())?
        .trim_matches(['[', ']']);
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        Ok(ServerName::IpAddress(address.into()))
    } else {
        ServerName::try_from(host.to_owned())
            .map_err(|error| format!("invalid TLS server name: {error}"))
    }
}

fn request_error(url: &Url, message: impl Into<String>) -> HttpTransportError {
    HttpTransportError::Request {
        url: redact_url(url),
        message: message.into(),
    }
}

fn classify_io_error(error: io::Error, url: &Url, phase: &str) -> HttpTransportError {
    // An expired socket timeout otherwise reads "Resource temporarily
    // unavailable".
    let message = match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => format!("{phase}: timed out"),
        _ => format!("{phase}: {error}"),
    };
    let url = redact_url(url);
    if phase == "connecting" && endpoint_unreachable_message(&message) {
        HttpTransportError::EndpointUnavailable { url, message }
    } else {
        HttpTransportError::Request { url, message }
    }
}

/// Sends one request and reads its bounded response. Also reports whether the
/// connection can carry another request: the box must offer that, and nothing
/// of this response may be left unread.
fn exchange<S: Read + Write>(
    connection: &mut BufReader<S>,
    request: &Request,
    url: &Url,
    deadline: Instant,
) -> Result<(Response, bool), HttpTransportError> {
    write_request(connection.get_mut(), request, url)
        .map_err(|error| classify_io_error(error, url, "writing request"))?;
    let (status, headers) = loop {
        let head = read_response_headers(connection, url, deadline)?;
        match head.0 {
            101 => return Err(request_error(url, "unexpected switch to another protocol")),
            // An interim response only announces the final one.
            100..200 => {}
            _ => break head,
        }
    };
    let limit = request.response_limit.min(DEFAULT_RESPONSE_LIMIT);
    let body = read_response_body(connection, status, &headers, limit, url, deadline)?;
    let reusable = has_connection_option(&headers, "keep-alive")
        && headers
            .get("content-length")
            .is_some_and(|length| length.parse() == Ok(body.len()))
        && connection.buffer().is_empty();
    let response = Response {
        status,
        headers,
        body,
    };
    Ok((response, reusable))
}

fn has_connection_option(headers: &BTreeMap<String, String>, option: &str) -> bool {
    headers.get("connection").is_some_and(|value| {
        value
            .split(',')
            .any(|item| item.trim().eq_ignore_ascii_case(option))
    })
}

fn write_request<S: Write>(stream: &mut S, request: &Request, url: &Url) -> io::Result<()> {
    let method = match request.method {
        Method::Get => "GET",
        Method::Post => "POST",
    };
    let host = url
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "request URL has no host"))?;
    let host_header = match url.port_or_known_default() {
        Some(80 | 443) => host.to_owned(),
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let mut wire = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nAccept-Encoding: identity\r\n",
        request_target(url)
    );
    for (name, value) in &request.headers {
        if !valid_header_name(name) || !valid_header_value(value) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request header name or value is invalid",
            ));
        }
        if is_reserved_request_header(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request attempts to override transport-owned framing headers",
            ));
        }
        wire.push_str(name);
        wire.push_str(": ");
        wire.push_str(value);
        wire.push_str("\r\n");
    }
    if !request.body.is_empty() {
        wire.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
    }
    wire.push_str("\r\n");
    // One write: on a connection that stays open, the system holds back a
    // second small packet until the box has confirmed the first.
    let mut wire = wire.into_bytes();
    wire.extend_from_slice(&request.body);
    stream.write_all(&wire)?;
    stream.flush()
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7f))
}

fn is_reserved_request_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "accept-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-connection"
    )
}

fn request_target(url: &Url) -> String {
    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    }
}

fn read_retry_interrupted<S: Read>(
    stream: &mut S,
    buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<usize> {
    loop {
        match stream.read(buffer) {
            // A Unix signal may interrupt the socket before the handler
            // thread records cancellation. Keep reading until the deadline;
            // the transport checks cancellation after the response.
            Err(error)
                if error.kind() == io::ErrorKind::Interrupted && Instant::now() < deadline =>
            {
                continue;
            }
            result => return result,
        }
    }
}

fn read_response_headers<S: Read>(
    stream: &mut S,
    url: &Url,
    deadline: Instant,
) -> Result<(u16, BTreeMap<String, String>), HttpTransportError> {
    let mut bytes = Vec::with_capacity(4096);
    let mut one = [0_u8; 1];
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() >= 64 * 1024 {
            return Err(request_error(url, "response headers exceed 64 KiB"));
        }
        let count = read_retry_interrupted(stream, &mut one, deadline)
            .map_err(|error| classify_io_error(error, url, "reading response headers"))?;
        if count == 0 {
            return Err(request_error(
                url,
                "unexpected EOF while reading response headers",
            ));
        }
        bytes.push(one[0]);
        if Instant::now() >= deadline {
            return Err(request_error(url, "response header timeout"));
        }
    }
    let text = std::str::from_utf8(&bytes[..bytes.len() - 4])
        .map_err(|error| request_error(url, format!("response headers are not UTF-8: {error}")))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| request_error(url, "response is missing a status line"))?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or_default();
    let status = status_parts
        .next()
        .ok_or_else(|| request_error(url, "response status line is malformed"))?
        .parse::<u16>()
        .map_err(|error| request_error(url, format!("response status is malformed: {error}")))?;
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(request_error(
            url,
            format!("unsupported HTTP response version {version:?}"),
        ));
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| request_error(url, "response header is malformed"))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if !valid_header_name(&name) || !valid_header_value(value) {
            return Err(request_error(
                url,
                "response header name or value is invalid",
            ));
        }
        if let Some(existing) = headers.get_mut(&name) {
            if matches!(name.as_str(), "content-length" | "transfer-encoding") {
                return Err(request_error(
                    url,
                    format!("response contains duplicate {name} header"),
                ));
            }
            existing.push_str(", ");
            existing.push_str(value);
        } else {
            headers.insert(name, value.to_owned());
        }
    }
    Ok((status, headers))
}

fn read_response_body<S: Read>(
    stream: &mut S,
    status: u16,
    headers: &BTreeMap<String, String>,
    limit: usize,
    url: &Url,
    deadline: Instant,
) -> Result<Vec<u8>, HttpTransportError> {
    if status == 204 || status == 304 {
        return Ok(Vec::new());
    }
    let content_length = headers.get("content-length");
    let transfer_encoding = headers.get("transfer-encoding");
    if content_length.is_some() && transfer_encoding.is_some() {
        return Err(request_error(
            url,
            "response has both Content-Length and Transfer-Encoding",
        ));
    }
    if transfer_encoding.is_some_and(|value| !value.eq_ignore_ascii_case("chunked")) {
        return Err(request_error(url, "unsupported response transfer encoding"));
    }
    if let Some(length) = content_length {
        let length = length.parse::<usize>().map_err(|error| {
            request_error(
                url,
                format!("response Content-Length is malformed: {error}"),
            )
        })?;
        let mut body = vec![0_u8; length.min(limit)];
        read_exact_deadline(stream, &mut body, url, deadline)?;
        return Ok(body);
    }
    if transfer_encoding.is_some() {
        return read_chunked_body(stream, limit, url, deadline);
    }
    if !has_connection_option(headers, "close") {
        return Err(request_error(
            url,
            "response body has no framing or connection close",
        ));
    }
    let mut body = Vec::with_capacity(limit);
    let mut buffer = [0_u8; 8192];
    while body.len() < limit {
        let wanted = (limit - body.len()).min(buffer.len());
        match read_retry_interrupted(stream, &mut buffer[..wanted], deadline) {
            Ok(0) => break,
            Ok(count) => body.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(classify_io_error(error, url, "reading response body")),
        }
        if Instant::now() >= deadline {
            return Err(request_error(url, "response body timeout"));
        }
    }
    Ok(body)
}

fn read_chunked_body<S: Read>(
    stream: &mut S,
    limit: usize,
    url: &Url,
    deadline: Instant,
) -> Result<Vec<u8>, HttpTransportError> {
    let mut body = Vec::with_capacity(limit);
    loop {
        let line = read_line(stream, url, deadline)?;
        let size = line
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .strip_prefix("0x")
            .unwrap_or_else(|| line.split(';').next().unwrap_or_default().trim());
        let size = usize::from_str_radix(size, 16)
            .map_err(|error| request_error(url, format!("chunk size is malformed: {error}")))?;
        if size == 0 {
            loop {
                if read_line(stream, url, deadline)?.is_empty() {
                    return Ok(body);
                }
            }
        }
        let keep = size.min(limit.saturating_sub(body.len()));
        let mut chunk = vec![0_u8; keep];
        read_exact_deadline(stream, &mut chunk, url, deadline)?;
        body.extend_from_slice(&chunk);
        if keep < size || body.len() == limit {
            return Ok(body);
        }
        let terminator = read_line(stream, url, deadline)?;
        if !terminator.is_empty() {
            return Err(request_error(url, "chunk terminator is malformed"));
        }
    }
}

fn read_line<S: Read>(
    stream: &mut S,
    url: &Url,
    deadline: Instant,
) -> Result<String, HttpTransportError> {
    let mut bytes = Vec::new();
    let mut one = [0_u8; 1];
    loop {
        read_exact_deadline(stream, &mut one, url, deadline)?;
        if one[0] == b'\n' {
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            return String::from_utf8(bytes).map_err(|error| {
                request_error(url, format!("response line is not UTF-8: {error}"))
            });
        }
        bytes.push(one[0]);
        if bytes.len() > 64 * 1024 {
            return Err(request_error(url, "response line exceeds 64 KiB"));
        }
    }
}

fn read_exact_deadline<S: Read>(
    stream: &mut S,
    buffer: &mut [u8],
    url: &Url,
    deadline: Instant,
) -> Result<(), HttpTransportError> {
    let mut offset = 0;
    while offset < buffer.len() {
        match read_retry_interrupted(stream, &mut buffer[offset..], deadline) {
            Ok(0) => {
                return Err(request_error(
                    url,
                    "unexpected EOF while reading response body",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(request_error(
                    url,
                    "unexpected EOF while reading response body",
                ));
            }
            Err(error) => return Err(classify_io_error(error, url, "reading response body")),
        }
        if Instant::now() >= deadline {
            return Err(request_error(url, "response body timeout"));
        }
    }
    Ok(())
}

fn validate_origin(origin: &Url) -> Result<(), HttpTransportError> {
    if origin.host_str().is_none() {
        return Err(HttpTransportError::InvalidOrigin(SafeUrlError::Invalid(
            "origin has no host".to_owned(),
        )));
    }
    if origin.username() != "" || origin.password().is_some() {
        return Err(HttpTransportError::InvalidOrigin(
            SafeUrlError::CredentialsNotAllowed,
        ));
    }
    if origin.path() != "/" || origin.query().is_some() || origin.fragment().is_some() {
        return Err(HttpTransportError::InvalidOrigin(SafeUrlError::Invalid(
            "origin must not contain a path, query, or fragment".to_owned(),
        )));
    }
    if !matches!(origin.scheme(), "http" | "https") {
        return Err(HttpTransportError::InvalidOrigin(
            SafeUrlError::UnsupportedScheme(origin.scheme().to_owned()),
        ));
    }
    Ok(())
}

fn resolve_local_origin(origin: &Url) -> Result<(String, Vec<SocketAddr>), HttpTransportError> {
    let host = origin.host_str().ok_or_else(|| {
        HttpTransportError::InvalidOrigin(SafeUrlError::Invalid("origin has no host".to_owned()))
    })?;
    let port = origin.port_or_known_default().ok_or_else(|| {
        HttpTransportError::InvalidOrigin(SafeUrlError::Invalid("origin has no port".to_owned()))
    })?;
    let addresses = origin
        .socket_addrs(|| Some(port))
        .map_err(|error| HttpTransportError::UnknownHost(error.to_string()))?;
    if addresses.is_empty() {
        return Err(HttpTransportError::InvalidOrigin(SafeUrlError::Invalid(
            "configured origin resolved to no addresses".to_owned(),
        )));
    }
    if addresses
        .iter()
        .any(|address| !is_local_address(address.ip()))
    {
        return Err(HttpTransportError::InvalidOrigin(SafeUrlError::Invalid(
            "configured origin resolves outside private/local address space".to_owned(),
        )));
    }
    Ok((host.to_owned(), addresses))
}

fn is_local_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_private() || address.is_loopback() || address.is_link_local()
        }
        IpAddr::V6(address) => address.to_ipv4_mapped().map_or_else(
            || {
                address.is_unique_local()
                    || address.is_loopback()
                    || address.is_unicast_link_local()
            },
            |address| address.is_private() || address.is_loopback() || address.is_link_local(),
        ),
    }
}

fn pin_key(origin: &Url) -> String {
    origin.host_str().unwrap_or_default().to_owned()
}

fn fallback_url(url: &Url) -> Result<Url, HttpTransportError> {
    let port = url.port_or_known_default();
    let fallback_port = match port {
        Some(49443) => 49000,
        Some(443) => 80,
        _ => {
            return Err(HttpTransportError::InvalidRequestUrl {
                url: redact_url(url),
                source: SafeUrlError::Invalid("no supported HTTPS fallback port".to_owned()),
            });
        }
    };
    let mut fallback = url.clone();
    fallback
        .set_scheme("http")
        .map_err(|()| HttpTransportError::InvalidRequestUrl {
            url: redact_url(url),
            source: SafeUrlError::Invalid("could not set HTTP fallback scheme".to_owned()),
        })?;
    fallback
        .set_port(Some(fallback_port))
        .map_err(|()| HttpTransportError::InvalidRequestUrl {
            url: redact_url(url),
            source: SafeUrlError::Invalid("could not set HTTP fallback port".to_owned()),
        })?;
    Ok(fallback)
}

fn is_endpoint_unreachable(error: &HttpTransportError) -> bool {
    matches!(error, HttpTransportError::EndpointUnavailable { .. })
}

/// Classifies transport text when a concrete error chain is unavailable.
/// Certificate and TLS failures always win over connectivity wording.
#[must_use]
pub fn endpoint_unreachable_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if lower.contains("certificate")
        || lower.contains("tls")
        || lower.contains("handshake")
        || lower.contains("invalid peer")
        || lower.contains("unknown issuer")
    {
        return false;
    }
    lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("connection refused")
        || lower.contains("host is unreachable")
        || lower.contains("network is unreachable")
        || lower.contains("no route to host")
}

#[derive(Debug)]
struct TofuVerifier {
    provider: Arc<CryptoProvider>,
    pin_store: PinStore,
    pin_key: String,
}

#[derive(Debug)]
struct InsecureVerifier {
    provider: Arc<CryptoProvider>,
}

fn verify_pin(
    end_entity: &CertificateDer<'_>,
    store: &PinStore,
    key: &str,
) -> Result<ServerCertVerified, rustls::Error> {
    if let Some(error) = store.load_error() {
        return Err(rustls::Error::General(format!(
            "failed to load certificate pins: {error}"
        )));
    }
    let pin = calculate_spki_pin(end_entity.as_ref())
        .map_err(|error| rustls::Error::General(format!("invalid server certificate: {error}")))?;
    match store.get(key) {
        Some(expected) if expected != pin => Err(rustls::Error::General(format!(
            "certificate pin mismatch for {key}"
        ))),
        Some(_) => Ok(ServerCertVerified::assertion()),
        None => Ok(ServerCertVerified::assertion()),
    }
}

fn verify_tls12(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    crypto::verify_tls12_signature(
        message,
        cert,
        dss,
        &provider.signature_verification_algorithms,
    )
}

fn verify_tls13(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    crypto::verify_tls13_signature(
        message,
        cert,
        dss,
        &provider.signature_verification_algorithms,
    )
}

macro_rules! signature_verifier_impl {
    ($type:ty, $verify:expr) => {
        impl ServerCertVerifier for $type {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                $verify(self, end_entity)
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                verify_tls12(&self.provider, message, cert, dss)
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                verify_tls13(&self.provider, message, cert, dss)
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.provider
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
    };
}

signature_verifier_impl!(
    TofuVerifier,
    |verifier: &TofuVerifier, certificate: &CertificateDer<'_>| {
        verify_pin(certificate, &verifier.pin_store, &verifier.pin_key)
    }
);
signature_verifier_impl!(
    InsecureVerifier,
    |_verifier: &InsecureVerifier, _certificate: &CertificateDer<'_>| {
        Ok(ServerCertVerified::assertion())
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering as AtomicOrdering},
        },
    };

    #[test]
    fn fallback_classifier_rejects_tls_and_accepts_refused() {
        assert!(is_endpoint_unreachable(
            &HttpTransportError::EndpointUnavailable {
                url: "https://fritz.box:49443".to_owned(),
                message: "error sending request: connection refused".to_owned(),
            }
        ));
        assert!(is_endpoint_unreachable(
            &HttpTransportError::EndpointUnavailable {
                url: "https://fritz.box:49443".to_owned(),
                message: "tcp connect error: network is unreachable".to_owned(),
            }
        ));
        assert!(!is_endpoint_unreachable(&HttpTransportError::Request {
            url: "https://fritz.box:49443".to_owned(),
            message: "error: certificate pin mismatch".to_owned(),
        }));
        assert!(!is_endpoint_unreachable(&HttpTransportError::Request {
            url: "https://fritz.box:49443".to_owned(),
            message: "response body read timed out".to_owned(),
        }));
        let url = Url::parse("https://fritz.box:49443").unwrap();
        assert!(is_endpoint_unreachable(&classify_io_error(
            io::Error::new(io::ErrorKind::TimedOut, "timed out"),
            &url,
            "connecting",
        )));
        assert!(!is_endpoint_unreachable(&classify_io_error(
            io::Error::new(io::ErrorKind::TimedOut, "timed out"),
            &url,
            "reading response headers",
        )));
    }

    #[test]
    fn request_headers_cannot_inject_lines_or_override_framing() {
        let url = Url::parse("https://fritz.box:49443/health").unwrap();
        for (name, value) in [
            ("X-Test\r\nInjected", "value"),
            ("X-Test", "value\r\nInjected: true"),
            ("Content-Length", "0"),
            ("Transfer-Encoding", "chunked"),
            ("Host", "attacker.invalid"),
        ] {
            let request = Request {
                method: Method::Get,
                url: url.to_string(),
                headers: BTreeMap::from([(name.to_owned(), value.to_owned())]),
                body: Vec::new(),
                response_limit: 1024,
            };
            let mut wire = Vec::new();
            assert!(write_request(&mut wire, &request, &url).is_err());
            assert!(wire.is_empty());
        }
    }

    #[test]
    fn interrupted_response_reads_retry_before_classifying_failure() {
        struct InterruptOnce<R> {
            inner: R,
            pending: bool,
        }
        impl<R: Read> Read for InterruptOnce<R> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                if self.pending {
                    self.pending = false;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.inner.read(output)
            }
        }

        let url = Url::parse("http://127.0.0.1/health").unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut headers = InterruptOnce {
            inner: io::Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"),
            pending: true,
        };
        let (status, parsed) = read_response_headers(&mut headers, &url, deadline).unwrap();
        assert_eq!(status, 200);
        let mut body = InterruptOnce {
            inner: io::Cursor::new(b"ok"),
            pending: true,
        };
        assert_eq!(
            read_response_body(&mut body, status, &parsed, 2, &url, deadline).unwrap(),
            b"ok"
        );
    }

    #[test]
    fn response_rejects_duplicate_or_conflicting_framing_headers() {
        let url = Url::parse("https://fritz.box:49443/health").unwrap();
        for response in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
                .as_slice(),
        ] {
            let mut input = io::Cursor::new(response);
            let result =
                read_response_headers(&mut input, &url, Instant::now() + Duration::from_secs(1));
            if response
                .windows(14)
                .any(|part| part.eq_ignore_ascii_case(b"content-length"))
                && response
                    .windows(17)
                    .any(|part| part.eq_ignore_ascii_case(b"transfer-encoding"))
            {
                let (status, headers) = result.unwrap();
                assert_eq!(status, 200);
                assert!(
                    read_response_body(
                        &mut input,
                        status,
                        &headers,
                        1024,
                        &url,
                        Instant::now() + Duration::from_secs(1),
                    )
                    .is_err()
                );
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn oversized_chunk_stops_at_response_limit_without_discard_allocation() {
        let url = Url::parse("https://fritz.box:49443/health").unwrap();
        let mut input = io::Cursor::new(b"ffffffffffffffff\r\n0123456789abcdef".as_slice());
        let body = read_chunked_body(
            &mut input,
            16,
            &url,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(body, b"0123456789abcdef");
    }

    struct CountingReader {
        input: io::Cursor<Vec<u8>>,
        reads: Arc<AtomicUsize>,
    }

    impl std::io::Read for CountingReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.reads.fetch_add(1, AtomicOrdering::Relaxed);
            self.input.read(buffer)
        }
    }

    #[test]
    fn buffered_response_reader_reduces_header_and_chunk_line_reads() {
        let url = Url::parse("https://fritz.box:49443/health").unwrap();
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            .to_vec();
        let reads = Arc::new(AtomicUsize::new(0));
        let reader = CountingReader {
            input: io::Cursor::new(wire.clone()),
            reads: reads.clone(),
        };
        let mut buffered = BufReader::new(reader);
        let deadline = Instant::now() + Duration::from_secs(1);
        let (status, headers) = read_response_headers(&mut buffered, &url, deadline).unwrap();
        let body =
            read_response_body(&mut buffered, status, &headers, 1024, &url, deadline).unwrap();

        assert_eq!(body, b"hello");
        assert_eq!(reads.load(AtomicOrdering::Relaxed), 1);
        assert!(reads.load(AtomicOrdering::Relaxed) < wire.len());
    }

    #[test]
    fn pin_key_matches_go_host_only_storage() {
        assert_eq!(
            pin_key(&Url::parse("https://fritz.box:49443").unwrap()),
            "fritz.box"
        );
    }

    #[test]
    fn ipv6_origins_resolve_and_use_ip_tls_names_without_weakening_guards() {
        let origin = Url::parse("https://[::1]:49443").unwrap();
        let (_, addresses) = resolve_local_origin(&origin).unwrap();
        assert_eq!(
            addresses,
            vec!["[::1]:49443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            server_name(&origin).unwrap(),
            ServerName::IpAddress("::1".parse::<IpAddr>().unwrap().into())
        );
        assert!(
            resolve_local_origin(&Url::parse("https://[2001:4860:4860::8888]").unwrap()).is_err()
        );
        let other = Url::parse("https://[::2]:49443").unwrap();
        assert!(validate_request_url(&origin, &other).is_err());
        assert_eq!(pin_key(&origin), "[::1]");
    }

    #[test]
    fn public_origin_is_rejected_before_client_creation() {
        let path = std::env::temp_dir().join("symfritz-public-origin-pins.json");
        let _ = fs::remove_file(&path);
        let result = BlockingHttpTransport::new(HttpTransportConfig::new(
            Url::parse("https://8.8.8.8:49443").unwrap(),
            PinStore::new(&path),
        ));
        assert!(matches!(result, Err(HttpTransportError::InvalidOrigin(_))));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn one_warning_sink_is_called_only_once() {
        let calls = Arc::new(Mutex::new(0));
        let sink_calls = calls.clone();
        let path = std::env::temp_dir().join("symfritz-transport-test-pins.json");
        let _ = fs::remove_file(&path);
        let config = HttpTransportConfig::new(
            Url::parse("https://127.0.0.1:49443").unwrap(),
            PinStore::new(&path),
        )
        .with_warning_sink(Arc::new(move |_| *sink_calls.lock().unwrap() += 1));
        let transport = BlockingHttpTransport::new(config).unwrap();
        transport.warn_once();
        transport.warn_once();
        assert_eq!(*calls.lock().unwrap(), 1);
        let _ = fs::remove_file(path);
    }

    fn plain_transport(address: SocketAddr, timeout: Duration) -> BlockingHttpTransport {
        BlockingHttpTransport::new(HttpTransportConfig {
            timeout,
            ..HttpTransportConfig::new(
                format!("http://{address}").parse().unwrap(),
                PinStore::new(""),
            )
        })
        .unwrap()
    }

    /// Delivers prepared answers and ignores what is sent.
    struct Loopback(io::Cursor<Vec<u8>>);

    impl Read for Loopback {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0.read(buffer)
        }
    }

    impl Write for Loopback {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn get(address: SocketAddr) -> Request {
        Request {
            method: Method::Get,
            url: format!("http://{address}/tr64desc.xml"),
            headers: BTreeMap::new(),
            body: Vec::new(),
            response_limit: 4,
        }
    }

    #[test]
    fn requests_share_a_connection_only_while_the_box_keeps_it_open() {
        use std::{net::TcpListener, sync::mpsc};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (served, connections) = mpsc::channel();
        std::thread::spawn(move || {
            // Each entry is one connection with its answers.
            for (number, answers) in [
                // The second body exceeds the limit, so bytes stay unread.
                &[
                    "keep-alive\r\nContent-Length: 2\r\n\r\nOK",
                    "Keep-Alive\r\nContent-Length: 6\r\n\r\nOKmore",
                ][..],
                &["close\r\nContent-Length: 2\r\n\r\nOK"],
                // Offers to stay open, but hangs up at once.
                &["keep-alive\r\nContent-Length: 2\r\n\r\nOK"],
                &["keep-alive\r\nContent-Length: 2\r\n\r\nOK"],
            ]
            .into_iter()
            .enumerate()
            {
                let (mut stream, _) = listener.accept().unwrap();
                for answer in answers {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        let mut byte = [0];
                        stream.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                    }
                    write!(stream, "HTTP/1.1 200 OK\r\nConnection: {answer}").unwrap();
                }
                drop(stream);
                served.send(number).unwrap();
            }
        });
        let mut transport = plain_transport(address, Duration::from_secs(5));
        let mut send = || transport.send(get(address)).unwrap().body;
        assert_eq!(send(), b"OK");
        assert!(connections.try_recv().is_err());
        assert_eq!(send(), b"OKmo");
        assert_eq!(connections.recv().unwrap(), 0);
        for number in 1..4 {
            assert_eq!(send(), b"OK");
            // Waiting for the hang-up keeps the next request deterministic.
            assert_eq!(connections.recv().unwrap(), number);
        }
    }

    #[test]
    fn interim_responses_are_not_taken_for_the_answer() {
        let exchange = |answers: &str| {
            let url = Url::parse("http://192.168.178.1:49000/tr64desc.xml").unwrap();
            let address = "192.168.178.1:49000".parse().unwrap();
            let mut connection = BufReader::new(Loopback(io::Cursor::new(answers.into())));
            let deadline = Instant::now() + Duration::from_secs(5);
            super::exchange(&mut connection, &get(address), &url, deadline)
        };
        let answer = "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nOK";
        let interim =
            "HTTP/1.1 100 Continue\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n";
        let (response, reusable) = exchange(&format!("{interim}{interim}{answer}")).unwrap();
        assert_eq!(
            (response.status, response.body.as_slice()),
            (200, &b"OK"[..])
        );
        assert!(reusable);
        // Nobody asked for another protocol.
        let switch = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
        assert!(exchange(&format!("{switch}{answer}")).is_err());
    }

    #[test]
    fn an_address_that_does_not_answer_leaves_time_for_the_next_one() {
        use std::net::TcpListener;

        // A full accept queue makes the first address swallow new connections.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = silent.local_addr().unwrap();
        let mut queue = Vec::new();
        while let Ok(stream) = TcpStream::connect_timeout(&address, Duration::from_millis(100)) {
            queue.push(stream);
        }
        let answering = TcpListener::bind(("::1", address.port())).unwrap();
        std::thread::spawn(move || {
            for stream in answering.incoming() {
                let mut stream = stream.unwrap();
                assert!(stream.read(&mut [0; 1024]).unwrap() > 0);
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
        });
        let mut transport = plain_transport(address, Duration::from_secs(1));
        let next = "::1".parse().unwrap();
        transport.resolved_ips.push(next);
        assert_eq!(transport.send(get(address)).unwrap().status, 200);
        // Later requests start with the address that answered.
        assert_eq!(transport.resolved_ips[0], next);
        assert_eq!(transport.send(get(address)).unwrap().status, 200);
    }

    #[test]
    fn cancellation_refuses_dispatch_at_the_request_boundary() {
        let path = std::env::temp_dir().join("symfritz-transport-cancel-pins.json");
        let _ = fs::remove_file(&path);
        let config = HttpTransportConfig::new(
            Url::parse("http://127.0.0.1:9").unwrap(),
            PinStore::new(&path),
        );
        let mut transport = BlockingHttpTransport::new(config).unwrap();
        let request = Request {
            method: Method::Get,
            url: "http://127.0.0.1:9/tr64desc.xml".to_owned(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            response_limit: 1024,
        };

        transport.set_cancellation(Arc::new(|| true));
        let refused = transport
            .send(request.clone())
            .expect_err("a cancelled dispatch must be refused before it reaches the network");
        assert_eq!(refused.0, CANCELLED_REQUEST);

        // Without the probe the same request goes to the socket, proving the
        // message above came from the cancellation boundary itself.
        transport.set_cancellation(Arc::new(|| false));
        let reached_network = transport
            .send(request)
            .expect_err("port 9 must not answer the probe request");
        assert_ne!(reached_network.0, CANCELLED_REQUEST);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn cancellation_during_response_refuses_success() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&cancelled);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 1024];
            assert!(stream.read(&mut request).unwrap() > 0);
            signal.store(true, Ordering::SeqCst);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
        });
        let url = Url::parse(&format!("http://{address}/tr64desc.xml")).unwrap();
        let mut transport = BlockingHttpTransport::new(HttpTransportConfig::new(
            Url::parse(&format!("http://{address}")).unwrap(),
            PinStore::new(std::env::temp_dir().join("symfritz-cancel-response-pins.json")),
        ))
        .unwrap();
        transport.set_cancellation(Arc::new(move || cancelled.load(Ordering::SeqCst)));
        let result = transport.send(Request {
            method: Method::Get,
            url: url.to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            response_limit: 1024,
        });
        server.join().unwrap();
        assert_eq!(result.unwrap_err().0, CANCELLED_REQUEST);
    }
}
