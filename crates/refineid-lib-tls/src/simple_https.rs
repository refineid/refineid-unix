// Copyright 2026 Petri Koistinen
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied. See the License for the specific language governing
// permissions and limitations under the License.

//! Small address-pinned, server-authenticated HTTPS client.
//!
//! Public infrastructure fetches such as EU trusted-list downloads,
//! RFC 3161 TSA calls, and validator APIs need ordinary HTTPS server
//! authentication, not FINEID client-certificate authentication. This
//! module never configures a client certificate or private-key
//! callback, and never resolves DNS itself: every entry point requires a
//! caller-vetted [`SocketAddr`].
//!
//! The server's certificate is judged by the platform's trust store
//! (`rustls-platform-verifier`): the Security framework's trust
//! settings on macOS, and on the other Unix systems the roots
//! `rustls-native-certs` finds (`SSL_CERT_FILE`, `SSL_CERT_DIR`, then
//! the system bundle). The software ships no TLS root (AGENTS.md,
//! "Certificates and trust").

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use refineid_lib_core::text::{Scheme, Uri};
use zeroize::Zeroizing;

use crate::framing::{Framing, FramingError};
use crate::http::HttpParseError;

/// Connect/read/write timeout for one simple HTTPS request.
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Base64 quantum length in characters (RFC 4648 section 4).
const BASE64_QUANTUM_LEN: usize = 4;
/// Maximum `=` padding characters in a valid Base64 quantum (RFC 4648 section 4).
const BASE64_MAX_PADDING_LEN: usize = 2;

/// What failed while fetching over server-authenticated HTTPS.
#[derive(Debug)]
#[non_exhaustive]
pub enum HttpsError {
    /// URL was not `https://`.
    UnsupportedScheme,
    /// Vetted destination address port did not match the URL port.
    PortMismatch {
        /// Port of the caller-supplied [`SocketAddr`].
        address_port: u16,
        /// Port parsed from the target [`Uri`].
        url_port: u16,
    },
    /// The crate was built without a TLS backend feature.
    NoTlsBackend,
    /// TCP connection or socket configuration failed.
    Connect(String),
    /// TLS configuration or handshake failed.
    Tls(String),
    /// HTTP response framing failed.
    Framing(FramingError),
    /// HTTP response parsing failed.
    Http(HttpParseError),
    /// An authorization value was not a single RFC 7617 Basic header value.
    InvalidAuthorization,
    /// A caller-supplied request header value contained CR, LF, or NUL bytes.
    InvalidHeaderValue,
}

/// One response from the address-pinned HTTPS client.
///
/// Redirect and non-2xx responses are returned as data so the caller can
/// apply context-specific redirect and status policy depending on whether
/// the URL came from a certificate, a trusted list, or explicit user
/// configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleResponse {
    /// HTTP status code.
    pub status: u16,
    /// `Location` header, when present.
    pub location: Option<String>,
    /// Response body, bounded by the caller's `max_bytes` limit.
    pub body: Vec<u8>,
}

impl core::fmt::Display for HttpsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsupportedScheme => f.write_str("URL is not https://"),
            Self::PortMismatch {
                address_port,
                url_port,
            } => write!(
                f,
                "vetted address port {address_port} does not match URL port {url_port}"
            ),
            Self::NoTlsBackend => f.write_str("no TLS backend compiled into this build"),
            Self::Connect(detail) => write!(f, "connect: {detail}"),
            Self::Tls(detail) => write!(f, "TLS: {detail}"),
            Self::Framing(error) => write!(f, "HTTP framing: {error}"),
            Self::Http(error) => write!(f, "HTTP parse: {error}"),
            Self::InvalidAuthorization => f.write_str("invalid Basic authorization value"),
            Self::InvalidHeaderValue => f.write_str("request header value contains control bytes"),
        }
    }
}

impl core::error::Error for HttpsError {}

impl HttpsError {
    /// Whether repeating the same request may recover without changing its
    /// URL, credentials, trust policy, or payload.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Connect(_) | Self::Framing(_))
    }
}

impl From<FramingError> for HttpsError {
    fn from(error: FramingError) -> Self {
        Self::Framing(error)
    }
}

impl From<HttpParseError> for HttpsError {
    fn from(error: HttpParseError) -> Self {
        Self::Http(error)
    }
}

/// HTTPS GET through an already-vetted destination address.
///
/// DNS is not consulted by this function. TLS authentication and the
/// HTTP `Host` header still use `url`, so certificate-name validation is
/// preserved while the caller is protected from a second resolution
/// between address policy and connection.
///
/// # Errors
/// [`HttpsError`] on unsupported scheme, a port mismatch, missing TLS
/// backend, connection/TLS failure, malformed HTTP, or an oversized body.
/// HTTP redirects and other non-success statuses are returned in
/// [`SimpleResponse`] for the caller to apply policy.
pub fn get_to(
    url: &Uri,
    address: SocketAddr,
    max_bytes: usize,
    user_agent: &str,
) -> Result<SimpleResponse, HttpsError> {
    request(url, RequestBody::None, max_bytes, user_agent, address)
}

/// HTTPS POST through an already-vetted destination address.
///
/// DNS is not consulted; SNI, certificate-name validation and `Host`
/// continue to use `url`. Non-success responses are returned so the
/// caller can enforce a context-specific redirect policy.
///
/// # Errors
/// As for [`get_to`].
pub fn post_to(
    url: &Uri,
    address: SocketAddr,
    content_type: &str,
    body: &[u8],
    max_bytes: usize,
    user_agent: &str,
) -> Result<SimpleResponse, HttpsError> {
    request(
        url,
        RequestBody::Bytes {
            content_type,
            body,
            authorization: None,
        },
        max_bytes,
        user_agent,
        address,
    )
}

/// HTTPS POST through an already-vetted destination address with HTTP Basic
/// authorization.
///
/// The value must be the complete `Basic ...` header value. It is checked
/// before connection and zeroized after the request header is written.
///
/// # Errors
/// As for [`post_to`], plus [`HttpsError::InvalidAuthorization`].
pub fn post_to_authorized(
    url: &Uri,
    address: SocketAddr,
    content_type: &str,
    body: &[u8],
    max_bytes: usize,
    user_agent: &str,
    authorization: &str,
) -> Result<SimpleResponse, HttpsError> {
    validate_basic_authorization(authorization)?;
    request(
        url,
        RequestBody::Bytes {
            content_type,
            body,
            authorization: Some(authorization),
        },
        max_bytes,
        user_agent,
        address,
    )
}

fn request(
    url: &Uri,
    body: RequestBody<'_>,
    max_bytes: usize,
    user_agent: &str,
    address: SocketAddr,
) -> Result<SimpleResponse, HttpsError> {
    if url.scheme() != Scheme::Https {
        return Err(HttpsError::UnsupportedScheme);
    }
    validate_request_header_value(user_agent)?;
    if let RequestBody::Bytes { content_type, .. } = body {
        validate_request_header_value(content_type)?;
    }
    #[cfg(feature = "tls-rustls")]
    {
        request_with_rustls(url, body, max_bytes, user_agent, address)
    }
    #[cfg(not(feature = "tls-rustls"))]
    {
        let _unused = (body, max_bytes, user_agent, address);
        Err(HttpsError::NoTlsBackend)
    }
}

#[cfg(feature = "tls-rustls")]
fn request_with_rustls(
    url: &Uri,
    body: RequestBody<'_>,
    max_bytes: usize,
    user_agent: &str,
    address: SocketAddr,
) -> Result<SimpleResponse, HttpsError> {
    use std::sync::Arc;

    use rustls_platform_verifier::BuilderVerifierExt as _;

    // rustls speaks 1.2 and 1.3 only, so the TLS 1.2 floor holds by
    // construction. The ceiling is an escape hatch for a server that
    // mishandles 1.3.
    let versions: &[&rustls::SupportedProtocolVersion] =
        match std::env::var("REFINEID_TLS_MAX").as_deref() {
            Ok("1.2") => &[&rustls::version::TLS12],
            _ => &[&rustls::version::TLS12, &rustls::version::TLS13],
        };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| HttpsError::Tls(format!("protocol versions: {e}")))?
        .with_platform_verifier()
        .map_err(|e| HttpsError::Tls(format!("platform trust store: {e}")))?
        .with_no_client_auth();

    let host = url.host().to_string();
    let server_name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|e| HttpsError::Tls(format!("server name {host}: {e}")))?;
    let connection = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| HttpsError::Tls(format!("client connection: {e}")))?;
    let socket = tcp_connect(url, address)?;
    // StreamOwned drives the handshake lazily on first read or write,
    // so a handshake failure surfaces from send_request rather than
    // from here.
    let mut stream = rustls::StreamOwned::new(connection, socket);
    send_request(&mut stream, url, body, max_bytes, user_agent)
}

fn send_request<S: Read + Write>(
    stream: &mut S,
    url: &Uri,
    body: RequestBody<'_>,
    max_bytes: usize,
    user_agent: &str,
) -> Result<SimpleResponse, HttpsError> {
    use core::fmt::Write as _;

    validate_request_header_value(user_agent)?;
    let method = body.method();
    let mut request = Zeroizing::new(String::new());
    let _fmt: core::fmt::Result = write!(request, "{method} {} HTTP/1.1\r\n", request_target(url));
    let _fmt: core::fmt::Result = write!(request, "Host: {}\r\n", authority(url));
    let _fmt: core::fmt::Result = write!(request, "User-Agent: {user_agent}\r\n");
    request.push_str("Accept: */*\r\n");
    request.push_str("Accept-Encoding: identity\r\n");
    request.push_str("Connection: close\r\n");
    if let RequestBody::Bytes {
        content_type,
        body,
        authorization,
    } = body
    {
        validate_request_header_value(content_type)?;
        if let Some(authorization) = authorization {
            validate_basic_authorization(authorization)?;
            let _fmt: core::fmt::Result = write!(request, "Authorization: {authorization}\r\n");
        }
        let _fmt: core::fmt::Result = write!(request, "Content-Type: {content_type}\r\n");
        let _fmt: core::fmt::Result = write!(request, "Content-Length: {}\r\n", body.len());
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|e| HttpsError::Tls(format!("HTTP write: {e}")))?;
        stream
            .write_all(body)
            .map_err(|e| HttpsError::Tls(format!("HTTP body write: {e}")))?;
    } else {
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|e| HttpsError::Tls(format!("HTTP write: {e}")))?;
    }
    stream
        .flush()
        .map_err(|e| HttpsError::Tls(format!("HTTP flush: {e}")))?;

    let raw = Framing::read_response(stream, max_bytes)?;
    Ok(crate::http::parse_response(raw)?)
}

fn tcp_connect(url: &Uri, address: SocketAddr) -> Result<TcpStream, HttpsError> {
    if address.port() != url.port() {
        return Err(HttpsError::PortMismatch {
            address_port: address.port(),
            url_port: url.port(),
        });
    }
    let host = url.host().to_string();
    let stream = TcpStream::connect_timeout(&address, IO_TIMEOUT)
        .map_err(|e| HttpsError::Connect(format!("{host}:{}: {e}", url.port())))?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| HttpsError::Connect(format!("set_read_timeout: {e}")))?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| HttpsError::Connect(format!("set_write_timeout: {e}")))?;
    Ok(stream)
}

fn authority(url: &Uri) -> String {
    if url.port() == url.scheme().default_port() {
        url.host().to_string()
    } else {
        format!("{}:{}", url.host(), url.port())
    }
}

fn request_target(url: &Uri) -> String {
    if url.query().is_empty() {
        url.path().to_string()
    } else {
        format!("{}?{}", url.path(), url.query())
    }
}

#[derive(Debug, Clone, Copy)]
enum RequestBody<'a> {
    None,
    Bytes {
        content_type: &'a str,
        body: &'a [u8],
        authorization: Option<&'a str>,
    },
}

impl RequestBody<'_> {
    const fn method(self) -> &'static str {
        match self {
            Self::None => "GET",
            Self::Bytes { .. } => "POST",
        }
    }
}

fn validate_request_header_value(value: &str) -> Result<(), HttpsError> {
    if value
        .bytes()
        .any(|byte| byte.is_ascii_control() && byte != b'\t')
    {
        return Err(HttpsError::InvalidHeaderValue);
    }
    Ok(())
}

fn validate_basic_authorization(value: &str) -> Result<(), HttpsError> {
    let Some(encoded) = value.strip_prefix("Basic ") else {
        return Err(HttpsError::InvalidAuthorization);
    };
    if encoded.is_empty() || encoded.len() % BASE64_QUANTUM_LEN != 0 {
        return Err(HttpsError::InvalidAuthorization);
    };
    let first_padding = encoded.find('=').unwrap_or(encoded.len());
    if encoded[first_padding..].len() > BASE64_MAX_PADDING_LEN
        || !encoded[..first_padding]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        || !encoded[first_padding..].bytes().all(|byte| byte == b'=')
    {
        return Err(HttpsError::InvalidAuthorization);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    const SCRIPTED_MAX_BYTES: usize = 1024;
    const EXPECTED_AUTH_HEADER_COUNT: usize = 1;
    /// RFC 5737 TEST-NET-1 documentation IPv4 address (`192.0.2.1`).
    const TEST_NET_HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const DEFAULT_HTTPS_PORT: u16 = 443;
    const MISMATCHED_PORT: u16 = 8443;

    struct ScriptedIo {
        response: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl Read for ScriptedIo {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.response.read(buffer)
        }
    }

    impl Write for ScriptedIo {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn basic_authorization_and_header_values_reject_header_injection() {
        let valid_auth = format!(
            "Basic {}",
            refineid_doc_sign::base64::encode(b"test-user:test-pass")
        );
        assert!(super::validate_basic_authorization(&valid_auth).is_ok());
        assert!(super::validate_basic_authorization("Bearer token").is_err());
        let injection = format!(
            "Basic {}\r\nX-Evil: yes",
            refineid_doc_sign::base64::encode(b"user")
        );
        assert!(super::validate_basic_authorization(&injection).is_err());
        assert!(super::validate_basic_authorization("Basic abc=def=").is_err());
        assert!(super::validate_request_header_value("refineid/1.0").is_ok());
        assert!(matches!(
            super::validate_request_header_value("agent\r\nX-Evil: yes"),
            Err(super::HttpsError::InvalidHeaderValue)
        ));
    }

    #[test]
    fn transient_https_errors_are_narrowly_classified() {
        assert!(super::HttpsError::Connect("timeout".to_owned()).is_transient());
        assert!(
            !super::HttpsError::PortMismatch {
                address_port: MISMATCHED_PORT,
                url_port: DEFAULT_HTTPS_PORT,
            }
            .is_transient()
        );
        assert!(!super::HttpsError::Tls("certificate rejected".to_owned()).is_transient());
        assert!(!super::HttpsError::InvalidAuthorization.is_transient());
        assert!(!super::HttpsError::InvalidHeaderValue.is_transient());
    }

    #[test]
    fn tcp_connect_rejects_mismatched_vetted_port_without_dialing() {
        let url = refineid_lib_core::text::Uri::parse("https://example.com/resource".to_owned())
            .expect("test URL");
        let address = SocketAddr::new(IpAddr::V4(TEST_NET_HOST), MISMATCHED_PORT);
        let result = super::tcp_connect(&url, address);
        assert!(matches!(
            result,
            Err(super::HttpsError::PortMismatch {
                address_port: MISMATCHED_PORT,
                url_port: DEFAULT_HTTPS_PORT,
            })
        ));
    }

    #[test]
    fn authorized_post_writes_one_basic_header() {
        let url = refineid_lib_core::text::Uri::parse("https://example.com/qualified".to_owned())
            .expect("test URL");
        let mut io = ScriptedIo {
            response: Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
            written: Vec::new(),
        };
        let auth_header = format!(
            "Basic {}",
            refineid_doc_sign::base64::encode(b"test-user:test-pass")
        );
        super::send_request(
            &mut io,
            &url,
            super::RequestBody::Bytes {
                content_type: "application/timestamp-query",
                body: b"DER",
                authorization: Some(&auth_header),
            },
            SCRIPTED_MAX_BYTES,
            "test",
        )
        .expect("scripted response");
        let request = String::from_utf8(io.written).expect("ASCII request");
        assert_eq!(
            request.matches("Authorization:").count(),
            EXPECTED_AUTH_HEADER_COUNT
        );
        assert!(request.contains(&format!("Authorization: {auth_header}\r\n")));
        assert!(request.ends_with("\r\n\r\nDER"));
    }

    /// A real HTTPS round trip, against a real qualified timestamp
    /// authority.
    ///
    /// Ignored by default because it needs the network and a third
    /// party's uptime, neither of which belongs in a check that gates
    /// a commit.
    ///
    /// Run it with:
    ///   cargo test -p refineid-lib-tls --features tls-rustls -- --ignored --nocapture
    #[test]
    #[ignore = "needs the network and a live timestamp authority"]
    #[cfg(feature = "tls-rustls")]
    fn rustls_reaches_a_live_timestamp_authority() {
        use std::net::ToSocketAddrs as _;

        use refineid_doc_sign::cades::DigestAlgorithm;
        use refineid_lib_core::text::Uri;

        const PROBE_MAX_BYTES: usize = 65_536;
        const DER_SEQUENCE_TAG: u8 = 0x30;
        const MIN_EXPECTED_TOKEN_BYTES: usize = 1000;
        const HTTP_OK: u16 = 200;

        let algorithm = DigestAlgorithm::Sha256;
        let digest = algorithm.digest(b"refineid rustls backend probe");
        let request = refineid_doc_sign::timestamp::request(&digest, algorithm, None, true);
        let url = Uri::parse("https://timestamp.sectigo.com/qualified".to_owned())
            .expect("the probe URL parses");
        let host = url.host().to_string();
        let address = (host.as_str(), url.port())
            .to_socket_addrs()
            .expect("authority host resolves")
            .next()
            .expect("at least one socket address");

        let response = super::post_to(
            &url,
            address,
            "application/timestamp-query",
            &request,
            PROBE_MAX_BYTES,
            "refineid-rustls-probe",
        )
        .expect("the authority answers over TLS");

        assert_eq!(response.status, HTTP_OK);
        assert_eq!(
            response.body.first(),
            Some(&DER_SEQUENCE_TAG),
            "a DER SEQUENCE came back"
        );
        assert!(
            response.body.len() > MIN_EXPECTED_TOKEN_BYTES,
            "got {} bytes",
            response.body.len()
        );
        let token = refineid_doc_sign::timestamp::token(&response.body, &digest, algorithm, None)
            .expect("the token binds to the digest we asked about");
        assert!(!token.is_empty(), "a token came back");
    }

    #[test]
    #[ignore = "needs paired RAPP remote card reader"]
    #[cfg(feature = "tls-rustls")]
    fn test_live_card_refineid_fi_login() {
        use crate::client_auth::get_with_rapp_client_auth;
        use refineid_lib_core::text::Uri;
        use refineid_rapp_core::remote::RemoteReader;

        let reader = RemoteReader::open_local().expect("paired-phone store");
        let pair = reader.phone().expect("a paired phone");

        let url = Uri::parse("https://card.refineid.fi/".to_owned()).expect("valid URL");
        let response = get_with_rapp_client_auth(&url, pair.pair_id).expect("successful login");

        println!("=== Response from https://card.refineid.fi ===");
        println!("{response}");
        assert!(
            response.contains("200 OK")
                || response.contains("HTTP/1.1 200")
                || response.contains("HTTP/2 200"),
            "response indicates authenticated login: {response}"
        );
    }
}
