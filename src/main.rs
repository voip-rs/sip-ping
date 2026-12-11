//! Ping a SIP server using OPTIONS requests.

use std::fmt;
use std::io::{ErrorKind, Read, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use socket2::{Domain, Socket, Type};
use tracing::{debug, info};

const MAX_RESPONSE: usize = 65536;

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Protocol {
    Udp,
    Tcp,
    Tls,
    Ws,
}

impl Protocol {
    fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 5060,
            Self::Tls => 5061,
            Self::Ws => 80,
        }
    }

    fn sip_transport(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
            Self::Tls => "TLS",
            Self::Ws => "WS",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Ws => "ws",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Any,
    V4,
    V6,
}

impl Family {
    fn of(addr: &SocketAddr) -> Self {
        if addr.is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }

    fn accepts(self, addr: &SocketAddr) -> bool {
        self == Self::Any || self == Self::of(addr)
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Any => "IP",
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        })
    }
}

/// Local endpoint to bind before connecting.
struct Source {
    ip: Option<IpAddr>,
    port: u16,
}

impl Source {
    fn local_for(&self, remote: &SocketAddr) -> SocketAddr {
        let ip = self
            .ip
            .unwrap_or(match Family::of(remote) {
                Family::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                _ => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            });
        SocketAddr::new(ip, self.port)
    }
}

struct Target {
    /// Resolvable `host:port`, port defaulted from the transport.
    addr: String,
    host: HostPort,
    family: Family,
    source: Source,
    timeout: Duration,
    skip_verify: bool,
}

/// Ping a SIP server using OPTIONS requests
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Target SIP server, host or host:port
    host: String,

    /// Transport protocol
    #[arg(short = 't', long, value_enum, default_value_t = Protocol::Udp)]
    protocol: Protocol,

    /// Source address to bind
    #[arg(short = 's', long, value_name = "ADDR")]
    source: Option<IpAddr>,

    /// Source port to bind
    #[arg(short = 'p', long, value_name = "PORT", default_value_t = 0)]
    source_port: u16,

    /// Connect and read timeout, in seconds
    #[arg(
        short = 'w',
        long,
        value_name = "SECS",
        default_value_t = 5,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    timeout: u64,

    /// Use IPv4 only
    #[arg(short = '4', conflicts_with = "ipv6")]
    ipv4: bool,

    /// Use IPv6 only
    #[arg(short = '6')]
    ipv6: bool,

    /// Skip TLS certificate verification
    #[arg(long)]
    skip_verify: bool,

    /// Increase verbosity
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn init_tracing(verbose: u8) {
    use tracing_subscriber::EnvFilter;

    let level = match verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    // The verifier logs each rejection at error level, and the same error
    // reaches the user through the TLS handshake's error chain.
    let directives = if verbose < 2 {
        format!("{level},rustls_platform_verifier=off")
    } else {
        level.to_owned()
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(directives)),
        )
        .with_target(false)
        .without_time()
        .init();
}

fn random_alnum(len: usize) -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..len)
        .map(|_| CHARSET[fastrand::usize(..CHARSET.len())] as char)
        .collect()
}

/// The HOST argument split once. A SIP URI only takes an IPv6 address in
/// brackets, so the text as typed must not reach the request.
#[derive(Debug, PartialEq, Eq)]
struct HostPort {
    host: Host,
    port: Option<u16>,
}

#[derive(Debug, PartialEq, Eq)]
enum Host {
    Ip(IpAddr),
    Name(String),
}

impl std::str::FromStr for HostPort {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Self {
                host: Host::Ip(ip),
                port: None,
            });
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (inner, after) = rest
                .split_once(']')
                .ok_or_else(|| anyhow!("unclosed '[' in {s:?}"))?;
            let ip: Ipv6Addr = inner
                .parse()
                .with_context(|| format!("invalid IPv6 address {inner:?}"))?;
            let port = match after {
                "" => None,
                _ => {
                    let port = after
                        .strip_prefix(':')
                        .ok_or_else(|| anyhow!("expected ':port' after ']' in {s:?}"))?;
                    Some(parse_port(port)?)
                }
            };
            return Ok(Self {
                host: Host::Ip(IpAddr::V6(ip)),
                port,
            });
        }
        let (host, port) = match s.rsplit_once(':') {
            Some((host, port)) => (host, Some(parse_port(port)?)),
            None => (s, None),
        };
        if host.is_empty() {
            bail!("no host in {s:?}");
        }
        if host.contains(':') {
            bail!("{s:?} is not an IPv6 address; write one with a port as [addr]:port");
        }
        let host = match host.parse::<Ipv4Addr>() {
            Ok(ip) => Host::Ip(IpAddr::V4(ip)),
            Err(_) => Host::Name(host.to_owned()),
        };
        Ok(Self { host, port })
    }
}

fn parse_port(port: &str) -> Result<u16> {
    port.parse()
        .with_context(|| format!("invalid port {port:?}"))
}

impl HostPort {
    /// Always carries a port, for resolving and connecting.
    fn connect_addr(&self, default_port: u16) -> String {
        format!(
            "{}:{}",
            self.host,
            self.port
                .unwrap_or(default_port)
        )
    }

    /// The host without brackets or port, as TLS names it.
    fn server_name(&self) -> String {
        match &self.host {
            Host::Ip(ip) => ip.to_string(),
            Host::Name(name) => name.clone(),
        }
    }
}

/// RFC 3261 hostport: IPv6 bracketed, port only when one was given.
impl fmt::Display for HostPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            Self::Ip(IpAddr::V4(ip)) => write!(f, "{ip}"),
            Self::Name(name) => f.write_str(name),
        }
    }
}

/// A bound source address pins the family; `-4`/`-6` may only agree with it.
fn address_family(ipv4: bool, ipv6: bool, source: Option<IpAddr>) -> Result<Family> {
    let requested = match (ipv4, ipv6) {
        (true, _) => Family::V4,
        (_, true) => Family::V6,
        _ => Family::Any,
    };
    let Some(ip) = source else {
        return Ok(requested);
    };
    let bound = if ip.is_ipv4() { Family::V4 } else { Family::V6 };
    if requested != Family::Any && requested != bound {
        bail!("source address {ip} is not {requested}");
    }
    Ok(bound)
}

fn resolve(addr: &str, family: Family) -> Result<Vec<SocketAddr>> {
    let all: Vec<_> = addr
        .to_socket_addrs()
        .with_context(|| format!("resolving {addr}"))?
        .collect();
    if all.is_empty() {
        bail!("no addresses for {addr}");
    }
    let matching: Vec<_> = all
        .into_iter()
        .filter(|sa| family.accepts(sa))
        .collect();
    if matching.is_empty() {
        bail!("no {family} addresses for {addr}");
    }
    Ok(matching)
}

fn first_reachable<T>(
    target: &Target,
    mut connect: impl FnMut(&SocketAddr) -> std::io::Result<T>,
) -> Result<T> {
    let addrs = resolve(&target.addr, target.family)?;
    let mut last_err = None;
    for sa in &addrs {
        info!("connecting to {sa}");
        match connect(sa) {
            Ok(connected) => return Ok(connected),
            Err(e) => {
                info!("connect failed: {e}");
                last_err = Some(e);
            }
        }
    }
    // `resolve` rejects an empty list, so the loop ran at least once.
    Err(anyhow!(last_err.expect("no address was tried")))
}

fn connect_udp(target: &Target) -> Result<UdpSocket> {
    let socket = first_reachable(target, |sa| {
        let local = target
            .source
            .local_for(sa);
        debug!("binding {local}");
        let socket = UdpSocket::bind(local)?;
        socket.connect(sa)?;
        Ok(socket)
    })
    .context("connecting")?;
    socket.set_read_timeout(Some(target.timeout))?;
    Ok(socket)
}

fn connect_tcp(target: &Target) -> Result<TcpStream> {
    let stream: TcpStream = first_reachable(target, |sa| {
        let local = target
            .source
            .local_for(sa);
        debug!("binding {local}");
        let socket = Socket::new(
            Domain::for_address(*sa),
            Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.bind(&local.into())?;
        socket.connect_timeout(&(*sa).into(), target.timeout)?;
        Ok(socket.into())
    })
    .context("connecting")?;
    stream.set_read_timeout(Some(target.timeout))?;
    Ok(stream)
}

fn build_sip_options(protocol: Protocol, local_addr: &str, host: &HostPort) -> String {
    let call_id = random_alnum(20);
    let branch = random_alnum(12);
    let tag = random_alnum(8);
    let seq = fastrand::u16(1..);
    let transport = protocol.sip_transport();
    let transport_lower = transport.to_lowercase();

    match protocol {
        Protocol::Ws => {
            let via_host = format!("{}.invalid", random_alnum(12));
            format!(
                "OPTIONS sip:ping@invalid SIP/2.0\r\n\
                 Via: SIP/2.0/{transport} {via_host};branch=z9hG4bK{branch}\r\n\
                 Max-Forwards: 70\r\n\
                 From: <sip:sip-ping@anonymous.invalid>;tag={tag}\r\n\
                 To: <sip:ping@invalid>\r\n\
                 Call-ID: {call_id}\r\n\
                 CSeq: {seq} OPTIONS\r\n\
                 Content-Length: 0\r\n\
                 \r\n"
            )
        }
        _ => format!(
            "OPTIONS sip:ping@{host};transport={transport_lower} SIP/2.0\r\n\
             Via: SIP/2.0/{transport} {local_addr};branch=z9hG4bK{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:sip-ping@invalid>;tag={tag}\r\n\
             To: <sip:ping@{host};transport={transport_lower}>\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {seq} OPTIONS\r\n\
             Content-Length: 0\r\n\
             \r\n"
        ),
    }
}

/// A read timeout reaches us as `WouldBlock` on a blocking socket, which reads
/// as `EAGAIN` and tells nobody what actually happened.
fn read_error(e: std::io::Error, timeout: Duration) -> anyhow::Error {
    match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => {
            anyhow!("no response within {}s", timeout.as_secs())
        }
        _ => anyhow!(e),
    }
}

fn read_sip_response(stream: &mut impl Read, timeout: Duration) -> Result<String> {
    let mut buf = vec![0u8; MAX_RESPONSE];
    let mut total = 0;
    loop {
        if total >= MAX_RESPONSE {
            bail!("response too large");
        }
        let n = stream
            .read(&mut buf[total..])
            .map_err(|e| read_error(e, timeout))
            .context("reading response")?;
        if n == 0 {
            break;
        }
        total += n;
        if buf[..total]
            .windows(4)
            .any(|w| w == b"\r\n\r\n")
        {
            break;
        }
    }
    if total == 0 {
        bail!("empty response");
    }
    Ok(String::from_utf8_lossy(&buf[..total]).into_owned())
}

fn status_line(response: &str) -> &str {
    response
        .lines()
        .next()
        .unwrap_or("")
        .trim()
}

fn ping_udp(target: &Target) -> Result<(String, Duration)> {
    let socket = connect_udp(target)?;
    let local = socket
        .local_addr()?
        .to_string();
    let request = build_sip_options(Protocol::Udp, &local, &target.host);
    debug!("SIP request:\n{request}");

    let start = Instant::now();
    socket
        .send(request.as_bytes())
        .context("sending")?;

    let mut buf = vec![0u8; MAX_RESPONSE];
    let n = socket
        .recv(&mut buf)
        .map_err(|e| read_error(e, target.timeout))
        .context("receiving")?;
    let elapsed = start.elapsed();

    let response = String::from_utf8_lossy(&buf[..n]).into_owned();
    debug!("SIP response:\n{response}");
    Ok((response, elapsed))
}

fn ping_tcp(target: &Target) -> Result<(String, Duration)> {
    let mut stream = connect_tcp(target)?;
    let local = stream
        .local_addr()?
        .to_string();
    let request = build_sip_options(Protocol::Tcp, &local, &target.host);
    debug!("SIP request:\n{request}");

    let start = Instant::now();
    stream
        .write_all(request.as_bytes())
        .context("sending")?;
    let response = read_sip_response(&mut stream, target.timeout)?;
    let elapsed = start.elapsed();

    debug!("SIP response:\n{response}");
    Ok((response, elapsed))
}

fn ping_tls(target: &Target) -> Result<(String, Duration)> {
    let config = tls_config(target.skip_verify)?;
    let mut tcp = connect_tcp(target)?;

    let name = target
        .host
        .server_name();
    let server_name = ServerName::try_from(name.clone())
        .with_context(|| format!("invalid TLS server name {name:?}"))?;
    let mut conn = ClientConnection::new(config, server_name).context("starting TLS")?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)
            .map_err(|e| read_error(e, target.timeout))
            .context("TLS handshake")?;
    }
    let mut stream = StreamOwned::new(conn, tcp);

    let local = stream
        .get_ref()
        .local_addr()?
        .to_string();
    let request = build_sip_options(Protocol::Tls, &local, &target.host);
    debug!("SIP request:\n{request}");

    let start = Instant::now();
    stream
        .write_all(request.as_bytes())
        .context("sending")?;
    let response = read_sip_response(&mut stream, target.timeout)?;
    let elapsed = start.elapsed();

    debug!("SIP response:\n{response}");
    Ok((response, elapsed))
}

fn tls_config(skip_verify: bool) -> Result<Arc<ClientConfig>> {
    // ring cross-builds for static musl without a libc C toolchain; aws-lc-rs,
    // the post-quantum provider, does not.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("TLS protocol versions")?;
    let builder = if skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
    } else {
        let verifier = rustls_platform_verifier::Verifier::new(provider)
            .context("loading the system trust store")?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
    };
    Ok(Arc::new(builder.with_no_client_auth()))
}

/// `--skip-verify`: any chain and name pass, the handshake signature is
/// still checked so the peer must hold the key of the certificate it sent.
#[derive(Debug)]
struct AcceptAnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self
                .0
                .signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self
                .0
                .signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A read timeout surfaces as `Interrupted` rather than an error, so the
/// handshake is resumed until it completes or the timeout is spent.
fn ws_handshake(
    request: tungstenite::ClientRequestBuilder,
    tcp: TcpStream,
    timeout: Duration,
) -> Result<tungstenite::WebSocket<TcpStream>> {
    use tungstenite::HandshakeError;

    let deadline = Instant::now() + timeout;
    let mut attempt = tungstenite::client::client(request, tcp);
    loop {
        match attempt {
            Ok((ws, _)) => return Ok(ws),
            Err(HandshakeError::Failure(e)) => return Err(anyhow!(e)),
            Err(HandshakeError::Interrupted(mid)) => {
                if Instant::now() >= deadline {
                    bail!("no response within {}s", timeout.as_secs());
                }
                attempt = mid.handshake();
            }
        }
    }
}

fn ping_ws(target: &Target) -> Result<(String, Duration)> {
    use tungstenite::{ClientRequestBuilder, Message};

    let tcp = connect_tcp(target)?;
    let uri: tungstenite::http::Uri = format!("ws://{}", target.addr)
        .parse()
        .context("parsing WS URI")?;
    let request = ClientRequestBuilder::new(uri).with_sub_protocol("sip");

    let mut ws = ws_handshake(request, tcp, target.timeout).context("WebSocket connect")?;

    let sip_request = build_sip_options(Protocol::Ws, "", &target.host);
    debug!("SIP request:\n{sip_request}");

    let start = Instant::now();
    ws.send(Message::Text(sip_request))
        .context("sending")?;

    let response = loop {
        match ws
            .read()
            .context("reading WebSocket")?
        {
            Message::Text(text) => {
                break text.replace("\\r\\n", "\r\n");
            }
            Message::Close(_) => bail!("WebSocket closed"),
            _ => {}
        }
    };
    let elapsed = start.elapsed();

    debug!("SIP response:\n{response}");
    Ok((response, elapsed))
}

fn run(args: &Args) -> Result<(String, Duration)> {
    let host: HostPort = args
        .host
        .parse()?;
    let target = Target {
        addr: host.connect_addr(
            args.protocol
                .default_port(),
        ),
        host,
        family: address_family(args.ipv4, args.ipv6, args.source)?,
        source: Source {
            ip: args.source,
            port: args.source_port,
        },
        timeout: Duration::from_secs(args.timeout),
        skip_verify: args.skip_verify,
    };
    info!(
        "pinging {} via {}",
        target.addr,
        args.protocol
            .sip_transport()
    );

    match args.protocol {
        Protocol::Udp => ping_udp(&target),
        Protocol::Tcp => ping_tcp(&target),
        Protocol::Tls => ping_tls(&target),
        Protocol::Ws => ping_ws(&target),
    }
}

fn main() {
    let args = Args::parse();
    init_tracing(args.verbose);

    match run(&args) {
        Ok((response, elapsed)) => {
            let status = status_line(&response);
            let ms = elapsed.as_secs_f64() * 1000.0;
            println!("{}: {status} time={ms:.2}ms", args.host);
            if !status.starts_with("SIP/2.0 200 ") {
                process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("{}: {e:#}", args.host);
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sip_uri::{SipUri, UriParse};

    const HOSTS: &[(&str, &str, &str, &str)] = &[
        // input, URI hostport, connect address, TLS name
        (
            "2001:db8::68",
            "[2001:db8::68]",
            "[2001:db8::68]:5060",
            "2001:db8::68",
        ),
        (
            "2001:db8:0:1:2:3:4:5",
            "[2001:db8:0:1:2:3:4:5]",
            "[2001:db8:0:1:2:3:4:5]:5060",
            "2001:db8:0:1:2:3:4:5",
        ),
        (
            "[2001:db8::68]",
            "[2001:db8::68]",
            "[2001:db8::68]:5060",
            "2001:db8::68",
        ),
        (
            "[2001:db8::68]:5080",
            "[2001:db8::68]:5080",
            "[2001:db8::68]:5080",
            "2001:db8::68",
        ),
        ("192.0.2.68", "192.0.2.68", "192.0.2.68:5060", "192.0.2.68"),
        (
            "192.0.2.68:5080",
            "192.0.2.68:5080",
            "192.0.2.68:5080",
            "192.0.2.68",
        ),
        (
            "sip.example.com",
            "sip.example.com",
            "sip.example.com:5060",
            "sip.example.com",
        ),
        (
            "sip.example.com:5080",
            "sip.example.com:5080",
            "sip.example.com:5080",
            "sip.example.com",
        ),
    ];

    #[test]
    fn host_forms() {
        for &(input, uri, connect, name) in HOSTS {
            let host: HostPort = input
                .parse()
                .unwrap();
            assert_eq!(host.to_string(), uri, "{input}");
            assert_eq!(host.connect_addr(5060), connect, "{input}");
            assert_eq!(host.server_name(), name, "{input}");
        }
    }

    #[test]
    fn host_rejects() {
        for input in [
            "[2001:db8::68",
            "[2001:db8::68]5080",
            "[192.0.2.68]",
            "host:sip",
            ":5060",
            "1:2:3:5060",
            "",
        ] {
            assert!(
                input
                    .parse::<HostPort>()
                    .is_err(),
                "{input:?} accepted"
            );
        }
    }

    fn between<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
        let from = s
            .find(start)
            .unwrap()
            + start.len();
        let to = from
            + s[from..]
                .find(end)
                .unwrap();
        &s[from..to]
    }

    #[test]
    fn request_uris_are_rfc3261() {
        for protocol in [Protocol::Udp, Protocol::Tcp, Protocol::Tls] {
            for &(input, ..) in HOSTS {
                let host: HostPort = input
                    .parse()
                    .unwrap();
                let request = build_sip_options(protocol, "[2001:db8::65]:5060", &host);
                let request_uri = between(&request, "OPTIONS ", " SIP/2.0\r\n");
                let to_uri = between(&request, "\r\nTo: <", ">\r\n");
                for uri in [request_uri, to_uri] {
                    if let Err(e) = SipUri::parse_strict(uri) {
                        panic!("{input} over {protocol}: {uri:?}: {e}");
                    }
                }
            }
        }
    }
}
