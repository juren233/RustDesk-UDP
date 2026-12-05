//! Routed-LAN UDP connectivity checks.
//!
//! RustDesk's legacy LAN shortcut exchanges one TCP address and assumes that the controller can
//! initiate a connection to it. This module instead exchanges private IPv4 candidates over the
//! encrypted rendezvous channel, then sends probes from both ends. It does not rely on broadcast,
//! a shared subnet, or an unsolicited inbound TCP path.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use hbb_common::{
    anyhow::bail,
    config, log,
    rendezvous_proto::UdpLanCandidates,
    tokio::{
        net::UdpSocket,
        select,
        time::{interval, sleep_until, timeout, Duration, Instant},
    },
    AddrMangle, ResultType, Stream,
};

pub const MAX_CANDIDATES: usize = 8;
const PROBE_MAGIC: &[u8; 4] = b"RUL1";
const PROBE_LEN: usize = 13;
const PROBE_REQUEST: u8 = 1;
const PROBE_RESPONSE: u8 = 2;
const PROBE_INTERVAL: Duration = Duration::from_millis(150);

/// Environment-only switches for the serverless prototype. Keeping them out of the persistent
/// RustDesk configuration prevents a test binary from silently changing the installed app's
/// direct-access policy. The controlled side binds the fixed manual port; its listener learns the
/// controller's address and ephemeral source port from the first valid probe.
pub const MANUAL_ENABLE_ENV: &str = "RUSTDESK_UDP_LAN_DIRECT";
pub const MANUAL_LISTEN_ENV: &str = "RUSTDESK_UDP_LAN_DIRECT_LISTEN";
pub const MANUAL_PORT_ENV: &str = "RUSTDESK_UDP_LAN_DIRECT_PORT";
pub const MANUAL_SESSION_ENV: &str = "RUSTDESK_UDP_LAN_DIRECT_SESSION";
pub const MANUAL_DEFAULT_PORT: u16 = 21120;
const MANUAL_DEFAULT_SESSION: u64 = 0x5255_4c31_4449_5245; // "RUL1DIRE"

fn parse_manual_addr(value: &str, default_port: u16) -> Option<SocketAddr> {
    let value = value.trim();
    let addr = if let Ok(ip) = value.parse::<Ipv4Addr>() {
        SocketAddr::new(IpAddr::V4(ip), default_port)
    } else {
        value.parse::<SocketAddr>().ok()?
    };
    match addr {
        SocketAddr::V4(addr)
            if addr.port() != 0
                && addr.ip().is_private()
                && !addr.ip().is_loopback()
                && !addr.ip().is_link_local() =>
        {
            Some(SocketAddr::V4(addr))
        }
        _ => None,
    }
}

fn manual_port() -> u16 {
    std::env::var(MANUAL_PORT_ENV)
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .unwrap_or(MANUAL_DEFAULT_PORT)
}

fn manual_session() -> u64 {
    std::env::var(MANUAL_SESSION_ENV)
        .ok()
        .and_then(|value| {
            let value = value.trim();
            value
                .strip_prefix("0x")
                .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                .or_else(|| value.parse::<u64>().ok())
        })
        .filter(|session| *session != 0)
        .unwrap_or(MANUAL_DEFAULT_SESSION)
}

/// Direct private-IP connections try UDP before the original TCP path by default. Set the enable
/// variable to a false value to opt out. An explicit `:port` overrides MANUAL_DEFAULT_PORT.
pub fn manual_controller_target(peer: &str) -> Option<SocketAddr> {
    if let Ok(enabled) = std::env::var(MANUAL_ENABLE_ENV) {
        if matches!(
            enabled.trim().to_ascii_lowercase().as_str(),
            "0" | "n" | "no" | "false" | "off"
        ) {
            return None;
        }
    }
    parse_manual_addr(peer, manual_port())
}

pub enum ManualListener {
    Passive,
    Active(SocketAddr),
}

/// By default the controlled side listens passively and learns the controller address from its
/// first valid probe. Setting LISTEN to an IPv4 address enables the optional bidirectional mode;
/// setting it to "off" disables UDP while retaining ordinary direct TCP access.
pub fn manual_listener() -> Option<ManualListener> {
    match std::env::var(MANUAL_LISTEN_ENV) {
        Err(std::env::VarError::NotPresent) => Some(ManualListener::Passive),
        Err(std::env::VarError::NotUnicode(_)) => None,
        Ok(value) => {
            if matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "0" | "n" | "no" | "false" | "off"
            ) {
                None
            } else if matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "" | "1" | "y" | "yes" | "true" | "on"
            ) {
                Some(ManualListener::Passive)
            } else {
                parse_manual_addr(&value, manual_port()).map(ManualListener::Active)
            }
        }
    }
}

async fn connect_with_socket(
    socket: Arc<UdpSocket>,
    target: SocketAddr,
    session: u64,
    wait: Duration,
) -> ResultType<(crate::kcp_stream::KcpStream, Stream, SocketAddr)> {
    let peer = negotiate(socket.clone(), vec![target], session, wait).await?;
    crate::punch_udp(socket.clone(), false).await?;
    let (guard, stream) = crate::kcp_stream::KcpStream::connect(socket, wait).await?;
    Ok((guard, stream, peer))
}

async fn accept_with_socket(
    socket: Arc<UdpSocket>,
    target: SocketAddr,
    session: u64,
    wait: Duration,
    kcp_wait: Duration,
) -> ResultType<(crate::kcp_stream::KcpStream, Stream, SocketAddr)> {
    let peer = negotiate(socket.clone(), vec![target], session, wait).await?;
    let init_packet = crate::punch_udp(socket.clone(), true).await?;
    let (guard, stream) =
        crate::kcp_stream::KcpStream::accept(socket, kcp_wait, init_packet).await?;
    Ok((guard, stream, peer))
}

fn request_session(data: &[u8]) -> Option<u64> {
    if data.len() != PROBE_LEN || &data[..4] != PROBE_MAGIC || data[12] != PROBE_REQUEST {
        return None;
    }
    let session = u64::from_le_bytes(data[4..12].try_into().ok()?);
    (session != 0).then_some(session)
}

/// A response can cross with the peer's final probe and leave further probes queued behind it.
/// `punch_udp` must neither mistake those probes for KCP nor leave a peer waiting after a lost
/// response. Some(None) is a stale response; Some(Some(packet)) should be sent to the peer.
pub(crate) fn stale_probe_response(data: &[u8]) -> Option<Option<[u8; PROBE_LEN]>> {
    if data.len() != PROBE_LEN || &data[..4] != PROBE_MAGIC {
        return None;
    }
    let session = u64::from_le_bytes(data[4..12].try_into().ok()?);
    if session == 0 {
        return None;
    }
    match data[12] {
        PROBE_REQUEST => Some(Some(packet(session, PROBE_RESPONSE))),
        PROBE_RESPONSE => Some(None),
        _ => None,
    }
}

async fn accept_passive_with_socket(
    socket: Arc<UdpSocket>,
    wait: Duration,
    kcp_wait: Duration,
    allow_loopback: bool,
) -> ResultType<(crate::kcp_stream::KcpStream, Stream, SocketAddr)> {
    let (peer, session) = timeout(wait, async {
        let mut buf = [0u8; 1500];
        loop {
            let (len, peer) = socket.recv_from(&mut buf).await?;
            let Some(session) = request_session(&buf[..len]) else {
                continue;
            };
            let source_allowed = match peer {
                SocketAddr::V4(addr) => {
                    addr.ip().is_private() || (allow_loopback && addr.ip().is_loopback())
                }
                _ => false,
            };
            if source_allowed {
                return Ok::<_, std::io::Error>((peer, session));
            }
        }
    })
    .await??;
    socket
        .send_to(&packet(session, PROBE_RESPONSE), peer)
        .await?;
    socket.connect(peer).await?;
    let init_packet = crate::punch_udp(socket.clone(), true).await?;
    let (guard, stream) =
        crate::kcp_stream::KcpStream::accept(socket, kcp_wait, init_packet).await?;
    Ok((guard, stream, peer))
}

pub async fn accept_passive() -> ResultType<(crate::kcp_stream::KcpStream, Stream, SocketAddr)> {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, manual_port())).await?);
    accept_passive_with_socket(
        socket,
        Duration::from_secs(60),
        Duration::from_millis(config::CONNECT_TIMEOUT as _),
        false,
    )
    .await
}

pub async fn connect_manual(
    target: SocketAddr,
) -> ResultType<(crate::kcp_stream::KcpStream, Stream, SocketAddr)> {
    // A controller may also have the modified direct-access listener enabled locally. Binding
    // the fixed listening port here would then fail before sending the first probe, producing a
    // TCP-only fallback and no traffic at the peer. Passive direct connections do not need a
    // fixed source port: the controlled side learns this ephemeral address from RUL1.
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?);
    let wait = Duration::from_millis(config::CONNECT_TIMEOUT as _);
    connect_with_socket(socket, target, manual_session(), wait).await
}

pub async fn accept_manual(
    target: SocketAddr,
) -> ResultType<(crate::kcp_stream::KcpStream, Stream, SocketAddr)> {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, manual_port())).await?);
    // Keep sending invitations across ordinary controller retry windows. The outer listener
    // re-evaluates its environment and direct-access switch after each bounded attempt.
    let wait = Duration::from_secs(60);
    accept_with_socket(
        socket,
        target,
        manual_session(),
        wait,
        Duration::from_millis(config::CONNECT_TIMEOUT as _),
    )
    .await
}

/// Build the address list advertised for this connection. The socket must remain bound to this
/// port until KCP takes it over: changing sockets would invalidate every advertised candidate.
pub fn local_candidates(socket: &UdpSocket, session: u64) -> Option<UdpLanCandidates> {
    if session == 0 {
        return None;
    }
    let local = socket.local_addr().ok()?;
    if !local.is_ipv4() || local.port() == 0 {
        return None;
    }

    let mut seen = HashSet::new();
    let mut socket_addrs = Vec::new();
    #[cfg(not(target_os = "ios"))]
    for interface in default_net::get_interfaces() {
        for network in interface.ipv4 {
            let ip = network.addr;
            // This first implementation deliberately handles RFC1918 routed-LAN paths only.
            // Public, loopback, link-local and VPN-only addresses stay on the existing transports.
            if !ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast() {
                continue;
            }
            let addr = SocketAddr::new(IpAddr::V4(ip), local.port());
            if seen.insert(addr) {
                socket_addrs.push(AddrMangle::encode(addr).into());
                if socket_addrs.len() == MAX_CANDIDATES {
                    break;
                }
            }
        }
        if socket_addrs.len() == MAX_CANDIDATES {
            break;
        }
    }
    (!socket_addrs.is_empty()).then_some(UdpLanCandidates {
        session,
        socket_addrs,
        ..Default::default()
    })
}

/// Decode only the private IPv4 candidates this module is willing to probe. AddrMangle's v4 form
/// is at most 16 bytes; rejecting other lengths also avoids its unspecified-address fallback.
pub fn remote_candidates(value: &UdpLanCandidates, expected_session: u64) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    if expected_session == 0 || value.session != expected_session {
        return Vec::new();
    }
    value
        .socket_addrs
        .iter()
        .filter(|encoded| !encoded.is_empty() && encoded.len() <= 16)
        .filter_map(|encoded| match AddrMangle::decode(encoded) {
            SocketAddr::V4(addr)
                if addr.port() != 0
                    && addr.ip().is_private()
                    && !addr.ip().is_loopback()
                    && !addr.ip().is_link_local() =>
            {
                Some(SocketAddr::V4(addr))
            }
            _ => None,
        })
        .filter(|addr| seen.insert(*addr))
        .take(MAX_CANDIDATES)
        .collect()
}

fn packet(session: u64, kind: u8) -> [u8; PROBE_LEN] {
    let mut data = [0u8; PROBE_LEN];
    data[..4].copy_from_slice(PROBE_MAGIC);
    data[4..12].copy_from_slice(&session.to_le_bytes());
    data[12] = kind;
    data
}

fn valid_packet(data: &[u8], session: u64) -> Option<u8> {
    if data.len() != PROBE_LEN || &data[..4] != PROBE_MAGIC {
        return None;
    }
    let received_session = u64::from_le_bytes(data[4..12].try_into().ok()?);
    if received_session != session || session == 0 {
        return None;
    }
    match data[12] {
        PROBE_REQUEST | PROBE_RESPONSE => Some(data[12]),
        _ => None,
    }
}

/// Probe all candidates from both peers. Any valid request is answered before selecting its
/// source. A response has the same 13-byte size as a request, so this cannot amplify traffic.
/// Once selected, the same UDP socket is connected to the winner and handed directly to KCP.
pub async fn negotiate(
    socket: Arc<UdpSocket>,
    candidates: Vec<SocketAddr>,
    session: u64,
    wait: Duration,
) -> ResultType<SocketAddr> {
    if session == 0 || candidates.is_empty() || wait.is_zero() {
        bail!("invalid UDP-LAN connectivity-check parameters");
    }
    let deadline = Instant::now() + wait;
    let mut ticker = interval(PROBE_INTERVAL);
    let mut buf = [0u8; 64];
    loop {
        select! {
            _ = ticker.tick() => {
                for candidate in &candidates {
                    // Unreachable candidates are expected. Keep probing the others until the
                    // common deadline instead of failing the whole attempt on one send error.
                    let _ = socket.send_to(&packet(session, PROBE_REQUEST), candidate).await;
                }
            }
            received = socket.recv_from(&mut buf) => {
                let (size, peer) = received?;
                let Some(kind) = valid_packet(&buf[..size], session) else {
                    continue;
                };
                if kind == PROBE_REQUEST {
                    socket.send_to(&packet(session, PROBE_RESPONSE), peer).await?;
                }
                socket.connect(peer).await?;
                // A final response after connect closes the race where both peers selected on a
                // request at nearly the same time. It is shorter than a KCP header and is ignored
                // if the peer's KCP reader has already started.
                let _ = socket.send(&packet(session, PROBE_RESPONSE)).await;
                log::info!("UDP-LAN candidate selected: {}", peer);
                return Ok(peer);
            }
            _ = sleep_until(deadline) => {
                bail!("UDP-LAN connectivity checks timed out");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_authenticates_session_and_length() {
        let session = 0x1020_3040_5060_7080;
        let request = packet(session, PROBE_REQUEST);
        assert_eq!(valid_packet(&request, session), Some(PROBE_REQUEST));
        assert_eq!(valid_packet(&request, session + 1), None);
        assert_eq!(valid_packet(&request[..PROBE_LEN - 1], session), None);
        let mut invalid = request;
        invalid[12] = 99;
        assert_eq!(valid_packet(&invalid, session), None);
    }

    #[test]
    fn candidates_require_matching_session() {
        let addr: SocketAddr = "192.168.1.157:34567".parse().unwrap();
        let candidates = UdpLanCandidates {
            session: 42,
            socket_addrs: vec![AddrMangle::encode(addr).into()],
            ..Default::default()
        };
        assert_eq!(remote_candidates(&candidates, 42), vec![addr]);
        assert!(remote_candidates(&candidates, 43).is_empty());
    }

    #[tokio::test]
    async fn bilateral_probes_select_the_same_pair() {
        let a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let session = 0x8877_6655_4433_2211;
        let (a_result, b_result) = tokio::join!(
            negotiate(a, vec![b_addr], session, Duration::from_secs(1)),
            negotiate(b, vec![a_addr], session, Duration::from_secs(1)),
        );
        assert_eq!(a_result.unwrap(), b_addr);
        assert_eq!(b_result.unwrap(), a_addr);
    }

    #[test]
    fn manual_addresses_are_private_ipv4_with_valid_ports() {
        assert_eq!(
            parse_manual_addr("192.168.1.157", 21120),
            Some("192.168.1.157:21120".parse().unwrap())
        );
        assert_eq!(
            parse_manual_addr("10.36.1.8:22222", 21120),
            Some("10.36.1.8:22222".parse().unwrap())
        );
        assert_eq!(parse_manual_addr("8.8.8.8", 21120), None);
        assert_eq!(parse_manual_addr("127.0.0.1", 21120), None);
        assert_eq!(parse_manual_addr("192.168.1.157:0", 21120), None);
        assert_eq!(parse_manual_addr("::1", 21120), None);
    }

    #[tokio::test]
    async fn punch_confirmation_and_kcp_run_after_bilateral_probes() {
        use bytes::Bytes;

        let a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let session = 0x1122_3344_5566_7788;
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let client_barrier = barrier.clone();

        let client = async move {
            let (_guard, mut stream, peer) =
                connect_with_socket(a, b_addr, session, Duration::from_secs(5))
                    .await
                    .unwrap();
            assert_eq!(peer, b_addr);
            stream
                .send_bytes(Bytes::from_static(b"udp-lan-request"))
                .await
                .unwrap();
            let response = stream.next_timeout(5000).await.unwrap().unwrap();
            assert_eq!(&response[..], b"udp-lan-response");
            client_barrier.wait().await;
        };
        let controlled = async move {
            let (_guard, mut stream, peer) = accept_with_socket(
                b,
                a_addr,
                session,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(peer, a_addr);
            let request = stream.next_timeout(5000).await.unwrap().unwrap();
            assert_eq!(&request[..], b"udp-lan-request");
            stream
                .send_bytes(Bytes::from_static(b"udp-lan-response"))
                .await
                .unwrap();
            barrier.wait().await;
        };
        tokio::join!(client, controlled);
    }

    #[tokio::test]
    async fn passive_listener_learns_peer_and_runs_kcp_without_configuration() {
        use bytes::Bytes;

        let a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let session = 0x2233_4455_6677_8899;
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let client_barrier = barrier.clone();

        let client = async move {
            let (_guard, mut stream, peer) =
                connect_with_socket(a, b_addr, session, Duration::from_secs(5))
                    .await
                    .unwrap();
            assert_eq!(peer, b_addr);
            stream
                .send_bytes(Bytes::from_static(b"passive"))
                .await
                .unwrap();
            let response = stream.next_timeout(5000).await.unwrap().unwrap();
            assert_eq!(&response[..], b"passive-ok");
            client_barrier.wait().await;
        };
        let controlled = async move {
            let (_guard, mut stream, peer) =
                accept_passive_with_socket(b, Duration::from_secs(5), Duration::from_secs(5), true)
                    .await
                    .unwrap();
            assert_eq!(peer, a_addr);
            let request = stream.next_timeout(5000).await.unwrap().unwrap();
            assert_eq!(&request[..], b"passive");
            stream
                .send_bytes(Bytes::from_static(b"passive-ok"))
                .await
                .unwrap();
            barrier.wait().await;
        };
        tokio::join!(client, controlled);
    }
}
