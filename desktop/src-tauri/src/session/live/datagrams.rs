//! Stable SOCKS5 UDP ASSOCIATE for the private ProxyBridge listener.
//! One client TCP control connection owns one loopback datagram endpoint.
//! Only the upstream association is replaced when the active provider changes.
#[cfg(any(test, target_os = "macos"))]
mod dns;

use super::Listener;
use super::public::{Exit, Target};
#[cfg(windows)]
use crate::session::windows;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
#[cfg(test)]
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_TCP_STATE_ESTAB, MIB_TCPROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const HELLO: [u8; 3] = [5, 1, 0];
const ACCEPT: [u8; 2] = [5, 0];
const ASSOCIATE: [u8; 10] = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
const HANDSHAKE: Duration = Duration::from_secs(2);
const RETRY: Duration = Duration::from_millis(80);
const BUFFER: usize = 65535;

// Aggregate only transitions and packet counts. Never log the payload,
// a destination, port, PID or per-application data.
static SENT: AtomicU64 = AtomicU64::new(0);
static RECEIVED: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static OPEN_FAILED: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);

pub(super) fn take_counts() -> [u64; 5] {
    [&SENT, &RECEIVED, &REFUSED, &OPEN_FAILED, &DROPPED].map(|n| n.swap(0, Relaxed))
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn loopback(addr: SocketAddr) -> io::Result<SocketAddrV4> {
    match addr {
        SocketAddr::V4(a) if *a.ip() == LOCAL && a.port() != 0 => Ok(a),
        _ => Err(denied()),
    }
}

#[cfg(windows)]
fn owner(rows: &[MIB_TCPROW_OWNER_PID], peer: SocketAddrV4, local: SocketAddrV4) -> Option<u32> {
    // Inspect the reverse half of the established loopback pair, not just
    // the listener. A PID change between checking and connecting must fail.
    let mut matched = rows.iter().filter(|row| {
        row.dwState == MIB_TCP_STATE_ESTAB as u32
            && row.dwLocalAddr.to_ne_bytes() == peer.ip().octets()
            && row.dwRemoteAddr.to_ne_bytes() == local.ip().octets()
            && u16::from_be(row.dwLocalPort as u16) == peer.port()
            && u16::from_be(row.dwRemotePort as u16) == local.port()
    });
    let pid = matched.next()?.dwOwningPid;
    (pid != 0 && matched.next().is_none()).then_some(pid)
}

#[cfg(windows)]
fn udp_owned(rows: &[MIB_UDPROW_OWNER_PID], port: u16, pid: u32) -> bool {
    if pid == 0 || port == 0 {
        return false;
    }
    let mut found = false;
    for r in rows {
        if u16::from_be(r.dwLocalPort as u16) == port
            && (r.dwLocalAddr == 0 || r.dwLocalAddr.to_ne_bytes() == LOCAL.octets())
        {
            if r.dwOwningPid != pid {
                return false;
            }
            found = true;
        }
    }
    found
}

#[cfg(windows)]
pub(super) fn client_pid(peer: SocketAddr, local: SocketAddr) -> Option<u32> {
    owner(
        &windows::tcp_rows(TCP_TABLE_OWNER_PID_ALL).ok()?,
        loopback(peer).ok()?,
        loopback(local).ok()?,
    )
}

#[cfg(windows)]
pub(super) async fn peer_pid(stream: &TcpStream) -> io::Result<u32> {
    let peer = loopback(stream.peer_addr()?)?;
    let local = loopback(stream.local_addr()?)?;
    tokio::task::spawn_blocking(move || {
        owner(&windows::tcp_rows(TCP_TABLE_OWNER_PID_ALL)?, peer, local).ok_or_else(denied)
    })
    .await?
}

fn endpoint(reply: [u8; 10]) -> io::Result<SocketAddrV4> {
    if reply[..4] != [5, 0, 0, 1] {
        return Err(invalid());
    }
    let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    if !(ip == LOCAL || ip.is_unspecified()) || port == 0 {
        return Err(denied());
    }
    Ok(SocketAddrV4::new(LOCAL, port))
}

fn success(port: u16) -> [u8; 10] {
    let [high, low] = port.to_be_bytes();
    [5, 0, 0, 1, 127, 0, 0, 1, high, low]
}

async fn expect(reader: &mut (impl AsyncRead + Unpin), want: &[u8]) -> io::Result<()> {
    let mut bytes = [0u8; 10];
    let actual = bytes.get_mut(..want.len()).ok_or_else(invalid)?;
    reader.read_exact(actual).await?;
    if actual != want {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
async fn negotiate_client(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> io::Result<()> {
    expect(stream, &HELLO).await?;
    stream.write_all(&ACCEPT).await?;
    expect(stream, &ASSOCIATE).await
}

// The private extension already authenticated. Negotiate a separate
// connection to the verified worker without exposing the session marker.
pub(super) async fn connect_tcp(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: &[u8],
) -> io::Result<()> {
    timeout(HANDSHAKE, async {
        stream.write_all(&HELLO).await?;
        expect(stream, &ACCEPT).await?;
        stream.write_all(request).await
    })
    .await?
}

async fn negotiate_backend(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<SocketAddrV4> {
    stream.write_all(&HELLO).await?;
    expect(stream, &ACCEPT).await?;
    stream.write_all(&ASSOCIATE).await?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await?;
    endpoint(reply)
}

#[cfg(windows)]
async fn relay_pid(stream: &TcpStream) -> io::Result<u32> {
    // At startup these two tables need not become visible in the same tick.
    // ProxyBridge binds UDP/34011 before opening the first TCP association.
    // No provider PID or remote endpoint is needed to validate this side.
    for delay in [0, 10, 20, 40, 80, 150] {
        if delay != 0 {
            sleep(Duration::from_millis(delay)).await;
        }
        if let Ok(pid) = peer_pid(stream).await
            && tokio::task::spawn_blocking(move || {
                windows::udp_rows().is_ok_and(|r| udp_owned(&r, 34011, pid))
            })
            .await?
        {
            return Ok(pid);
        }
    }
    Err(denied())
}

async fn accept(stream: &mut TcpStream) -> io::Result<Frontend> {
    #[cfg(windows)]
    let pid = relay_pid(stream).await?;
    // Both private gateways have already authenticated the UDP request.
    let data = UdpSocket::bind((LOCAL, 0)).await?;
    stream
        .write_all(&success(data.local_addr()?.port()))
        .await?;
    Ok(Frontend {
        data,
        #[cfg(windows)]
        pid,
        client: None,
    })
}

struct Backend {
    control: TcpStream,
    data: UdpSocket,
    address: SocketAddrV4,
}

async fn connect(target: Listener) -> io::Result<Backend> {
    #[cfg(windows)]
    if !tokio::task::spawn_blocking(move || windows::owns_listener(target.pid, target.port))
        .await??
    {
        return Err(denied());
    }
    let mut control = super::public::worker(target).await?;
    let address = negotiate_backend(&mut control).await?;
    if !tokio::task::spawn_blocking(move || {
        #[cfg(windows)]
        {
            windows::udp_rows().is_ok_and(|r| udp_owned(&r, address.port(), target.pid))
        }
        #[cfg(target_os = "macos")]
        {
            super::sockets::owns_udp(target.pid, address.port()).unwrap_or(false)
        }
    })
    .await?
    {
        return Err(denied());
    }
    let data = UdpSocket::bind((LOCAL, 0)).await?;
    data.connect(address).await?;
    Ok(Backend {
        control,
        data,
        address,
    })
}

// ProxyBridge uses only IPv4/IPv6 literals and unfragmented datagrams.
// Keep the full SOCKS header, including the original destination, untouched.
fn header_len(packet: &[u8]) -> Option<usize> {
    let header = match packet {
        [0, 0, 0, 1, ..] => 10,
        [0, 0, 0, 4, ..] => 22,
        _ => return None,
    };
    (packet.get(header - 2..header)? != [0, 0]).then_some(header)
}

fn valid(packet: &[u8]) -> bool {
    header_len(packet).is_some()
}

// Never wait for I/O under the watch lock. A rapid A -> None -> A transition
// with an identical PID and port is still a new generation.
fn current_io<T>(
    epoch: &Target,
    expected: Option<Exit>,
    action: impl FnOnce() -> io::Result<T>,
) -> io::Result<Option<T>> {
    let value = epoch.borrow();
    if value.has_changed() || *value != expected || epoch.has_changed().is_err() {
        return Ok(None);
    }
    match action() {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e),
    }
}

struct Frontend {
    data: UdpSocket,
    #[cfg(windows)]
    pid: u32,
    client: Option<SocketAddrV4>,
}

impl Frontend {
    // The authenticated control connection owns a fresh local port.
    // Verify the reverse UDP socket before sending even a local reply.
    #[cfg(target_os = "macos")]
    async fn pin_extension(&mut self, peer: SocketAddrV4) -> io::Result<bool> {
        if let Some(client) = self.client {
            return Ok(client == peer);
        }
        let relay = self.data.local_addr()?.port();
        if !tokio::task::spawn_blocking(move || {
            super::sockets::extension_udp(peer.port(), relay).unwrap_or(false)
        })
        .await?
        {
            return Ok(false);
        }
        self.data.connect(peer).await?;
        self.client = Some(peer);
        Ok(true)
    }

    #[cfg(target_os = "macos")]
    async fn reply_dns(&self, epoch: &Target, expected: Exit, packet: &mut [u8]) -> io::Result<()> {
        if let Some(size) = dns::reply(packet) {
            self.data.writable().await?;
            if current_io(epoch, Some(expected), || {
                self.data.try_send(&packet[..size])
            })? == Some(size)
            {
                return Ok(());
            }
        }
        DROPPED.fetch_add(1, Relaxed);
        Ok(())
    }

    // A DNS-only flow never needs an upstream UDP association. Leave
    // the first non-DNS packet queued for the normal relay.
    #[cfg(target_os = "macos")]
    async fn wait_for_backend(
        &mut self,
        epoch: &Target,
        expected: Exit,
        buf: &mut [u8],
    ) -> io::Result<()> {
        loop {
            let (size, _) = self.data.peek_from(buf).await?;
            if !dns::is_dns(&buf[..size]) {
                return Ok(());
            }
            let Some((size, from)) =
                current_io(epoch, Some(expected), || self.data.try_recv_from(buf))?
            else {
                tokio::task::yield_now().await;
                continue;
            };
            if let Ok(peer) = loopback(from)
                && self.pin_extension(peer).await?
            {
                self.reply_dns(epoch, expected, &mut buf[..size]).await?;
            } else {
                REFUSED.fetch_add(1, Relaxed);
            }
        }
    }

    fn packet(
        &self,
        epoch: &Target,
        expected: Exit,
        backend: &UdpSocket,
        outbound: bool,
        buf: &mut [u8],
    ) -> io::Result<Option<(usize, SocketAddrV4)>> {
        // Recheck the generation after readiness but before consuming a
        // datagram. The previous loop must not eat the first new STUN packet.
        let result = if outbound {
            current_io(epoch, Some(expected), || self.data.try_recv_from(buf))?
                .and_then(|(size, from)| loopback(from).ok().map(|peer| (size, peer)))
        } else {
            current_io(epoch, Some(expected), || backend.try_recv(buf))?.zip(self.client)
        };
        Ok(result
            .filter(|&(n, peer)| valid(&buf[..n]) && self.client.is_none_or(|old| old == peer)))
    }

    async fn relay(
        &mut self,
        epoch: &Target,
        expected: Exit,
        backend: &UdpSocket,
        dst: SocketAddrV4,
        buf: &mut [u8],
        app: Option<&str>,
    ) -> io::Result<()> {
        let meter = crate::traffic::meter(expected.provider, app);
        let mut observer = crate::system::udp::Observer::default();
        loop {
            let outbound = tokio::select! {
                result=self.data.readable()=>{result?;true},
                result=backend.readable()=>{result?;false},
            };
            let Some((mut size, client)) = self.packet(epoch, expected, backend, outbound, buf)?
            else {
                // Readiness can be spurious. Yield to the watch task on a
                // stale generation even if the old socket stays readable.
                if !matches!(epoch.has_changed(), Ok(false)) {
                    return Ok(());
                }
                continue;
            };
            // Offload socket ownership checks to keep other associations
            // responsive on the single-thread runtime.
            #[cfg(windows)]
            let pid = self.pid;
            if outbound {
                backend.writable().await?
            } else {
                self.data.writable().await?
            }
            #[cfg(windows)]
            let verified = tokio::task::spawn_blocking(move || {
                windows::udp_rows().is_ok_and(|rows| {
                    udp_owned(&rows, client.port(), pid)
                        && udp_owned(&rows, dst.port(), expected.listener.pid)
                })
            })
            .await?;
            #[cfg(target_os = "macos")]
            let verified = tokio::task::spawn_blocking(move || {
                super::sockets::owns_udp(expected.listener.pid, dst.port()).unwrap_or(false)
            })
            .await?
                && self.pin_extension(client).await?;
            if !verified {
                REFUSED.fetch_add(1, Relaxed);
                continue;
            }
            #[cfg(windows)]
            {
                self.client = Some(client);
            }
            #[cfg(target_os = "macos")]
            let mut verified_ip = None;
            // Bound work per direction even for a continuous video stream.
            // A change of destination must trigger a new route check.
            for index in 0..32 {
                if index > 0 {
                    let Some((next, _)) = self.packet(epoch, expected, backend, outbound, buf)?
                    else {
                        break;
                    };
                    size = next;
                }
                #[cfg(target_os = "macos")]
                {
                    // The extension only knows the process when a UDP flow
                    // opens. Each datagram can have a different destination.
                    if outbound && dns::is_dns(&buf[..size]) {
                        self.reply_dns(epoch, expected, &mut buf[..size]).await?;
                        continue;
                    }
                    let Some(ip) = super::mac_relay::destination(&buf[3..size]) else {
                        DROPPED.fetch_add(1, Relaxed);
                        continue;
                    };
                    if verified_ip != Some(ip) {
                        if !tokio::task::spawn_blocking(move || super::mac_relay::default_route(ip))
                            .await?
                        {
                            DROPPED.fetch_add(1, Relaxed);
                            continue;
                        }
                        verified_ip = Some(ip);
                    }
                }
                let sent = current_io(epoch, Some(expected), || {
                    if outbound {
                        backend.try_send(&buf[..size])
                    } else {
                        #[cfg(windows)]
                        {
                            self.data.try_send_to(&buf[..size], SocketAddr::V4(client))
                        }
                        #[cfg(target_os = "macos")]
                        {
                            self.data.try_send(&buf[..size])
                        }
                    }
                })?;
                if sent == Some(size) {
                    // packet() has validated the complete IPv4 or IPv6 header.
                    meter.add(outbound, size - if buf[3] == 1 { 10 } else { 22 });
                    if outbound {
                        observer.sent(app.unwrap_or_default(), &buf[..size]);
                    }
                }
                let counter = match (sent == Some(size), outbound) {
                    (true, true) => &SENT,
                    (true, false) => &RECEIVED,
                    _ => &DROPPED,
                };
                counter.fetch_add(1, Relaxed);
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Step<T> {
    Closed,
    Changed,
    Ready(T),
}

// Keep client control alive across upstream failures and target changes.
// Either end of the session must be able to cancel any pending operation.
async fn step<T>(
    client: &mut (impl AsyncRead + Unpin),
    target: &mut Target,
    task: impl Future<Output = T>,
) -> Step<T> {
    let mut end = [0u8; 1];
    tokio::select! {
        biased;
        _ = client.read(&mut end) => Step::Closed,
        change = target.changed() => if change.is_ok(){Step::Changed}else{Step::Closed},
        result = task => Step::Ready(result),
    }
}

pub(super) async fn serve(mut client: TcpStream, mut target: Target, app: Option<String>) {
    let Ok(Ok(mut front)) = timeout(HANDSHAKE, accept(&mut client)).await else {
        return;
    };
    let mut buf = vec![0; BUFFER];
    // Hold the retired local UDP port until we have bound a different port
    // for the next association. Late replies can never reach its receiver.
    let mut retired = None;
    let mut pause = RETRY;
    loop {
        let active = *target.borrow_and_update();
        let epoch = target.clone();
        let Some(expected) = active.filter(|v| v.listener.pid != 0 && v.listener.port != 0) else {
            pause = RETRY;
            match step(&mut client, &mut target, front.data.readable()).await {
                Step::Closed | Step::Ready(Err(_)) => return,
                Step::Changed => continue,
                Step::Ready(Ok(())) => {
                    if current_io(&epoch, active, || front.data.try_recv_from(&mut buf)).is_err() {
                        return;
                    }
                }
            }
            continue;
        };
        // ProxyBridge can hold hundreds of idle local associations. Do not
        // open a wave of new upstream sockets for them on every handover.
        // Leave the first datagram queued until a verified path is ready.
        #[cfg(target_os = "macos")]
        let pending = front.wait_for_backend(&epoch, expected, &mut buf);
        #[cfg(windows)]
        let pending = front.data.peek_from(&mut buf);
        match step(&mut client, &mut target, pending).await {
            Step::Closed | Step::Ready(Err(_)) => return,
            Step::Changed => continue,
            Step::Ready(Ok(_)) => {}
        }
        let opened = match step(
            &mut client,
            &mut target,
            timeout(HANDSHAKE, connect(expected.listener)),
        )
        .await
        {
            Step::Closed => return,
            Step::Changed => {
                pause = RETRY;
                continue;
            }
            Step::Ready(result) => result,
        };
        if let Ok(Ok(mut backend)) = opened {
            drop(retired.take());
            let mut end = [0u8; 1];
            let start = std::time::Instant::now();
            let run = async {
                tokio::select! {
                    biased;
                    _ = backend.control.read(&mut end) => {},
                    _ = front.relay(&epoch,expected,&backend.data,backend.address,&mut buf,app.as_deref()) => {},
                }
            };
            let changed = match step(&mut client, &mut target, run).await {
                Step::Closed => return,
                Step::Changed => true,
                Step::Ready(()) => false,
            };
            retired = Some(backend.data);
            if changed || start.elapsed() >= Duration::from_secs(2) {
                pause = RETRY;
                continue;
            }
        } else {
            OPEN_FAILED.fetch_add(1, Relaxed);
        }
        // A provider without UDP support must not trigger a busy reconnect
        // loop. An explicit provider change interrupts the delay immediately.
        match step(&mut client, &mut target, sleep(pause)).await {
            Step::Closed => return,
            Step::Changed => pause = RETRY,
            Step::Ready(()) => pause = (pause * 2).min(Duration::from_secs(2)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP_STATE_TIME_WAIT;

    #[test]
    fn client_can_connect_before_any_provider_and_survive_provider_eof() {
        // No real sockets. Simulate an existing control connection and a
        // target that appears, closes, goes offline, then becomes available.
        use std::future::{pending, ready};
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let (pb, mut client) = tokio::io::duplex(16);
                let (tx, mut rx) = watch::channel(None);
                let target = Exit {
                    listener: Listener {
                        port: 42001,
                        pid: 8,
                    },
                    provider: uuid::Uuid::nil(),
                };
                assert_eq!(step(&mut client, &mut rx, ready(())).await, Step::Ready(()));
                tx.send(Some(target)).unwrap();
                assert_eq!(
                    step(&mut client, &mut rx, pending::<()>()).await,
                    Step::Changed
                );
                let (provider, mut server) = tokio::io::duplex(16);
                drop(provider);
                let mut end = [0; 1];
                assert!(matches!(
                    step(&mut client, &mut rx, server.read(&mut end)).await,
                    Step::Ready(Ok(0))
                ));
                tx.send(None).unwrap();
                assert_eq!(step(&mut client, &mut rx, ready(())).await, Step::Changed);
                tx.send(Some(target)).unwrap();
                assert_eq!(step(&mut client, &mut rx, ready(())).await, Step::Changed);
                drop(pb);
                assert_eq!(
                    step(&mut client, &mut rx, pending::<()>()).await,
                    Step::Closed
                );
                let (_pb, mut other) = tokio::io::duplex(16);
                drop(tx);
                assert_eq!(
                    step(&mut other, &mut rx, pending::<()>()).await,
                    Step::Closed
                );
            });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_worker_sees_only_a_fresh_greeting_and_the_numeric_connect() {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                let (mut client, mut worker) = tokio::io::duplex(1);
                let req = [5, 1, 0, 1, 20, 10, 0, 1, 1, 187];
                let (result, ()) = tokio::join!(connect_tcp(&mut client, &req), async {
                    expect(&mut worker, &HELLO).await.unwrap();
                    worker.write_all(&ACCEPT).await.unwrap();
                    expect(&mut worker, &req).await.unwrap();
                });
                result.unwrap();

                let (mut client, mut worker) = tokio::io::duplex(32);
                worker.write_all(&[5, 2]).await.unwrap();
                assert!(connect_tcp(&mut client, &req).await.is_err());
                client.shutdown().await.unwrap();
                let mut sent = Vec::new();
                worker.read_to_end(&mut sent).await.unwrap();
                assert_eq!(sent, HELLO);
            });
    }

    #[test]
    fn client_and_provider_support_fragmented_no_auth_associate_only() {
        // In-memory streams with one byte of capacity force partial reads.
        // No socket, network driver or IP Helper API is used in this test.
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let (mut client, mut server) = tokio::io::duplex(1);
                let (connected, ()) = tokio::join!(negotiate_backend(&mut client), async {
                    negotiate_client(&mut server).await.unwrap();
                    server.write_all(&success(45123)).await.unwrap();
                });
                assert_eq!(connected.unwrap(), SocketAddrV4::new(LOCAL, 45123));
                let (mut client, mut server) = tokio::io::duplex(64);
                client.write_all(&HELLO).await.unwrap();
                let mut connect = ASSOCIATE;
                connect[1] = 1;
                client.write_all(&connect).await.unwrap();
                assert!(negotiate_client(&mut server).await.is_err());
                let (mut client, mut server) = tokio::io::duplex(64);
                client.write_all(&[5, 1, 2]).await.unwrap();
                assert!(negotiate_client(&mut server).await.is_err());
                let (mut client, mut server) = tokio::io::duplex(64);
                server.write_all(&[5, 2]).await.unwrap();
                assert!(negotiate_backend(&mut client).await.is_err());
            });
    }

    #[test]
    fn only_a_concrete_loopback_udp_endpoint_or_ipv4_wildcard_can_be_used() {
        let reply = success(0x1234);
        assert_eq!(reply, [5, 0, 0, 1, 127, 0, 0, 1, 0x12, 0x34]);
        let mut wildcard = reply;
        wildcard[4..8].fill(0);
        assert_eq!(
            endpoint(wildcard).unwrap(),
            SocketAddrV4::new(LOCAL, 0x1234)
        );
        for (index, value) in [(0, 4), (1, 1), (2, 1), (3, 3), (3, 4), (4, 192), (7, 2)] {
            let mut invalid = reply;
            invalid[index] = value;
            assert!(endpoint(invalid).is_err());
        }
        assert!(endpoint(success(0)).is_err());
    }

    #[test]
    fn socks_headers_are_bounded_and_not_rewritten() {
        for (kind, len) in [(1, 10), (4, 22)] {
            let mut frame = vec![0; len];
            frame[3] = kind;
            assert!(!valid(&frame));
            frame[len - 2..].copy_from_slice(&3478u16.to_be_bytes());
            assert!(valid(&frame));
            for n in 0..len {
                assert!(!valid(&frame[..n]));
            }
            frame.extend_from_slice(b"synthetic STUN payload");
            assert!(valid(&frame));
            for i in 0..4 {
                let mut wrong = frame.clone();
                wrong[i] = 3;
                assert!(!valid(&wrong));
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn verify_both_sides_of_the_tcp_pair_and_all_udp_bindings() {
        let peer = SocketAddrV4::new(LOCAL, 52000);
        let local = SocketAddrV4::new(LOCAL, 53000);
        let row = MIB_TCPROW_OWNER_PID {
            dwState: MIB_TCP_STATE_ESTAB as u32,
            dwLocalPort: u32::from(peer.port().to_be()),
            dwRemotePort: u32::from(local.port().to_be()),
            dwOwningPid: 27,
            dwLocalAddr: u32::from_ne_bytes(LOCAL.octets()),
            dwRemoteAddr: u32::from_ne_bytes(LOCAL.octets()),
        };
        assert_eq!(owner(&[row], peer, local), Some(27));
        assert_eq!(owner(&[row], local, peer), None);
        assert_eq!(
            owner(
                &[
                    row,
                    MIB_TCPROW_OWNER_PID {
                        dwOwningPid: 28,
                        ..row
                    }
                ],
                peer,
                local
            ),
            None
        );
        assert_eq!(
            owner(
                &[MIB_TCPROW_OWNER_PID {
                    dwState: MIB_TCP_STATE_TIME_WAIT as u32,
                    ..row
                }],
                peer,
                local
            ),
            None
        );
        let bound = MIB_UDPROW_OWNER_PID {
            dwLocalAddr: row.dwLocalAddr,
            dwLocalPort: row.dwLocalPort,
            dwOwningPid: 27,
        };
        let wildcard = MIB_UDPROW_OWNER_PID {
            dwLocalAddr: 0,
            ..bound
        };
        assert!(udp_owned(&[wildcard], peer.port(), 27));
        assert!(udp_owned(&[bound], peer.port(), 27));
        for other in [0, 28] {
            assert!(!udp_owned(
                &[
                    bound,
                    MIB_UDPROW_OWNER_PID {
                        dwOwningPid: other,
                        ..wildcard
                    }
                ],
                peer.port(),
                27
            ));
        }
        assert!(!udp_owned(&[bound], local.port(), 27));
        assert!(!udp_owned(&[bound], peer.port(), 28));
    }

    #[test]
    fn old_replies_never_cross_a_generation_even_with_the_same_pid_and_port() {
        let first = Exit {
            listener: Listener {
                port: 52000,
                pid: 8,
            },
            provider: uuid::Uuid::nil(),
        };
        let second = Exit {
            listener: Listener {
                port: 52000,
                pid: 9,
            },
            provider: uuid::Uuid::nil(),
        };
        let (tx, mut rx) = watch::channel(Some(first));
        let mut sent = 0;
        let mut send = || {
            sent += 1;
            Ok(1)
        };
        current_io(&rx, Some(first), &mut send).unwrap();
        let stale = rx.clone();
        tx.send(None).unwrap();
        current_io(&stale, Some(first), &mut send).unwrap();
        tx.send(Some(first)).unwrap();
        current_io(&stale, Some(first), &mut send).unwrap();
        rx.borrow_and_update();
        current_io(&rx, Some(first), &mut send).unwrap();
        tx.send(Some(second)).unwrap();
        rx.borrow_and_update();
        current_io(&rx, Some(first), &mut send).unwrap();
        current_io(&rx, Some(second), &mut send).unwrap();
        drop(tx);
        current_io(&rx, Some(second), &mut send).unwrap();
        assert_eq!(sent, 3);
    }

    #[test]
    fn a_stale_discard_loop_cannot_consume_the_first_request_after_activation() {
        let provider = Exit {
            listener: Listener {
                port: 52000,
                pid: 8,
            },
            provider: uuid::Uuid::nil(),
        };
        let (tx, mut rx) = watch::channel(None);
        let stale = rx.clone();
        tx.send(Some(provider)).unwrap();
        let mut queued = Some(42u8);
        assert_eq!(
            current_io(&stale, None, || Ok(queued.take())).unwrap(),
            None
        );
        rx.borrow_and_update();
        assert_eq!(
            current_io(&rx, Some(provider), || Ok(queued.take())).unwrap(),
            Some(Some(42))
        );
    }
}
