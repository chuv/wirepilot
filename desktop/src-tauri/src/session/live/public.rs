//! Two loopback listeners share one publication decision. The private listener
//! is the stable endpoint guarded by ProxyBridge. The user-facing port accepts
//! ordinary mixed HTTP/SOCKS5 and can be closed independently.
use super::datagrams;
use super::{Listener, Result, sockets};
use crate::traffic;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread;
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::{Semaphore, oneshot, watch},
};
const FAILED: &str = "publish_failed";

// The provider and worker must change atomically, including for UDP
// associations that outlive a provider switch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Exit {
    pub(super) listener: Listener,
    pub(super) provider: uuid::Uuid,
}
pub(super) type Target = watch::Receiver<Option<Exit>>;

pub(super) struct Public {
    pub(super) port: u16,
    #[cfg(target_os = "macos")]
    reserve: Option<TcpListener>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

pub(super) struct Front {
    socket: Public,
    active: watch::Sender<Option<Exit>>,
}

impl Front {
    #[cfg(target_os = "macos")]
    pub(super) fn reserve(&self) -> Result<std::os::fd::OwnedFd> {
        self.socket
            .reserve
            .as_ref()
            .ok_or(FAILED)?
            .try_clone()
            .map(Into::into)
            .map_err(|_| FAILED)
    }

    pub(super) fn open(port: u16) -> Result<Self> {
        let (active, receiver) = watch::channel(None);
        Ok(Self {
            socket: Public::listen(port, receiver, true)?,
            active,
        })
    }
    pub(super) fn listener(&self) -> Listener {
        Listener {
            pid: std::process::id(),
            port: self.socket.port,
        }
    }
    pub(super) fn publish(&self, port: u16) -> Result<Public> {
        if self.socket.port == port
            || self
                .active
                .borrow()
                .is_some_and(|p| p.listener.port == port)
        {
            return Err("port_in_use");
        }
        Public::listen(port, self.active.subscribe(), false)
    }
    pub(super) fn select(&self, next: Option<Exit>) {
        // send_if_modified stores the value even before the first connection.
        self.active.send_if_modified(|current| {
            if *current == next {
                return false;
            }
            *current = next;
            true
        });
    }
}

// Check the accepted socket as well as the listener before sending
// application bytes or opening an associated UDP socket.
pub(super) async fn worker(owner: Listener) -> std::io::Result<TcpStream> {
    let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, owner.port);
    let server = TcpStream::connect(endpoint).await?;
    #[cfg(windows)]
    if datagrams::peer_pid(&server).await? != owner.pid {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(target_os = "macos")]
    {
        let local = server.local_addr()?;
        let mut accepted = false;
        for delay in [0, 1, 3, 10, 25, 50] {
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if sockets::owns_connection(owner.pid, owner.port, local.port()).unwrap_or(false) {
                accepted = true;
                break;
            }
        }
        if !accepted {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    }
    if !tokio::task::spawn_blocking(move || sockets::owns_listener(owner.pid, owner.port)).await?? {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(server)
}

// Count completed writes even on a later reset, cancellation or partial
// write. The same byte is never counted again on read or on the worker leg.
struct Counted<'a, T> {
    stream: T,
    meter: &'a traffic::Meter,
    outbound: bool,
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = written {
            self.meter.add(self.outbound, n);
        }
        written
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn explicit_app(client: &TcpStream) -> Option<String> {
    let peer = client.peer_addr().ok()?;
    let local = client.local_addr().ok()?;
    // Queue bursts on the async runtime, never hundreds of OS threads
    // blocked on libproc. A timed-out syscall keeps its slot until it exits.
    static LOOKUPS: Semaphore = Semaphore::const_new(4);
    let lookup = async {
        let permit = LOOKUPS.acquire().await.ok()?;
        tokio::task::spawn_blocking(move || {
            let _slot = permit;
            #[cfg(windows)]
            {
                let mut image = crate::system::client_lookup()?;
                image(datagrams::client_pid(peer, local)?)
            }
            #[cfg(target_os = "macos")]
            {
                sockets::client_image(peer.port(), local.port())?
                    .into_os_string()
                    .into_string()
                    .ok()
            }
        })
        .await
        .ok()?
    };
    tokio::time::timeout(Duration::from_millis(45), lookup)
        .await
        .ok()?
}

// ProxyBridge waits for the CONNECT reply. Relay that preamble outside
// the counters. A coalesced server greeting belongs to the application.
async fn reply(
    server: &mut (impl AsyncRead + Unpin),
    client: &mut (impl AsyncWrite + Unpin),
    socks: bool,
) -> io::Result<usize> {
    let mut buf = [0; 4096];
    let (n, payload) = if socks {
        server.read_exact(&mut buf[..5]).await?;
        let n = match buf[3] {
            1 => 10,
            3 => 7 + usize::from(buf[4]),
            4 => 22,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        server.read_exact(&mut buf[5..n]).await?;
        (n, 0)
    } else {
        let mut n: usize = 0;
        loop {
            let start = n.saturating_sub(3);
            let read = server.read(&mut buf[n..]).await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            n += read;
            if let Some(i) = buf[start..n].windows(4).position(|w| w == b"\r\n\r\n") {
                break (n, n - start - i - 4);
            }
        }
    };
    client.write_all(&buf[..n]).await?;
    Ok(payload)
}

async fn forward(client: TcpStream, mut target: Target, private: bool) {
    let (mut client, connect, app) = if private {
        #[cfg(target_os = "macos")]
        use super::mac_relay::admit;
        #[cfg(windows)]
        use super::win_relay::admit;
        let Some((client, req, app)) = admit(client, target.clone()).await else {
            return;
        };
        (client, Some(req), Some(app))
    } else {
        (client, None, None)
    };
    // Never replay data accepted before a switch on a different exit.
    if !matches!(target.has_changed(), Ok(false)) {
        return;
    }
    let Some(exit) = *target.borrow() else {
        return;
    };
    let pipe = async {
        // Overlap best-effort explicit client attribution with the existing
        // worker owner check. Intercepted traffic never scans for an owner.
        let (Ok(mut server), app) = tokio::join!(worker(exit.listener), async {
            if private {
                app
            } else {
                explicit_app(&client).await
            }
        }) else {
            return;
        };
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        let meter = traffic::meter(exit.provider, app.as_deref());
        if let Some(req) = connect {
            let result = if req[0] == 5 {
                datagrams::connect_tcp(&mut server, &req).await
            } else {
                server.write_all(&req).await
            };
            if result.is_err() {
                return;
            }
            let Ok(payload) = reply(&mut server, &mut client, req[0] == 5).await else {
                return;
            };
            meter.add(false, payload);
        }
        let mut up = Counted {
            stream: server,
            meter: &meter,
            outbound: true,
        };
        let mut down = Counted {
            stream: client,
            meter: &meter,
            outbound: false,
        };
        let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
    };
    tokio::select! {
        biased;
        _=target.changed()=>(),
        _=pipe=>(),
    }
}

impl Public {
    fn listen(port: u16, target: Target, private: bool) -> Result<Self> {
        if port < 1024 || matches!(port, 34010 | 34011) {
            return Err("invalid_port");
        }
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|_| "port_in_use")?;
        socket.set_nonblocking(true).map_err(|_| FAILED)?;
        #[cfg(target_os = "macos")]
        let reserve = private
            .then(|| socket.try_clone())
            .transpose()
            .map_err(|_| FAILED)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| FAILED)?;
        let listener = {
            let _ctx = runtime.enter();
            tokio::net::TcpListener::from_std(socket).map_err(|_| FAILED)?
        };
        let (stop, closed) = oneshot::channel();
        let worker = thread::Builder::new()
            .name(if private { "bridge-gateway" } else { "proxy" }.into())
            .spawn(move || {
                runtime.spawn(async move {
                    let slots = Arc::new(Semaphore::new(if private { 1024 } else { 512 }));
                    loop {
                        let Ok(permit) = slots.clone().acquire_owned().await else {
                            break;
                        };
                        let Ok((client, remote)) = listener.accept().await else {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        if remote.ip() != Ipv4Addr::LOCALHOST {
                            continue;
                        }
                        let mut next = target.clone();
                        // Receivers cloned from the accept loop begin at the
                        // current generation, not the loop's original one.
                        let _ = *next.borrow_and_update();
                        tokio::spawn(async move {
                            let _permit = permit;
                            forward(client, next, private).await;
                        });
                    }
                });
                let _ = runtime.block_on(closed);
            })
            .map_err(|_| FAILED)?;
        Ok(Self {
            port,
            #[cfg(target_os = "macos")]
            reserve,
            stop: Some(stop),
            worker: Some(worker),
        })
    }
}
impl Drop for Public {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn count_only_completed_writes_excluding_connect_preambles() {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let meter = traffic::Meter::isolated();
                let (mut client, mut peer) = tokio::io::duplex(128);
                let mut http = b"HTTP/1.1 200 OK\r\n\r\nhello".as_slice();
                let n = reply(&mut http, &mut client, false).await.unwrap();
                assert_eq!(n, 5);
                meter.add(false, n);
                let mut socks = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00hello".as_slice();
                assert_eq!(reply(&mut socks, &mut client, true).await.unwrap(), 0);
                assert_eq!(socks, b"hello");
                let mut down = Counted {
                    stream: client,
                    meter: &meter,
                    outbound: false,
                };
                down.write_all(socks).await.unwrap();
                drop(down);
                let mut all = vec![];
                peer.read_to_end(&mut all).await.unwrap();
                assert!(all.ends_with(b"hello"));
                let (server, worker) = tokio::io::duplex(2);
                let mut up = Counted {
                    stream: server,
                    meter: &meter,
                    outbound: true,
                };
                assert_eq!(up.write(b"abcdef").await.unwrap(), 2);
                drop(worker);
                assert!(up.write(b"cdef").await.is_err());
                assert_eq!(meter.counts(), (2, 10));
            });
    }

    #[test]
    #[ignore = "manual comparison of the two in-memory forwarding loops"]
    fn traffic_copy_cost() {
        use std::time::Instant;
        const SIZE: u64 = 128 * 1024 * 1024;
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let run = |enabled| {
            rt.block_on(async {
                let meter = traffic::Meter::isolated();
                let (mut app, mut client) = tokio::io::duplex(65536);
                let (mut server, mut worker) = tokio::io::duplex(65536);
                let start = Instant::now();
                let (result, (), n) = tokio::join!(
                    async {
                        if enabled {
                            let mut down = Counted {
                                stream: client,
                                meter: &meter,
                                outbound: false,
                            };
                            let mut up = Counted {
                                stream: server,
                                meter: &meter,
                                outbound: true,
                            };
                            tokio::io::copy_bidirectional(&mut down, &mut up).await
                        } else {
                            tokio::io::copy_bidirectional(&mut client, &mut server).await
                        }
                    },
                    async {
                        let buf = [1; 8192];
                        for _ in 0..SIZE / 8192 {
                            app.write_all(&buf).await.unwrap();
                        }
                        app.shutdown().await.unwrap();
                    },
                    async {
                        worker.shutdown().await.unwrap();
                        tokio::io::copy(&mut worker, &mut tokio::io::sink())
                            .await
                            .unwrap()
                    }
                );
                let duration = start.elapsed();
                assert_eq!(result.unwrap(), (SIZE, 0));
                assert_eq!(n, SIZE);
                assert_eq!(meter.counts().0, if enabled { SIZE } else { 0 });
                duration
            })
        };
        let mut plain = Vec::new();
        let mut metered = Vec::new();
        for i in 0..22 {
            for enabled in [i % 2 == 0, i % 2 != 0] {
                let duration = run(enabled);
                if i >= 3 {
                    if enabled {
                        metered.push(duration)
                    } else {
                        plain.push(duration)
                    }
                }
            }
        }
        plain.sort();
        metered.sort();
        println!(
            "128 MiB synthetic duplex, median of 19: plain {:?}, metered {:?}",
            plain[9], metered[9]
        );
    }

    #[test]
    fn rejects_reserved_ports_before_socket_creation() {
        for n in [0, 80, 34010, 34011] {
            assert!(Front::open(n).is_err());
        }
    }
    #[test]
    fn one_switch_invalidates_both_consumers_and_rejects_reuse() {
        let (active, mut bridge) = watch::channel(None);
        let socket = Public {
            port: 42000,
            #[cfg(target_os = "macos")]
            reserve: None,
            stop: None,
            worker: None,
        };
        let front = Front { socket, active };
        let mut publication = front.active.subscribe();
        let first = Exit {
            listener: Listener {
                port: 42001,
                pid: 1,
            },
            provider: uuid::Uuid::from_u128(1),
        };
        let second = Exit {
            listener: Listener {
                port: 42002,
                pid: 2,
            },
            provider: uuid::Uuid::from_u128(2),
        };
        front.select(Some(first));
        assert_eq!(*bridge.borrow_and_update(), Some(first));
        assert_eq!(*publication.borrow_and_update(), Some(first));
        assert!(front.publish(42000).is_err());
        assert!(front.publish(first.listener.port).is_err());
        front.select(Some(first));
        assert!(!bridge.has_changed().unwrap());
        front.select(Some(second));
        assert!(bridge.has_changed().unwrap() && publication.has_changed().unwrap());
        front.select(Some(first));
        assert!(bridge.has_changed().unwrap());
        front.select(None);
        assert!(publication.borrow().is_none() && bridge.borrow().is_none());
    }
}
