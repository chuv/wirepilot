//! Two loopback listeners share one publication decision. The private listener
//! is the stable endpoint guarded by ProxyBridge. The user-facing port accepts
//! ordinary mixed HTTP/SOCKS5 and can be closed independently.
use super::datagrams;
use super::{Listener, Result, sockets};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tokio::{
    net::TcpStream,
    sync::{Semaphore, oneshot, watch},
};
const FAILED: &str = "publish_failed";

type Target = watch::Receiver<Option<Listener>>;

pub(super) struct Public {
    pub(super) port: u16,
    #[cfg(target_os = "macos")]
    reserve: Option<TcpListener>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

pub(super) struct Front {
    socket: Public,
    active: watch::Sender<Option<Listener>>,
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
        if self.socket.port == port || self.active.borrow().is_some_and(|p| p.port == port) {
            return Err("port_in_use");
        }
        Public::listen(port, self.active.subscribe(), false)
    }
    pub(super) fn select(&self, next: Option<Listener>) {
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

async fn forward(client: TcpStream, mut target: Target, private: bool) {
    #[cfg(windows)]
    let mut client = client;
    // The Windows bridge uses HTTP CONNECT and an unauthenticated
    // SOCKS5 UDP control channel checked against its process ID.
    #[cfg(windows)]
    if private {
        let mut first = [0];
        let first_byte =
            tokio::time::timeout(Duration::from_secs(3), client.peek(&mut first)).await;
        if !matches!(first_byte, Ok(Ok(1))) {
            return;
        }
        if first[0] == 5 {
            datagrams::serve(client, target).await;
            return;
        }
        if first[0] != b'C' {
            return;
        }
    }
    #[cfg(target_os = "macos")]
    let (mut client, connect) = if private {
        let Some((client, req)) = super::mac_relay::admit(client, target.clone()).await else {
            return;
        };
        (client, Some(req))
    } else {
        (client, None)
    };
    // Never replay data accepted before a switch on a different exit.
    if !matches!(target.has_changed(), Ok(false)) {
        return;
    }
    let Some(owner) = *target.borrow() else {
        return;
    };
    let pipe = async {
        let Ok(mut server) = worker(owner).await else {
            return;
        };
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        #[cfg(target_os = "macos")]
        if let Some(req) = connect
            && datagrams::connect_tcp(&mut server, req).await.is_err()
        {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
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
        let first = Listener {
            port: 42001,
            pid: 1,
        };
        let second = Listener {
            port: 42002,
            pid: 2,
        };
        front.select(Some(first));
        assert_eq!(*bridge.borrow_and_update(), Some(first));
        assert_eq!(*publication.borrow_and_update(), Some(first));
        assert!(front.publish(42000).is_err());
        assert!(front.publish(first.port).is_err());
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
