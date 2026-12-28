//! Match the configured ProxyBridgeCore loopback client. Consume the random
//! rule marker locally. It is not a provider credential or a routing decision.
use super::{datagrams, public::Target, rules};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, PartialEq)]
enum Request {
    Tcp(Vec<u8>),
    Udp,
}

async fn handshake(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Option<(Request, String)> {
    match client.read_u8().await.ok()? {
        5 => {
            let mut hello = [0; 3];
            client.read_exact(&mut hello).await.ok()?;
            if hello != [2, 0, 2] {
                return None;
            }
            client.write_all(&[5, 2]).await.ok()?;
            let mut auth = [0; 37];
            client.read_exact(&mut auth).await.ok()?;
            if auth[..5] != [1, 2, b'w', b'p', 32] {
                return None;
            }
            let app = rules::application(std::str::from_utf8(&auth[5..]).ok()?)?;
            client.write_all(&[1, 0]).await.ok()?;
            let mut req = vec![0; 4];
            client.read_exact(&mut req).await.ok()?;
            let size = match req[..] {
                [5, 1 | 3, 0, 1] => 10,
                [5, 1, 0, 4] => 22,
                [5, 1, 0, 3] => {
                    let len = client.read_u8().await.ok()?;
                    if len == 0 {
                        return None;
                    }
                    req.push(len);
                    7 + usize::from(len)
                }
                _ => return None,
            };
            let start = req.len();
            req.resize(size, 0);
            client.read_exact(&mut req[start..]).await.ok()?;
            if req[1] == 3 {
                return (req[4..] == [0; 6]).then_some((Request::Udp, app));
            }
            Some((Request::Tcp(req), app))
        }
        b'C' => {
            // HTTP CONNECT is used for plans with no UDP relay. The pinned
            // client waits for the reply before sending any application data.
            let mut buf = [0; 2048];
            buf[0] = b'C';
            let mut n = 1;
            while !buf[..n].ends_with(b"\r\n\r\n") {
                let read = client.read(&mut buf[n..]).await.ok()?;
                if read == 0 {
                    return None;
                }
                n += read;
            }
            let mut lines = std::str::from_utf8(&buf[..n]).ok()?.split("\r\n");
            let first = lines.next()?;
            let address = first.strip_prefix("CONNECT ")?.strip_suffix(" HTTP/1.1")?;
            if address.is_empty() || address.bytes().any(|b| b <= 32 || b >= 127) {
                return None;
            }
            let header = lines.find_map(|s| s.strip_prefix("Proxy-Authorization: Basic "))?;
            let bytes = STANDARD.decode(header).ok()?;
            let tag = std::str::from_utf8(&bytes).ok()?.strip_prefix("wp:")?;
            let app = rules::application(tag)?;
            let request =
                format!("{first}\r\nHost: {address}\r\nProxy-Connection: keep-alive\r\n\r\n");
            Some((Request::Tcp(request.into_bytes()), app))
        }
        _ => None,
    }
}

pub(super) async fn admit(
    mut client: TcpStream,
    target: Target,
) -> Option<(TcpStream, Vec<u8>, String)> {
    let (request, app) = tokio::time::timeout(Duration::from_secs(3), handshake(&mut client))
        .await
        .ok()??;
    match request {
        Request::Udp => {
            datagrams::serve(client, target, Some(app)).await;
            None
        }
        Request::Tcp(req) => Some((client, req, app)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wirepilot::Listener;

    #[test]
    fn handshake_identifies_apps_even_after_moves_and_revokes_retired_tags() {
        let inputs = serde_json::from_value(json!([
            {"id": 8, "match":"name", "path":"a.exe", "enabled":true, "target":"proxy"},
            {"id": 1, "match":"name", "path":"b.exe", "enabled":true, "target":"proxy"}
        ]))
        .unwrap();
        let (mut plan, start, _) =
            rules::Plan::build(inputs, Listener { pid: 8, port: 2316 }).unwrap();
        let token = |i: usize| start["rules"][i]["meter"].as_str().unwrap();
        assert_eq!(token(0), token(1));
        assert_ne!(token(0), token(2));
        plan.reorder(8, 2).unwrap();
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let tag = STANDARD.encode(format!("wp:{}",token(0)));
            let http = format!("CONNECT test.invalid:443 HTTP/1.1\r\nHost: test.invalid:443\r\nProxy-Authorization: Basic {tag}\r\nProxy-Connection: keep-alive\r\n\r\n");
            let (mut a, mut b) = tokio::io::duplex(1);
            let (reply, ()) = tokio::join!(handshake(&mut a),async { b.write_all(http.as_bytes()).await.unwrap(); });
            let Some((Request::Tcp(req),app)) = reply else { panic!() };
            assert_eq!(app,"a.exe");
            assert!(!String::from_utf8(req).unwrap().contains("Authorization"));
            for req in [b"\x05\x03\x00\x01\0\0\0\0\0\0".as_slice(),
                b"\x05\x01\x00\x03\x0ctest.invalid\x01\xbb",
                b"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb"] {
                let (mut a, mut b) = tokio::io::duplex(1);
                let (reply, ()) = tokio::join!(handshake(&mut a),async {
                    let mut buf = [0;2];
                    b.write_all(&[5,2,0,2]).await.unwrap();
                    b.read_exact(&mut buf).await.unwrap();
                    assert_eq!(buf,[5,2]);
                    b.write_all(&[1,2,b'w',b'p',32]).await.unwrap();
                    b.write_all(token(2).as_bytes()).await.unwrap();
                    b.read_exact(&mut buf).await.unwrap();
                    assert_eq!(buf,[1,0]);
                    b.write_all(req).await.unwrap();
                });
                let want = if req[1] == 3 { Request::Udp } else { Request::Tcp(req.to_vec()) };
                assert_eq!(reply,Some((want,"b.exe".into())));
            }
            drop(plan);
            assert!(rules::application(token(0)).is_none());
        });
    }
}
