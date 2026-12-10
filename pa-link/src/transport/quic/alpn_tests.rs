//! QUIC 上必须协商出 ALPN `pa-link/1`。
//!
//! 一共两道关：
//! 1. rustls 0.23 在 QUIC 下协商不出 ALPN 就让握手失败：服务端只要配了 ALPN、或者客户端提供了 ALPN，选不出共同的
//!    就回 `no_application_protocol`（RFC 9001 §8.1；rustls 0.23.46 `server/hs.rs`、`client/hs.rs`）；
//! 2. 握手成功以后 [`check_alpn`] 再核对一次（服务端在 `node::accept` 的 `quic_serve`，客户端在 `QuicEp::connect`）。
//!
//! 原先以为「客户端根本不提供 ALPN 时，只有 `check_alpn` 这一处在查」，对 rustls 0.23 不成立：生产的服务端配了
//! ALPN，第 1 道就挡住了，`quic_serve` 里那次 `check_alpn` 在现在的依赖下走不到（去掉它的变异没有测试能抓到）。
//! 所以分两条测：第一条拿生产的服务端配置，断言不带 ALPN、带别的 ALPN 的客户端握手本身失败（去掉服务端的
//! `alpn_protocols` 就挂）；第二条两端都用自己配的、能握手成功的配置，断言 `check_alpn` 只认 `pa-link/1`。

use super::*;

fn client_cfg(alpn: &[&[u8]]) -> ClientConfig {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier))
        .with_no_client_auth();
    tls.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let mut cc = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    cc.transport_config(transport_config(false));
    cc
}

/// 和生产的 `server_config` 一样，只是 ALPN 由用例给（生产的固定是 `pa-link/1`）。
fn server_cfg(alpn: &[&[u8]]) -> ServerConfig {
    let ck = rcgen::generate_simple_self_signed(vec![QUIC_SNI.to_string()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    tls.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let mut sc = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    sc.transport_config(transport_config(true));
    sc
}

fn lo() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// 从 `client` 拨 `server` 一次，返回（客户端、服务端）各自的握手结果。服务端照 `quic_serve` 的顺序：`accept` 再等握手。
async fn handshake(
    client: &Endpoint,
    cc: ClientConfig,
    server: &Endpoint,
) -> (Result<Connection, quinn::ConnectionError>, Result<Connection, String>) {
    let addr = server.local_addr().unwrap();
    let ep = server.clone();
    let srv = tokio::spawn(async move {
        let inc = ep.accept().await.ok_or("endpoint closed")?;
        inc.accept().map_err(|e| e.to_string())?.await.map_err(|e| e.to_string())
    });
    let c = client.connect_with(cc, addr, QUIC_SNI).unwrap().await;
    let s = tokio::time::timeout(Duration::from_secs(5), srv).await.expect("server side settles").unwrap();
    (c, s)
}

/// 生产的服务端配置（[`QuicEp`]）：客户端不带 ALPN、或者只带别的 ALPN，握手本身就失败，错误是 TLS 的
/// `no_application_protocol`（QUIC 错误码 `0x178`）；服务端也拿不到连接。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_server_rejects_client_without_pa_link_alpn() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let server = QuicEp::bind(lo(), &Limits::default()).unwrap();
        let client = Endpoint::client(lo()).unwrap();
        for (case, alpn) in [("no ALPN", &[][..]), ("other ALPN", &[b"h3".as_slice()][..])] {
            let (c, s) = handshake(&client, client_cfg(alpn), &server.endpoint).await;
            match &c {
                Err(quinn::ConnectionError::ConnectionClosed(close)) => {
                    assert_eq!(close.error_code, quinn::TransportErrorCode::crypto(0x78), "{case}: {close}")
                }
                other => panic!("{case}: handshake must fail with no_application_protocol, got {other:?}"),
            }
            assert!(s.is_err(), "{case}: server side must not get a connection");
        }
        // 对照：带 `pa-link/1` 的照常握手，两端 `check_alpn` 都过
        let (c, s) = handshake(&client, client_cfg(&[ALPN]), &server.endpoint).await;
        check_alpn(&c.expect("client handshake")).expect("client alpn");
        check_alpn(&s.expect("server handshake")).expect("server alpn");
    })
    .await
    .unwrap();
}

/// [`check_alpn`] 只认 `pa-link/1`：两端都不配 ALPN（rustls 放行，协商结果是没有 ALPN）、两端都配别的 ALPN，握手都能
/// 成功，`check_alpn` 在两端都拒绝；两端都配 `pa-link/1` 才过。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_alpn_accepts_only_pa_link_alpn() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let client = Endpoint::client(lo()).unwrap();
        let cases: [(&str, &[&[u8]], bool); 3] = [("no ALPN", &[], false), ("other ALPN", &[b"x/1"], false), ("pa-link/1", &[ALPN], true)];
        for (case, alpn, ok) in cases {
            let server = Endpoint::server(server_cfg(alpn), lo()).unwrap();
            let (c, s) = handshake(&client, client_cfg(alpn), &server).await;
            let (c, s) = (
                c.unwrap_or_else(|e| panic!("{case}: client handshake {e}")),
                s.unwrap_or_else(|e| panic!("{case}: server handshake {e}")),
            );
            assert_eq!(check_alpn(&c).is_ok(), ok, "{case}: client side");
            assert_eq!(check_alpn(&s).is_ok(), ok, "{case}: server side");
            server.close(VarInt::from_u32(0), b"");
        }
    })
    .await
    .unwrap();
}
