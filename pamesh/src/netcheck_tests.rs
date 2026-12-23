use pa_proto::stun::{MAX_RESP, encode_binding_success, parse_header};

use super::*;

#[test]
fn request_encoding_and_response_parsing() {
    let txid: TxId = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let p20 = encode_padded_binding_request(&txid, 20).unwrap();
    assert_eq!(p20.len(), 20);
    let p64 = encode_padded_binding_request(&txid, 64).unwrap();
    assert_eq!(p64.len(), 64);
    let p548 = encode_padded_binding_request(&txid, 548).unwrap();
    assert_eq!(p548.len(), 548);
    assert!(encode_padded_binding_request(&txid, 21).is_err());
    assert!(encode_padded_binding_request(&txid, 16).is_err());

    let mapped: SocketAddr = "198.51.100.42:54321".parse().unwrap();
    let mut out = [0u8; MAX_RESP];
    let n = encode_binding_success(&txid, mapped, &mut out);
    let (got_tx, resp) = parse_binding_response(&out[..n]).expect("valid stun response");
    assert_eq!(got_tx, txid);
    assert_eq!(resp, StunResp::Success(mapped));

    let mapped6: SocketAddr = "[2001:db8::99]:40000".parse().unwrap();
    let n6 = encode_binding_success(&txid, mapped6, &mut out);
    let (_, resp6) = parse_binding_response(&out[..n6]).expect("valid v6 stun response");
    assert_eq!(resp6, StunResp::Success(mapped6));
}

#[tokio::test]
async fn resolve_stun_list_rejects_none_and_keeps_explicit_literals() {
    assert!(matches!(resolve_stun_list("").await, Err(PameshError::Usage(_))));
    assert!(matches!(resolve_stun_list("none").await, Err(PameshError::Usage(_))));
    assert!(matches!(resolve_stun_list(" NONE ").await, Err(PameshError::Usage(_))));
    assert!(matches!(resolve_stun_list("none, , NoNe,").await, Err(PameshError::Usage(_))));
    assert_eq!(resolve_stun_list("none, 192.0.2.10:3478, NONE").await.unwrap(), vec!["192.0.2.10:3478".parse().unwrap()]);
    let got = resolve_stun_list("192.0.2.10:3478, 198.51.100.20:3478").await.expect("显式字面量列表应可用");
    assert_eq!(got, vec!["192.0.2.10:3478".parse().unwrap(), "198.51.100.20:3478".parse().unwrap()]);
    assert!(got.iter().all(|a| !pa_proto::hub::DEFAULT_STUN_SERVERS.iter().any(|d| d.parse::<SocketAddr>().ok() == Some(*a))));
}

#[tokio::test]
async fn netcheck_runs_against_local_mock_stun_responder() {
    let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_sock.local_addr().unwrap();
    let stop_srv = CancellationToken::new();
    let srv_cancel = stop_srv.clone();
    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        loop {
            tokio::select! {
                _ = srv_cancel.cancelled() => break,
                r = srv_sock.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = r
                        && let Ok(hdr) = parse_header(&buf[..n], 1024)
                        && hdr.typ == BINDING_REQUEST
                    {
                        let mapped = SocketAddr::new(canonical(peer).ip(), peer.port());
                        let mut out = [0u8; MAX_RESP];
                        let len = encode_binding_success(&hdr.txid, mapped, &mut out);
                        let _ = srv_sock.send_to(&out[..len], peer).await;
                    }
                }
            }
        }
    });

    let mut opts = NetcheckOpts::new(vec![srv_addr], ProbeOut::none());
    opts.rate = 10;
    opts.duration = Duration::from_millis(250);
    opts.timeout = Duration::from_millis(500);
    opts.v6 = Some(false);

    let res = run_netcheck(opts, CancellationToken::new()).await.expect("netcheck must succeed");
    stop_srv.cancel();
    let _ = srv_task.await;

    assert!(res.ok, "summary={}", res.summary);
    let srv = &res.summary["servers"][0];
    assert_eq!(srv["loss_pct"], json!(0.0));
    assert!(srv["recv"].as_u64().unwrap() >= 2);
    assert!(!srv["srflx"].as_array().unwrap().is_empty());
    assert!(srv["rtt_ms"]["p50"].is_number());
}
