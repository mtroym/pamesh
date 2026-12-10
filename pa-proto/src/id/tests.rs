use super::*;

#[test]
fn fpr_and_kid_and_debug_short_only() {
    let mut raw = [0u8; 32];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(0x11).wrapping_add(1);
    }
    let fpr = Fpr(raw);
    assert_eq!(fpr.kid(), Kid(raw[..8].try_into().unwrap()));
    let h = fpr.to_hex();
    assert_eq!(h.len(), 64);
    assert_eq!(Fpr::from_hex(&h), Some(fpr));
    // 大写、长度不对、非 hex 均拒绝
    assert_eq!(Fpr::from_hex(&h.to_uppercase()), None);
    assert_eq!(Fpr::from_hex(&h[..62]), None);
    assert_eq!(Fpr::from_hex(&format!("{}zz", &h[..62])), None);
    // Debug 只打印短指纹，不打印后半段完整 hex
    let s = fpr.short();
    assert_eq!(s.len(), 19);
    assert_eq!(format!("{fpr:?}"), format!("Fpr({s})"));
    assert!(!format!("{fpr:?}").contains(&h[16..]));
}

#[test]
fn net_genesis_and_prefix_helpers() {
    let mut g = [0u8; 32];
    g[..8].copy_from_slice(&[0x3f, 0xa9, 0xc2, 0x1b, 0x0d, 0x7e, 0x4a, 0x55]);
    let genesis = NetGenesis(g);
    assert_eq!(genesis.net_id(), "3fa9c21b0d7e4a55");
    assert_eq!(conv_prefix(&genesis), "3fa9c21b0d7e4a55/");
    assert_eq!(NetGenesis::from_hex(&genesis.to_hex()), Some(genesis));
    assert_eq!(NetGenesis::from_hex(&genesis.to_hex().to_uppercase()), None);
    assert_eq!(format!("{genesis:?}"), "NetGenesis(3fa9c21b0d7e4a55)");

    assert_eq!(parse_net_prefix("3fa9c21b0d7e4a55/sys/roster"), Some(("3fa9c21b0d7e4a55", "sys/roster")));
    assert_eq!(parse_net_prefix("3fa9c21b0d7e4a55/n/mac/term"), Some(("3fa9c21b0d7e4a55", "n/mac/term")));
    assert_eq!(parse_net_prefix("3fa9c21b0d7e4a55/"), None);
    assert_eq!(parse_net_prefix("3FA9C21B0D7E4A55/sys/roster"), None);
    assert_eq!(parse_net_prefix("3fa9c21b0d7e4a5/sys/roster"), None);
    assert_eq!(parse_net_prefix("3fa9c21b0d7e4a550/sys/roster"), None);
    assert_eq!(parse_net_prefix("sys/roster"), None);
}

#[test]
fn sys_conv_recognizes_par1_and_par2() {
    for ok in ["sys/roster", "sys/pair/mac", "3fa9c21b0d7e4a55/sys/roster", "3fa9c21b0d7e4a55/sys/pair/mac", "0000000000000000/sys/x"] {
        assert!(is_sys_conv(ok), "{ok}");
    }
    for bad in [
        "",
        "sys",
        "sys/",
        "n/mac/sys/roster",
        "3fa9c21b0d7e4a55/n/mac/term",
        "3fa9c21b0d7e4a55/sys",
        "3fa9c21b0d7e4a55/sys/",
        "3FA9C21B0D7E4A55/sys/roster",
        "not-a-net-id-123/sys/roster",
        "3fa9c21b0d7e4a5/sys/roster",
        "3fa9c21b0d7e4a550/sys/roster",
    ] {
        assert!(!is_sys_conv(bad), "{bad}");
    }
}

#[test]
fn cid_par1_vs_par2_rules() {
    // Hub / PAR1 cid：1-64 含 . _ : @ -
    for ok in ["a", "mac-byte", "a.b:c@d_e-f", &"x".repeat(64)] {
        assert!(is_hub_cid(ok), "{ok}");
    }
    for bad in ["", "a b", "a/b", "é", &"x".repeat(65)] {
        assert!(!is_hub_cid(bad), "{bad}");
    }
    // PAR2 cid：1-48 仅 [A-Za-z0-9._-]，禁 @ 与 :（docs/specs/e2e.md §3.1 的 @g<gen> 后缀要无歧义）
    for ok in ["a", "mac.01_node-A", &"x".repeat(48)] {
        assert!(is_par2_cid(ok), "{ok}");
    }
    for bad in ["", "a@b", "n@g1", "a:b", "a/b", "a b", "é", &"x".repeat(49)] {
        assert!(!is_par2_cid(bad), "{bad}");
    }
}

#[test]
fn kind_conversions_and_can_link() {
    for (u, k, s, link) in [(1, Kind::Device, "device", true), (2, Kind::Node, "node", true), (3, Kind::Web, "web", false)] {
        assert_eq!(Kind::from_u8(u), Some(k));
        assert_eq!(k.as_str(), s);
        assert_eq!(k.to_string(), s);
        assert_eq!(s.parse::<Kind>(), Ok(k));
        assert_eq!(k.can_link(), link);
    }
    assert_eq!(Kind::from_u8(0), None);
    assert_eq!(Kind::from_u8(4), None);
    assert_eq!("admin".parse::<Kind>(), Err(ParseKindError));
}

#[test]
fn roster_head_and_state_variants() {
    let h = RosterHead { n: 3, acc: [7u8; 32] };
    assert_eq!(h.n, 3);
    assert_ne!(RosterState::HomeUnreachable, RosterState::CaughtUp);
    assert_ne!(RosterState::HomeUnreachable, RosterState::Behind);
    assert_ne!(RosterState::HomeUnreachable, RosterState::Frozen);
}

#[test]
fn pid_and_subagent_id_validators() {
    for ok in ["a", "alice", "bob.01_2-x", &"z".repeat(MAX_PID_LEN)] {
        assert!(is_valid_pid(ok), "expected valid pid: {ok}");
    }
    for bad in ["", "Alice", "BOB", "a/b", "a@b", "a:b", "a b", "é", &"z".repeat(MAX_PID_LEN + 1)] {
        assert!(!is_valid_pid(bad), "expected invalid pid: {bad:?}");
    }

    let max_ok = "a".repeat(MAX_SUBAGENT_ID_LEN);
    for ok_id in [
        "a",
        "11111111-2222-3333-4444-555555555555",
        "call_1_0",
        "ses_child.1",
        "a1b2:c3d4",
        "a1b2:c3d4:e5f6",
        "11111111-2222-3333-4444-555555555555:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        max_ok.as_str(),
    ] {
        assert!(is_safe_subagent_id(ok_id), "expected valid subagent_id: {ok_id}");
    }

    let too_long = "a".repeat(MAX_SUBAGENT_ID_LEN + 1);
    for bad_id in [
        "",
        "..",
        "../etc/passwd",
        "a/b",
        "a\\b",
        ".hidden",
        "-dash",
        "_under",
        ":leading",
        "trailing:",
        "a::b",
        "a:b:c:d",
        "a:..:b",
        "a:.hidden",
        "a%2fb",
        "a b",
        "a\0b",
        "a..b",
        too_long.as_str(),
    ] {
        assert!(!is_safe_subagent_id(bad_id), "expected rejected subagent_id: {bad_id:?}");
    }
}
