use std::time::Duration;

use clap::{CommandFactory, Parser};

use super::{Cli, Cmd};

#[test]
fn clap_definition_has_no_conflicts() {
    Cli::command().debug_assert();
}

#[test]
fn netcheck_parses_defaults_repeated_stun_and_timeout_without_panic() {
    let cli_def = Cli::try_parse_from(["pamesh", "netcheck"]).unwrap();
    assert!(cli_def.common.timeout.is_none());
    assert_eq!(cli_def.common.timeout_duration_or(Duration::from_secs(2)).unwrap(), Duration::from_secs(2));
    match cli_def.cmd {
        Cmd::Netcheck(a) => assert!(a.stun.is_empty()),
        other => panic!("unexpected cmd: {other:?}"),
    }

    let cli_multi =
        Cli::try_parse_from(["pamesh", "netcheck", "--stun", "192.0.2.1:3478", "--stun", "198.51.100.2:3478", "--timeout", "3s", "--json"])
            .unwrap();
    assert_eq!(cli_multi.common.timeout_duration_or(Duration::from_secs(2)).unwrap(), Duration::from_secs(3));
    assert!(cli_multi.common.json);
    match cli_multi.cmd {
        Cmd::Netcheck(a) => assert_eq!(a.stun, vec!["192.0.2.1:3478", "198.51.100.2:3478"]),
        other => panic!("unexpected cmd: {other:?}"),
    }

    let cli_csv = Cli::try_parse_from(["pamesh", "--timeout", "1500ms", "netcheck", "--stun", "192.0.2.1:3478,198.51.100.2:3478"]).unwrap();
    assert_eq!(cli_csv.common.timeout_duration_or(Duration::from_secs(2)).unwrap(), Duration::from_millis(1500));
    match cli_csv.cmd {
        Cmd::Netcheck(a) => assert_eq!(a.stun, vec!["192.0.2.1:3478", "198.51.100.2:3478"]),
        other => panic!("unexpected cmd: {other:?}"),
    }
}

#[test]
fn netcheck_all_none_is_usage_error() {
    for flags in [vec!["--stun", "none, NONE"], vec!["--stun", "NONE", "--stun", "none"]] {
        let cli = Cli::try_parse_from(["pamesh", "netcheck"].into_iter().chain(flags)).unwrap();
        assert!(matches!(crate::dispatch(cli), Err(crate::error::PameshError::Usage(_))));
    }
}

#[test]
fn core_subcommands_parse_cleanly() {
    for argv in [
        vec!["pamesh", "ping", "--timeout", "10s", "--count", "5", "node-a"],
        vec!["pamesh", "init", "--cid", "dev-1"],
        vec!["pamesh", "join-info", "--json"],
        vec!["pamesh", "hubs", "add", "--hub-id", "h1", "--addr", "wss://hub.example.com/hub"],
        vec!["pamesh", "daemon"],
        vec!["pamesh", "status", "--json"],
        vec!["pamesh", "upgrade", "check", "--manifest-url", "https://updates.example.com/manifest.json"],
    ] {
        Cli::try_parse_from(argv).unwrap();
    }

    match Cli::try_parse_from(["pamesh", "ping", "node-a"]).unwrap().cmd {
        Cmd::Ping(a) => {
            assert!(a.count.is_none());
            assert!(!a.until_direct);
        }
        other => panic!("unexpected cmd: {other:?}"),
    }
    match Cli::try_parse_from(["pamesh", "ping", "--until-direct", "node-a"]).unwrap().cmd {
        Cmd::Ping(a) => {
            assert!(a.count.is_none());
            assert!(a.until_direct);
        }
        other => panic!("unexpected cmd: {other:?}"),
    }
    match Cli::try_parse_from(["pamesh", "ping", "--until-direct", "--count", "5", "node-a"]).unwrap().cmd {
        Cmd::Ping(a) => {
            assert_eq!(a.count, Some(5));
            assert!(a.until_direct);
        }
        other => panic!("unexpected cmd: {other:?}"),
    }
}

#[test]
fn emits_secret_to_stream_tracks_pair_join_and_recovery_flags() {
    use crate::{cli::Cmd, emits_secret_to_stream};

    for secret_cmd in [
        vec!["pamesh", "init", "--cid", "a", "--hub", "wss://hub.example.com/hub", "--token-file", "t"],
        vec!["pamesh", "recover", "rotate"],
        vec!["pamesh", "person", "add", "--pid", "bob"],
        vec!["pamesh", "pair", "join", "--cid", "n1", "--kind", "node"],
        vec!["pamesh", "join", "--cid", "n1", "--kind", "node"],
    ] {
        let parsed = Cli::try_parse_from(&secret_cmd).unwrap();
        assert!(emits_secret_to_stream(&parsed.cmd), "expected secret stream for {secret_cmd:?}");
    }

    for non_secret_cmd in [
        vec!["pamesh", "init", "--cid", "a", "--hub", "wss://hub.example.com/hub", "--token-file", "t", "--recovery-key-out", "rk"],
        vec!["pamesh", "recover", "rotate", "--recovery-key-out", "rk"],
        vec!["pamesh", "person", "add", "--pid", "bob", "--recovery-key-out", "rk"],
        vec!["pamesh", "pair", "accept", "--as", "node"],
        vec!["pamesh", "join-info", "--json"],
    ] {
        let parsed = Cli::try_parse_from(&non_secret_cmd).unwrap();
        assert!(!emits_secret_to_stream(&parsed.cmd), "unexpected secret stream for {non_secret_cmd:?}");
    }

    let _ = Cmd::Daemon;
}

#[test]
fn config_validate_parses_positional_path_without_global_conflict() {
    let direct = Cli::try_parse_from(["pamesh", "config", "validate", "/tmp/example.toml"]).unwrap();
    assert!(direct.common.path.is_empty());
    match direct.cmd {
        Cmd::Config { cmd: super::ConfigCmd::Validate(a) } => {
            assert_eq!(a.path, Some(std::path::PathBuf::from("/tmp/example.toml")));
        }
        other => panic!("unexpected cmd: {other:?}"),
    }

    let with_global = Cli::try_parse_from(["pamesh", "--config", "/tmp/example.toml", "config", "validate"]).unwrap();
    assert_eq!(with_global.common.config, Some(std::path::PathBuf::from("/tmp/example.toml")));
    match with_global.cmd {
        Cmd::Config { cmd: super::ConfigCmd::Validate(a) } => {
            assert!(a.path.is_none());
        }
        other => panic!("unexpected cmd: {other:?}"),
    }

    let bare = Cli::try_parse_from(["pamesh", "config", "validate"]).unwrap();
    match bare.cmd {
        Cmd::Config { cmd: super::ConfigCmd::Validate(a) } => assert!(a.path.is_none()),
        other => panic!("unexpected cmd: {other:?}"),
    }
}
