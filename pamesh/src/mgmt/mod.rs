//! 名册管理与成员生命周期命令行分发模块。

mod cmd_init_pair;
mod cmd_par2;
mod cmd_roster;
mod cmd_roster_head;
pub mod cmd_upgrade;
pub mod fs_io;
pub mod hub_io;
pub mod meta;

use std::ffi::OsString;

use clap::Parser;

use crate::cli::{Cli, Cmd};
use crate::cli_mgmt::{HubsCmd, PairAcceptArgs, PairCmd, PersonCmd, RecoverCmd, RosterCmd, UpgradeCmd};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::CliIo;

/// 以注入的 [`CliIo`] 执行管理类子命令（供异步测试与主分发共用）。
pub async fn run_with_io(cli: Cli, io: &mut CliIo<'_>) -> PameshResult<()> {
    let c = cli.common;
    match cli.cmd {
        Cmd::Init(args) => Box::pin(cmd_init_pair::run_init(&c, args, io)).await,
        Cmd::JoinInfo(args) => Box::pin(cmd_init_pair::run_join_info(&c, args, io)).await,
        Cmd::Pair { cmd } => match cmd {
            PairCmd::Join(args) => Box::pin(cmd_init_pair::run_pair_join(&c, args, io)).await,
            PairCmd::Accept(args) => Box::pin(cmd_init_pair::run_pair_accept(&c, args, io)).await,
            PairCmd::Bootstrap(args) => Box::pin(cmd_init_pair::run_pair_bootstrap(&c, args, io)).await,
        },
        Cmd::Join(args) => Box::pin(cmd_init_pair::run_pair_join(&c, args, io)).await,
        Cmd::Accept(args) => Box::pin(cmd_init_pair::run_pair_accept(&c, args, io)).await,
        Cmd::Roster { cmd } => match cmd.unwrap_or(RosterCmd::Show) {
            RosterCmd::Show => Box::pin(cmd_roster::run_roster_show(&c, io)).await,
            RosterCmd::Export(args) => Box::pin(cmd_roster::run_roster_export(&c, args, io)).await,
            RosterCmd::Revoke(args) => Box::pin(cmd_roster::run_roster_revoke(&c, args, io)).await,
            RosterCmd::Status(args) => Box::pin(cmd_roster::run_roster_status(&c, args, io)).await,
            RosterCmd::Head(args) => Box::pin(cmd_roster_head::run_roster_head(&c, args, io)).await,
        },
        Cmd::Revoke(args) => Box::pin(cmd_roster::run_roster_revoke(&c, args, io)).await,
        Cmd::Recover { cmd } => match cmd {
            RecoverCmd::Revoke(args) => Box::pin(cmd_roster::run_recover_revoke(&c, args, io)).await,
            RecoverCmd::Add(args) => {
                Box::pin(cmd_init_pair::run_pair_accept(
                    &c,
                    PairAcceptArgs { as_kind: args.as_kind, already_added: args.already_added, recovery: true },
                    io,
                ))
                .await
            }
            RecoverCmd::Bootstrap(args) => Box::pin(cmd_init_pair::run_pair_bootstrap(&c, args, io)).await,
            RecoverCmd::Rotate(args) => Box::pin(cmd_roster::run_recover_rotate(&c, args, io)).await,
        },
        Cmd::Hubs { cmd } => match cmd {
            HubsCmd::List => Box::pin(cmd_par2::run_hubs_list(&c, io)).await,
            HubsCmd::Add(args) => Box::pin(cmd_par2::run_hubs_add(&c, args, io)).await,
            HubsCmd::Remove(args) => Box::pin(cmd_par2::run_hubs_remove(&c, args, io)).await,
            HubsCmd::SetAddr(args) => Box::pin(cmd_par2::run_hubs_set_addr(&c, args, io)).await,
            HubsCmd::SetHome(args) => Box::pin(cmd_par2::run_hubs_set_home(&c, args, io)).await,
        },
        Cmd::Upgrade { cmd } => match cmd {
            UpgradeCmd::Show => Box::pin(cmd_par2::run_upgrade_show(&c, io)).await,
            UpgradeCmd::Declare(args) => Box::pin(cmd_par2::run_upgrade_declare(&c, args, io)).await,
            other => Box::pin(cmd_upgrade::run_upgrade(&c, other, io)).await,
        },
        Cmd::Person { cmd } => match cmd {
            PersonCmd::List => Box::pin(cmd_par2::run_person_list(&c, io)).await,
            PersonCmd::Add(args) => Box::pin(cmd_par2::run_person_add(&c, args, io)).await,
            PersonCmd::Assign(args) => Box::pin(cmd_par2::run_person_assign(&c, args, io)).await,
            PersonCmd::Revoke(args) => Box::pin(cmd_par2::run_person_revoke(&c, args, io)).await,
        },
        Cmd::Daemon | Cmd::Status(_) | Cmd::Ping(_) | Cmd::Cert { .. } | Cmd::Config { .. } | Cmd::Netcheck(_) | Cmd::HubWorker { .. } => {
            Err(PameshError::Usage("非管理类子命令应由顶层分发处理".into()))
        }
    }
}

/// 解析参数序列并在注入 [`CliIo`] 上执行（供集成测试复用）。
pub async fn run_args<I, T>(args: I, io: &mut CliIo<'_>) -> PameshResult<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::try_parse_from(args).map_err(|e| PameshError::InvalidArg(e.to_string()))?;
    Box::pin(run_with_io(cli, io)).await
}
