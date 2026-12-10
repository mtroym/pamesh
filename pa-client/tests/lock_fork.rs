//! 同一个进程里另一个线程一直在起子进程时，
//! `close().await` 完马上 `start` 也能起来。
//!
//! 起子进程（`std::process::Command`，fork 或 posix_spawn 再 exec）的子进程在 exec 之前共享父进程打开的文件描述，状态文件的
//! flock 也跟着挂在它身上；旧实例关掉自己的 fd 以后，锁还要等子进程 exec 才放。修之前 `start` 碰上就当场报「正被另一个 Client
//! 用着」（实测两次跑出 40/300、39/300）；现在 `start` 等一小会儿（最多 200 毫秒）再试。
//!
//! 单独一个测试程序：它一直在 fork，放进别的测试程序里会让同一个进程里别的测试也碰上同样的窗口。

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::*;
use pa_client::Path;
use pa_client::mailbox::{Client, Config};

async fn dead_path() -> Path {
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = dead.local_addr().unwrap();
    drop(dead);
    Path::new("x", format!("ws://{a}/hub")).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_then_start_with_concurrent_fork_exec() {
    within(120, async {
        let dir = tmpdir("lock-fork");
        let mut c = Config::new("A", fast_conn(vec![dead_path().await]));
        c.retransmit = Duration::from_millis(1500);
        c.state_path = Some(dir.join("a.json"));
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let forker = std::thread::spawn(move || {
            let mut k = 0u64;
            while !st.load(Ordering::Relaxed) {
                let _ = std::process::Command::new("true").status();
                k += 1;
            }
            k
        });
        let mut fails = Vec::new();
        for _ in 0..300 {
            let (cl, s) = match Client::start(c.clone()) {
                Ok(x) => x,
                Err(e) => {
                    fails.push(e);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            };
            cl.publish("c", b"A-1".to_vec()).await.unwrap();
            cl.close().await.unwrap();
            drop(s);
        }
        stop.store(true, Ordering::Relaxed);
        let forks = forker.join().unwrap();
        eprintln!("forks = {forks}, failed starts = {}/300", fails.len());
        assert!(forks > 0, "另一个线程没起过子进程");
        assert!(fails.is_empty(), "close().await 完马上 start 失败了 {} 次：{}", fails.len(), fails[0]);
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}
