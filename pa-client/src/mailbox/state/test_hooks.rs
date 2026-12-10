use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

type PauseHook = (PathBuf, SyncSender<()>, Receiver<()>);

enum SyncFault {
    Once(PathBuf, std::io::Error),
    AlwaysPrefix(PathBuf, std::io::ErrorKind, Option<i32>),
}

static FAIL_SYNC_DIR: Mutex<Vec<SyncFault>> = Mutex::new(Vec::new());
static FAIL_WRITE_FILE: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static PAUSE_SAVE: Mutex<Vec<PauseHook>> = Mutex::new(Vec::new());

pub fn fail_next_write_file(path: &Path) {
    FAIL_WRITE_FILE.lock().unwrap().push(path.to_path_buf());
}

pub fn check_write_file(path: &Path) -> Option<std::io::Error> {
    let mut g = FAIL_WRITE_FILE.lock().unwrap();
    g.iter().position(|p| p == path).map(|i| {
        g.remove(i);
        std::io::Error::other("injected write_file failure")
    })
}

pub fn fail_next_sync_dir(dir: &Path) {
    fail_next_sync_dir_with(dir, std::io::Error::other("injected sync_dir failure"));
}

pub fn fail_next_sync_dir_with(dir: &Path, err: std::io::Error) {
    FAIL_SYNC_DIR.lock().unwrap().push(SyncFault::Once(dir.to_path_buf(), err));
}

pub fn fail_sync_dir_under(root: &Path, kind: std::io::ErrorKind, raw: Option<i32>) {
    FAIL_SYNC_DIR.lock().unwrap().push(SyncFault::AlwaysPrefix(root.to_path_buf(), kind, raw));
}

pub fn check_sync_dir(dir: &Path) -> Option<std::io::Error> {
    let mut g = FAIL_SYNC_DIR.lock().unwrap();
    if let Some(i) = g.iter().position(|f| matches!(f, SyncFault::Once(p, _) if p == dir))
        && let SyncFault::Once(_, err) = g.remove(i)
    {
        return Some(err);
    }
    for f in g.iter() {
        if let SyncFault::AlwaysPrefix(root, kind, raw) = f
            && dir.starts_with(root)
        {
            return Some(match raw {
                Some(code) => std::io::Error::from_raw_os_error(*code),
                None => std::io::Error::new(*kind, "injected unsupported sync_dir"),
            });
        }
    }
    None
}

/// 让针对 `path` 的下一次 `state::save` 一进来就发信号并停住，等测试放行后再往下写（测落盘和别的操作交错的时序，用列表按路径隔离，并行单测互不覆盖）。
pub fn pause_next_save(path: &Path) -> (Receiver<()>, SyncSender<()>) {
    let (entered_tx, entered_rx) = sync_channel(1);
    let (proceed_tx, proceed_rx) = sync_channel(1);
    PAUSE_SAVE.lock().unwrap().push((path.to_path_buf(), entered_tx, proceed_rx));
    (entered_rx, proceed_tx)
}

pub fn wait_if_paused(path: &Path) {
    let pair = {
        let mut g = PAUSE_SAVE.lock().unwrap();
        g.iter().position(|(p, _, _)| p == path).map(|i| g.remove(i))
    };
    if let Some((_, entered_tx, proceed_rx)) = pair {
        let _ = entered_tx.send(());
        let _ = proceed_rx.recv();
    }
}
