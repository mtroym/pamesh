//! 单测用的分配器：数当前线程堆上的字节数，量一段同步代码的峰值（`peak`）。只对「本线程分配、本线程释放」的准，
//! 所以只用来量同步的函数（报表、解帧），不量 async 的。测试二进制里才有（`lib.rs` 里 `#[cfg(test)]`）。

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

#[global_allocator]
static ALLOC: Counting = Counting;

thread_local! {
    static CUR: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn add(d: isize) {
    let _ = CUR.try_with(|c| {
        let v = c.get() + d;
        c.set(v);
        let _ = PEAK.try_with(|p| {
            if v > p.get() {
                p.set(v)
            }
        });
    });
}

// SAFETY:都转给 System，只多记一个数
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY:透传合法 Layout 给系统分配器
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            add(l.size() as isize);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        // SAFETY:透传合法 Layout 给系统分配器
        let p = unsafe { System.alloc_zeroed(l) };
        if !p.is_null() {
            add(l.size() as isize);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY:由调用方保证 p 与 l 与先前 System 分配匹配
        unsafe { System.dealloc(p, l) };
        add(-(l.size() as isize));
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        // SAFETY:由调用方保证 p、l 与 n 符合 GlobalAlloc::realloc 契约
        let q = unsafe { System.realloc(p, l, n) };
        if !q.is_null() {
            add(n as isize - l.size() as isize);
        }
        q
    }
}

/// 跑 `f`，返回它的结果和期间本线程堆上比开始时多出来的最大字节数（结果本身占的也算在内）。
pub fn peak<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = CUR.with(Cell::get);
    PEAK.with(|p| p.set(base));
    let r = f();
    let hi = PEAK.with(Cell::get) - base;
    (r, hi.max(0) as usize)
}
