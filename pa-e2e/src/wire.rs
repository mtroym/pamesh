//! 编码约定：整数一律大端；`str8` = u8 长度 + 字节，`str16` = u16 长度 + 字节；
//! 签名和哈希一律带用途标签：`标签 ‖ 0x00 ‖ 内容`。解析一律严格：长度对不上、有多余字节都拒绝。

use sha2::{Digest, Sha256};

/// 解析失败：结构不对（截断、多余字节、长度字段越界、未知的枚举值）。具体是哪种，调用方按上下文报。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

/// 只追加的写缓冲；变长切片（`str8` / `str16`）显式校验长度上限，超限返回 `Err(Malformed)` 拒绝静默截断。
#[derive(Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub(crate) fn with_capacity(n: usize) -> Self {
        Writer(Vec::with_capacity(n))
    }
    pub(crate) fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub(crate) fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    pub(crate) fn str8(&mut self, b: &[u8]) -> Result<(), Malformed> {
        let len = u8::try_from(b.len()).map_err(|_| Malformed)?;
        self.u8(len);
        self.raw(b);
        Ok(())
    }
    pub(crate) fn str16(&mut self, b: &[u8]) -> Result<(), Malformed> {
        let len = u16::try_from(b.len()).map_err(|_| Malformed)?;
        self.u16(len);
        self.raw(b);
        Ok(())
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }
    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

/// 严格读：越界立刻报错；最后用 `finish` 确认正好读完。长度字段只用来切片，不按它分配内存。
pub(crate) struct Reader<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Reader { b, off: 0 }
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        if n > self.b.len() - self.off {
            return Err(Malformed);
        }
        let v = &self.b[self.off..self.off + n];
        self.off += n;
        Ok(v)
    }
    pub(crate) fn arr<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        Ok(self.take(N)?.try_into().expect("take 返回的正好是 N 字节"))
    }
    pub(crate) fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_be_bytes(self.arr()?))
    }
    pub(crate) fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_be_bytes(self.arr()?))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
    pub(crate) fn i64(&mut self) -> Result<i64, Malformed> {
        Ok(i64::from_be_bytes(self.arr()?))
    }
    pub(crate) fn str8(&mut self) -> Result<&'a [u8], Malformed> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    pub(crate) fn str16(&mut self) -> Result<&'a [u8], Malformed> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    /// 已经读了多少字节（用来切出「被签的部分」）。
    pub(crate) fn pos(&self) -> usize {
        self.off
    }
    pub(crate) fn finish(self) -> Result<(), Malformed> {
        if self.off == self.b.len() { Ok(()) } else { Err(Malformed) }
    }
}

/// `标签 ‖ 0x00 ‖ 各段内容`：签名的输入。
pub(crate) fn labeled(label: &str, parts: &[&[u8]]) -> Vec<u8> {
    let n = label.len() + 1 + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut b = Vec::with_capacity(n);
    b.extend_from_slice(label.as_bytes());
    b.push(0);
    for p in parts {
        b.extend_from_slice(p);
    }
    b
}

/// `SHA-256(标签 ‖ 0x00 ‖ 各段内容)`。
pub(crate) fn hash_labeled(label: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label.as_bytes());
    h.update([0u8]);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// 从系统 CSPRNG 取随机字节。
pub(crate) fn random_bytes(buf: &mut [u8]) {
    // 取不到系统随机数时继续运行只会更糟（生成可预测的密钥），所以直接 panic。
    getrandom::fill(buf).expect("e2e: 读系统随机数失败");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_is_strict() {
        let mut w = Writer::default();
        w.u8(1);
        w.u16(0x0203);
        w.u32(0x0405_0607);
        w.u64(0x0809_0a0b_0c0d_0e0f);
        w.i64(-2);
        w.str8(b"ab").unwrap();
        w.str16(b"cde").unwrap();
        let b = w.into_vec();
        assert_eq!(&b[..15], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        let mut r = Reader::new(&b);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.u16(), Ok(0x0203));
        assert_eq!(r.u32(), Ok(0x0405_0607));
        assert_eq!(r.u64(), Ok(0x0809_0a0b_0c0d_0e0f));
        assert_eq!(r.i64(), Ok(-2));
        assert_eq!(r.str8(), Ok(&b"ab"[..]));
        assert_eq!(r.str16(), Ok(&b"cde"[..]));
        assert!(r.finish().is_ok());

        // 多一个字节、少一个字节都不行
        let mut r = Reader::new(&b[..b.len() - 1]);
        r.take(15).unwrap();
        r.i64().unwrap();
        r.str8().unwrap();
        assert_eq!(r.str16(), Err(Malformed));
        let mut extra = b.clone();
        extra.push(0);
        let mut r = Reader::new(&extra);
        r.take(b.len()).unwrap();
        assert_eq!(r.finish(), Err(Malformed));
        // 长度字段声称 0xffff 字节：报错，不按它分配
        let mut r = Reader::new(&[0xff, 0xff, 1]);
        assert_eq!(r.str16(), Err(Malformed));

        // 写超长字节串：显式拒绝，不截断也不写入缓冲
        let mut w_lim = Writer::default();
        assert_eq!(w_lim.str8(&vec![b'x'; 255]), Ok(()));
        assert_eq!(w_lim.str8(&vec![b'x'; 256]), Err(Malformed));
        assert_eq!(w_lim.len(), 256);
        assert_eq!(w_lim.str16(&vec![b'y'; 65535]), Ok(()));
        assert_eq!(w_lim.str16(&vec![b'y'; 65536]), Err(Malformed));
        assert_eq!(w_lim.len(), 256 + 2 + 65535);
    }

    #[test]
    fn labeled_layout() {
        assert_eq!(labeled("ab", &[b"c", b"de"]), b"ab\0cde");
        assert_eq!(hash_labeled("ab", &[b"c", b"de"]), sha256(b"ab\0cde"));
    }
}
