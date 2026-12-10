//! 一条链路的条件：延迟、丢包、黑洞、限速（两种排队模型）。纯计算：给「现在」和包的大小，算出这个包什么时候到对面，
//! 或者为什么丢了。排队不真的存包，只记「队列什么时候排空」（FIFO）或者令牌数（policer），按到达的先后算。

use std::time::Duration;
use tokio::time::Instant;

/// 链路条件。都是 0 / `None` 就是理想链路（不延迟、不丢）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LinkCfg {
    /// 单向的传播延迟（排队、发送完之后再加）。
    pub delay: Duration,
    /// 丢包率（0.0–1.0），每个包独立地丢。在限速之后判：丢掉的包照样占了带宽（像无线链路上的丢包）。
    pub loss: f64,
    /// 黑洞：什么都过不去（不占带宽、不排队）。只设一个方向就是单向黑洞。
    pub blackhole: bool,
    /// 限速。
    pub rate: Option<Rate>,
}

/// 限速：速率加排队模型。按「线上字节」算：UDP 载荷加 IP / UDP 头（IPv4 28 字节、IPv6 48 字节）。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rate {
    pub bits_per_sec: u64,
    pub queue: Queue,
}

/// 超了速率以后怎么办（Q 的几档用例的结论取决于这个，两种都要）。
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Queue {
    /// 令牌桶 policer：桶深 `burst` 字节（至少要放得下一个最大的包），令牌不够就当场丢，不排队、不加延迟。
    Police { burst: usize },
    /// 有界 FIFO（drop-tail），按字节：排在前面的加上这个包超过这么多字节就丢。按速率出队，排队的时间加在延迟上
    /// （bufferbloat）。上限要不小于一个最大的包，否则什么都过不去。
    FifoBytes(usize),
    /// 有界 FIFO，按时长：这个包要排的时间超过这么久就丢。
    FifoTime(Duration),
}

impl LinkCfg {
    /// 只有延迟的链路。
    pub fn delay(d: Duration) -> LinkCfg {
        LinkCfg { delay: d, ..LinkCfg::default() }
    }
    /// 黑洞。
    pub fn blackholed() -> LinkCfg {
        LinkCfg { blackhole: true, ..LinkCfg::default() }
    }
    pub fn with_delay(mut self, d: Duration) -> LinkCfg {
        self.delay = d;
        self
    }
    pub fn with_loss(mut self, p: f64) -> LinkCfg {
        self.loss = p;
        self
    }
    pub fn with_blackhole(mut self, on: bool) -> LinkCfg {
        self.blackhole = on;
        self
    }
    /// 限速，超了就丢（policer）。
    pub fn police(mut self, bits_per_sec: u64, burst: usize) -> LinkCfg {
        self.rate = Some(Rate { bits_per_sec, queue: Queue::Police { burst } });
        self
    }
    /// 限速，有界 FIFO，按字节。
    pub fn fifo_bytes(mut self, bits_per_sec: u64, limit: usize) -> LinkCfg {
        self.rate = Some(Rate { bits_per_sec, queue: Queue::FifoBytes(limit) });
        self
    }
    /// 限速，有界 FIFO，按时长。
    pub fn fifo_time(mut self, bits_per_sec: u64, limit: Duration) -> LinkCfg {
        self.rate = Some(Rate { bits_per_sec, queue: Queue::FifoTime(limit) });
        self
    }
}

/// 包为什么没到。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DropReason {
    /// 链路黑洞。
    Blackhole,
    /// 随机丢包。
    Loss,
    /// 限速：FIFO 满了。
    Queue,
    /// 限速：policer 令牌不够。
    Policer,
    /// 包比 MTU 大（不分片，像设了 DF）。
    Mtu,
    /// 发送方的地址族和目的地对不上（IPv4 套接字往 IPv6 地址发，或者 `IPV6_V6ONLY` 的套接字往 IPv4 发）。
    Family,
    /// 发送方用的源地址不是这台机器的（`src_ip` 不对、绑定的地址已经被拿掉）。
    BadSource,
    /// 没有到目的地址的路（目的地不存在、私网地址出了 NAT）。
    NoRoute,
    /// 目的机器上这个端口没有套接字。
    NoSocket,
    /// 对方的接收缓冲满了。
    RcvBuf,
    /// NAT 上没有这个端口的映射（从来没有、过期了、重新绑定了）。
    NatNoMapping,
    /// NAT 的过滤挡掉了（RFC 4787 的按地址 / 按地址和端口过滤）。
    NatFiltered,
    /// 内部往 NAT 自己的外部地址发，但 NAT 不支持回流（hairpin）。
    NoHairpin,
    /// NAT 的端口用完了。
    NatExhausted,
    /// 按目的地换出口的 NAT：往里的包到的出口不是发往它的来源用的那个（每个出口只认它自己带出去的流）。
    NatWrongExit,
    /// 转发次数超了（拓扑配置错误，正常走不到）。
    Loop,
}

/// 一条链路的状态：配置加排队状态。
#[derive(Debug)]
pub(crate) struct LinkState {
    pub cfg: LinkCfg,
    /// FIFO：队列排空的时刻。
    busy_until: Option<Instant>,
    /// policer：桶里的字节数、上次补的时刻。
    tokens: f64,
    refilled: Option<Instant>,
}

impl LinkState {
    pub fn new(cfg: LinkCfg) -> LinkState {
        LinkState { cfg, busy_until: None, tokens: 0.0, refilled: None }
    }

    /// 换配置（运行中改）。FIFO 里已经排着的照旧按原来的速率走完；排队模型换了的话重新开始计。
    pub fn set(&mut self, cfg: LinkCfg) {
        let same_model = match (&self.cfg.rate, &cfg.rate) {
            (Some(a), Some(b)) => std::mem::discriminant(&a.queue) == std::mem::discriminant(&b.queue),
            (None, None) => true,
            _ => false,
        };
        if !same_model {
            self.busy_until = None;
            self.refilled = None;
        }
        self.cfg = cfg;
    }

    /// FIFO 在 `now` 还排着多久的队（policer、没限速都是 0）。
    pub fn backlog(&self, now: Instant) -> Duration {
        self.busy_until.map_or(Duration::ZERO, |b| b.saturating_duration_since(now))
    }

    /// 一个 `wire` 字节的包在 `now` 进入这条链路：返回它到对面的时刻（排队、发送、传播延迟都算上），或者丢掉的原因。
    pub fn admit(&mut self, now: Instant, wire: usize, coin: impl FnOnce() -> f64) -> Result<Instant, DropReason> {
        if self.cfg.blackhole {
            return Err(DropReason::Blackhole);
        }
        let mut leave = now;
        if let Some(r) = self.cfg.rate {
            let bps = r.bits_per_sec.max(1);
            match r.queue {
                Queue::Police { burst } => {
                    let burst = burst as f64;
                    let tokens = match self.refilled {
                        None => burst,
                        Some(t) => (self.tokens + now.saturating_duration_since(t).as_secs_f64() * bps as f64 / 8.0).min(burst),
                    };
                    self.refilled = Some(now);
                    if tokens < wire as f64 {
                        self.tokens = tokens;
                        return Err(DropReason::Policer);
                    }
                    self.tokens = tokens - wire as f64;
                }
                Queue::FifoBytes(_) | Queue::FifoTime(_) => {
                    let start = self.busy_until.map_or(now, |b| b.max(now));
                    let backlog = start - now;
                    let over = match r.queue {
                        Queue::FifoBytes(limit) => bytes_in(backlog, bps) + wire as u128 > limit as u128,
                        Queue::FifoTime(limit) => backlog > limit,
                        Queue::Police { .. } => false,
                    };
                    if over {
                        return Err(DropReason::Queue);
                    }
                    leave = start + serialize(wire, bps);
                    self.busy_until = Some(leave);
                }
            }
        }
        if self.cfg.loss > 0.0 && coin() < self.cfg.loss {
            return Err(DropReason::Loss);
        }
        Ok(leave + self.cfg.delay)
    }

    /// 可靠的发送方（TCP，比如经 Hub 的 Relay，`vnet::access`）的一段 `wire` 字节在 `now` 想进这条链路：放得进就和
    /// [`admit`](LinkState::admit) 一样排进去、占带宽；放不进不丢，返回什么时候再试（发送方在自己那边等，像 TCP 的背压）。
    /// 简化：不建模拥塞窗口和重传超时，放得进就进，所以一直有东西发的可靠发送方会把 FIFO 一直塞满；
    /// 随机丢包按「占了带宽、马上重发一份」算（[`Reliable::Lost`]），黑洞按「卡住、每 50ms 再试」算。
    pub fn admit_reliable(&mut self, now: Instant, wire: usize, coin: impl FnOnce() -> f64) -> Reliable {
        if self.cfg.blackhole {
            return Reliable::Wait(now + Duration::from_millis(50));
        }
        let mut leave = now;
        if let Some(r) = self.cfg.rate {
            let bps = r.bits_per_sec.max(1);
            match r.queue {
                Queue::Police { burst } => {
                    let tokens = match self.refilled {
                        None => burst as f64,
                        Some(t) => (self.tokens + now.saturating_duration_since(t).as_secs_f64() * bps as f64 / 8.0).min(burst as f64),
                    };
                    self.refilled = Some(now);
                    self.tokens = tokens;
                    // 一段比桶还深时，桶满就放（令牌欠下来，之后的包按欠的还）：不然永远过不去
                    let need = (wire as f64).min(burst as f64);
                    if tokens < need {
                        return Reliable::Wait(now + Duration::from_secs_f64((need - tokens) * 8.0 / bps as f64));
                    }
                    self.tokens = tokens - wire as f64;
                }
                Queue::FifoBytes(_) | Queue::FifoTime(_) => {
                    let start = self.busy_until.map_or(now, |b| b.max(now));
                    let backlog = start - now;
                    // 放不进的时候算出排到哪一刻正好放得进；一段比上限还大的，等队列排空就放（同 `admit` 的「上限要不小于一个包」）
                    let retry = match r.queue {
                        Queue::FifoBytes(limit) if bytes_in(backlog, bps) + wire as u128 > limit as u128 => {
                            Some(start.checked_sub(serialize(limit.saturating_sub(wire), bps)).unwrap_or(start).max(now))
                        }
                        Queue::FifoTime(limit) if backlog > limit => Some(start - limit),
                        _ => None,
                    };
                    if let Some(at) = retry
                        && !backlog.is_zero()
                    {
                        return Reliable::Wait(at.max(now + Duration::from_micros(1)));
                    }
                    leave = start + serialize(wire, bps);
                    self.busy_until = Some(leave);
                }
            }
        }
        if self.cfg.loss > 0.0 && coin() < self.cfg.loss {
            return Reliable::Lost;
        }
        Reliable::Sent(leave + self.cfg.delay)
    }
}

/// [`LinkState::admit_reliable`] 的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reliable {
    /// 排进去了，这个时刻到对面。
    Sent(Instant),
    /// 占了带宽，但丢了：马上重发一份（再调一次）。
    Lost,
    /// 队列满了（或者黑洞、令牌不够）：到这个时刻再试。
    Wait(Instant),
}

/// `wire` 字节按 `bps` 发完要多久。
pub(crate) fn serialize(wire: usize, bps: u64) -> Duration {
    Duration::from_nanos((wire as u128 * 8 * 1_000_000_000 / bps as u128) as u64)
}

/// `d` 这么长的时间按 `bps` 能发多少字节（排在前面的字节数）。
fn bytes_in(d: Duration, bps: u64) -> u128 {
    d.as_nanos() * bps as u128 / 8 / 1_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn fifo_bytes_queues_then_drops_tail() {
        let t0 = Instant::now();
        // 80 kbps = 10 000 字节/秒：1000 字节一个包 100ms；上限 3500 字节 → 排在前面的不超过 2500 字节的才进得去
        let mut l = LinkState::new(LinkCfg::delay(ms(10)).fifo_bytes(80_000, 3500));
        let arr: Vec<_> = (0..5).map(|_| l.admit(t0, 1000, || 1.0)).collect();
        assert_eq!(arr[0], Ok(t0 + ms(110)));
        assert_eq!(arr[1], Ok(t0 + ms(210)));
        assert_eq!(arr[2], Ok(t0 + ms(310)));
        assert_eq!(arr[3], Err(DropReason::Queue));
        assert_eq!(arr[4], Err(DropReason::Queue));
        // 过了 150ms 队列里还剩 1.5 个包，再进一个
        assert_eq!(l.admit(t0 + ms(150), 1000, || 1.0), Ok(t0 + ms(410)));
        // 空了以后不排队
        assert_eq!(l.admit(t0 + ms(1000), 1000, || 1.0), Ok(t0 + ms(1110)));
    }

    #[test]
    fn fifo_time_limit() {
        let t0 = Instant::now();
        let mut l = LinkState::new(LinkCfg::default().fifo_time(80_000, ms(250)));
        let ok = (0..6).filter(|_| l.admit(t0, 1000, || 1.0).is_ok()).count();
        // 排队 0、100、200ms 的进得去，300ms 的不行
        assert_eq!(ok, 3);
    }

    #[test]
    fn policer_drops_without_delay() {
        let t0 = Instant::now();
        let mut l = LinkState::new(LinkCfg::delay(ms(5)).police(80_000, 2500));
        assert_eq!(l.admit(t0, 1000, || 1.0), Ok(t0 + ms(5)));
        assert_eq!(l.admit(t0, 1000, || 1.0), Ok(t0 + ms(5)));
        assert_eq!(l.admit(t0, 1000, || 1.0), Err(DropReason::Policer));
        // 50ms 补 500 字节：桶里 1000，够一个
        assert_eq!(l.admit(t0 + ms(50), 1000, || 1.0), Ok(t0 + ms(55)));
        assert_eq!(l.admit(t0 + ms(50), 1000, || 1.0), Err(DropReason::Policer));
        // 补满封顶在 burst
        assert!(l.admit(t0 + ms(10_000), 2500, || 1.0).is_ok());
        assert_eq!(l.admit(t0 + ms(10_000), 1, || 1.0), Err(DropReason::Policer));
    }

    #[test]
    fn loss_and_blackhole() {
        let t0 = Instant::now();
        let mut l = LinkState::new(LinkCfg::default().with_loss(0.3));
        assert_eq!(l.admit(t0, 100, || 0.29), Err(DropReason::Loss));
        assert!(l.admit(t0, 100, || 0.3).is_ok());
        l.set(LinkCfg::blackholed());
        assert_eq!(l.admit(t0, 100, || 1.0), Err(DropReason::Blackhole));
        l.set(LinkCfg::default());
        assert_eq!(l.admit(t0, 100, || 1.0), Ok(t0));
    }

    #[test]
    fn serialize_math() {
        assert_eq!(serialize(1250, 1_000_000), ms(10));
        assert_eq!(bytes_in(ms(10), 1_000_000), 1250);
    }
}
