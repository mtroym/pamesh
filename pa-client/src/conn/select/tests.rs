use super::*;

const TH: Thresholds = Thresholds { ratio: 0.7, min_gain: 150.0 };

fn p(path: &str, ok: bool, score: f64, colo: &str) -> Probe {
    Probe { path: path.into(), ok, score, colo: colo.into(), ..Default::default() }
}

/// 探测结果已经按分数排好（`rank`）。
#[test]
fn decide_table() {
    struct Case {
        name: &'static str,
        cur: &'static str,
        colo: &'static str,
        live: (f64, usize),
        ps: Vec<Probe>,
        confirm: u32,
        rounds: usize,
        want: Option<&'static str>,
    }
    let cases = [
        Case {
            name: "明显更好，连续两轮才切",
            cur: "cf",
            colo: "LAX",
            live: (1000.0, 8),
            ps: vec![p("direct", true, 200.0, "DIRECT"), p("cf", true, 900.0, "LAX")],
            confirm: 2,
            rounds: 2,
            want: Some("direct"),
        },
        Case {
            name: "只有一轮不切",
            cur: "cf",
            colo: "LAX",
            live: (1000.0, 8),
            ps: vec![p("direct", true, 200.0, "DIRECT")],
            confirm: 2,
            rounds: 1,
            want: None,
        },
        Case {
            name: "补探：一轮就切",
            cur: "cf",
            colo: "LAX",
            live: (0.0, 1),
            ps: vec![p("direct", true, 80.0, "DIRECT"), p("cf", true, 320.0, "LAX")],
            confirm: 1,
            rounds: 1,
            want: Some("direct"),
        },
        Case {
            name: "补探也要过门槛：好得不够多不切",
            cur: "cf",
            colo: "LAX",
            live: (0.0, 1),
            ps: vec![p("direct", true, 250.0, "DIRECT"), p("cf", true, 320.0, "LAX")],
            confirm: 1,
            rounds: 3,
            want: None,
        },
        Case {
            name: "好出 30% 但不到 150ms",
            cur: "a",
            colo: "",
            live: (300.0, 8),
            ps: vec![p("b", true, 200.0, "")],
            confirm: 1,
            rounds: 1,
            want: None,
        },
        Case {
            name: "好出 150ms 但不到 30%",
            cur: "a",
            colo: "",
            live: (1000.0, 8),
            ps: vec![p("b", true, 800.0, "")],
            confirm: 1,
            rounds: 1,
            want: None,
        },
        Case {
            name: "心跳够：同名路径的探测落点相同不算候选",
            cur: "cf",
            colo: "LAX",
            live: (1000.0, 8),
            ps: vec![p("cf", true, 100.0, "LAX"), p("x", false, 0.0, "")],
            confirm: 1,
            rounds: 1,
            want: None,
        },
        Case {
            name: "心跳够：同名路径落到另一个机房且明显更好，同一路径重建",
            cur: "cf",
            colo: "LAX",
            live: (1000.0, 8),
            ps: vec![p("cf", true, 100.0, "NRT")],
            confirm: 1,
            rounds: 1,
            want: Some("cf"),
        },
        Case {
            name: "心跳不够：用同名路径的探测分",
            cur: "cf",
            colo: "LAX",
            live: (5000.0, 2),
            ps: vec![p("direct", true, 300.0, "DIRECT"), p("cf", true, 350.0, "LAX")],
            confirm: 1,
            rounds: 1,
            want: None,
        },
        Case {
            name: "心跳不够、当前路径探测失败：拿仅有的心跳比，没被比下去不切（PoC2：补探一次失败不能切到慢路）",
            cur: "direct",
            colo: "",
            live: (3.0, 1),
            ps: vec![p("cf", true, 220.0, "LAX"), p("direct", false, 0.0, "")],
            confirm: 1,
            rounds: 1,
            want: None,
        },
        Case {
            name: "心跳不够、当前路径探测失败：仅有的心跳确实差得多，照样能切",
            cur: "cf",
            colo: "LAX",
            live: (2000.0, 2),
            ps: vec![p("direct", true, 300.0, "DIRECT"), p("cf", false, 0.0, "")],
            confirm: 1,
            rounds: 1,
            want: Some("direct"),
        },
        Case {
            name: "一个心跳也没有、当前路径探测也失败：没法比，不算被比下去",
            cur: "cf",
            colo: "LAX",
            live: (0.0, 0),
            ps: vec![p("direct", true, 1.0, "DIRECT"), p("cf", false, 0.0, "")],
            confirm: 1,
            rounds: 3,
            want: None,
        },
        Case {
            name: "心跳够、当前路径探测失败：不因此切",
            cur: "cf",
            colo: "LAX",
            live: (300.0, 8),
            ps: vec![p("direct", true, 280.0, "DIRECT"), p("cf", false, 0.0, "")],
            confirm: 1,
            rounds: 1,
            want: None,
        },
        Case {
            name: "别的都失败：不切",
            cur: "cf",
            colo: "LAX",
            live: (900.0, 8),
            ps: vec![p("direct", false, 0.0, ""), p("cf", true, 100.0, "LAX")],
            confirm: 1,
            rounds: 1,
            want: None,
        },
        Case {
            name: "心跳样本恰等于 MIN_LIVE=3 时用会话实测分，不用同名路径的慢探测分",
            cur: "cf",
            colo: "LAX",
            live: (300.0, 3),
            ps: vec![p("direct", true, 200.0, "DIRECT"), p("cf", true, 2000.0, "LAX")],
            confirm: 1,
            rounds: 1,
            want: None,
        },
        Case {
            name: "心跳够但同名路径探测的 colo 为空串时，不算换了机房，不切",
            cur: "cf",
            colo: "LAX",
            live: (1000.0, 8),
            ps: vec![p("cf", true, 100.0, "")],
            confirm: 1,
            rounds: 1,
            want: None,
        },
        Case {
            name: "比例与绝对增益恰在等号边界（350 == 500×0.7 且 500−350 == 150）时算被比下去",
            cur: "a",
            colo: "",
            live: (500.0, 8),
            ps: vec![p("b", true, 350.0, "")],
            confirm: 1,
            rounds: 1,
            want: Some("b"),
        },
    ];
    for c in cases {
        let mut st = Streak::default();
        let mut got = None;
        for _ in 0..c.rounds {
            got = st.decide(c.cur, c.colo, c.live, &c.ps, TH, c.confirm);
        }
        assert_eq!(got.as_deref(), c.want, "{}", c.name);
    }
}

/// 连续计数：中间有一轮没被比下去或没有可用候选就从头数；不要求两轮的赢家是同一条。
#[test]
fn streak_resets_and_counts_any_winner() {
    let mut st = Streak::default();
    let a = vec![p("a", true, 100.0, "")];
    let b = vec![p("b", true, 100.0, "")];
    let none = vec![p("a", true, 990.0, "")];
    let all_fail = vec![p("a", false, 0.0, "")];
    assert_eq!(st.decide("cur", "", (1000.0, 8), &a, TH, 2), None);
    assert_eq!(st.decide("cur", "", (1000.0, 8), &none, TH, 2), None);
    // 中间一轮没有任何可用候选（best = None），也必须清零连续计数
    assert_eq!(st.decide("cur", "", (1000.0, 8), &a, TH, 2), None);
    assert_eq!(st.decide("cur", "", (1000.0, 8), &all_fail, TH, 2), None);
    assert_eq!(st.decide("cur", "", (1000.0, 8), &a, TH, 2), None);
    assert_eq!(st.decide("cur", "", (1000.0, 8), &b, TH, 2).as_deref(), Some("b"));
    // 切完从零数
    assert_eq!(st.decide("cur", "", (1000.0, 8), &a, TH, 2), None);
    // confirm=0 按至少 1 轮处理
    assert_eq!(st.decide("cur", "", (1000.0, 8), &none, TH, 0), None);
    assert_eq!(st.decide("cur", "", (1000.0, 8), &a, TH, 0).as_deref(), Some("a"));
}
