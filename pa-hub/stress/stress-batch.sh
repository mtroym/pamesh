#!/bin/bash
# 在一台 Linux 压测机上批量跑内存场景：每个场景修前（pa-hub-before）、修后（pa-hub）各跑一次（都经 stress-run.sh），
# 最后用 stress-sum.sh 摘汇总。
# 准备（构建机）：
#   cargo build --release -p pa-hub --bins && mkdir -p /tmp/pa-stress && cp target/release/pa-hub target/release/hubstress /tmp/pa-stress/
#   （修前的版本另编一份放成 /tmp/pa-stress/pa-hub-before；只测一个版本就把同一个文件复制一份）
#   ssh <host> mkdir -p /tmp/pa-stress && scp /tmp/pa-stress/* <host>:/tmp/pa-stress/ && scp pa-hub/stress/*.sh pa-hub/stress/mkev.py <host>:/tmp/
#   ssh <host> '/tmp/stress-run.sh setup && python3 /tmp/mkev.py /tmp/pa-stress-ev.jsonl'
# 跑：ssh <host> '/tmp/stress-batch.sh hubstats kind subs …'；ONLY=after|before 只跑一个版本。场景列表见下面的 scen()。
# 收尾：ssh <host> '/tmp/stress-run.sh cleanup; rm -rf /tmp/pa-stress-out /tmp/pa-stress-ev.jsonl /tmp/stress-*.sh /tmp/mkev.py'
# 实例只听 127.0.0.1（不开新的入站端口），跑在临时 unit 里（nobody、Nice=10、MemoryMax），令牌是 setup 时随机生成的临时令牌。
set -u
H=(--hold 40s)
# 有第二个客户端的场景：它打直连口的参数（stress-run.sh 的 CLI2）。
# plain 给 reqs=100：在 6.1 内核的直连口上实测 reqs=150 进了小池、200 没进，边界在 150–200 之间；100 个 404 约 17.6 KB + TLS，
# 远大于 4 KiB 窗口、稳定进 5 秒小池，4 条连接一共只少攒约 35 KB，多留余量
cli2() {
  case $1 in
    sockfull|sockfull128) echo "-s sockfull,hub=0,pairs=0,linger=0,plain=4,reqs=100,unup=60" ;;
  esac
}
scen() {
  case $1 in
    hubstats)      echo "|-s stats,path=hub,n=8,convs=50000" ;;
    hubstats-slow) echo "|-s stats,path=hub,n=8,convs=50000,slow=1" ;;
    kind)          echo "|-s bighello,n=64,kind=88000" ;;
    subs)          echo "|-s bighello,n=64,subs=11000" ;;
    kind-frag)     echo "|-s bighello,n=64,kind=88000,frag=8" ;;
    hubworst)      echo "|-s hubworst,n=64" ;;
    relay)         echo "|-s relaypair,n=64,first=65534 -s relaywait,n=32" ;;
    relay-frag)    echo "|-s relaypair,n=64,first=65534,frag=8 -s relaywait,n=32" ;;
    stacked)       echo "|-s relaypair,n=64,first=65534 -s relaywait,n=32 -s sigflood,senders=0,receivers=64,mutual=1,every=100ms,backlog=64,bigpub=1" ;;
    full)          echo "|-s relaypair,n=64,first=65534 -s relaywait,n=32 -s sigflood,senders=0,receivers=32,mutual=1,every=100ms,backlog=64,bigpub=1 -s hubworst,n=31 -s stats,path=hub,n=8,convs=50000" ;;
    sock)          echo "|-s hubbacklog,n=64,msgs=64,size=65536,every=1h,rcvbuf=4096" ;;
    sock-direct)   echo "DIRECT|-s hubbacklog,n=64,msgs=64,size=65536,every=1h,rcvbuf=4096" ;;
    full128)       echo "HUBMAX=128M|-s relaypair,n=64,first=65534 -s relaywait,n=32 -s sigflood,senders=0,receivers=32,mutual=1,every=100ms,backlog=64,bigpub=1 -s hubworst,n=31 -s stats,path=hub,n=8,convs=50000" ;;
    tls128)        echo "DIRECT HUBMAX=128M|-s relaypair,n=64,first=65534 -s relaywait,n=32 -s sigflood,senders=0,receivers=64,mutual=1,every=100ms,backlog=64,bigpub=1" ;;
    all128)        echo "UNUPG=1 HUBMAX=128M|-s relaypair,n=64,first=65534 -s relaywait,n=32 -s sigflood,senders=0,receivers=32,mutual=1,every=100ms,backlog=64,bigpub=1 -s hubworst,n=31 -s linger,n=64 -s stats,path=hub,n=8,convs=50000" ;;
    orphan-hub)    echo "HOLD=6m|-s orphan,path=hub,n=64" ;;
    orphan-relay)  echo "HOLD=6m|-s orphan,path=relay,n=64" ;;
    orphan-hub-2m) echo "HOLD=2m|-s orphan,path=hub,n=64" ;;
    orphan-relay-2m) echo "HOLD=2m|-s orphan,path=relay,n=64" ;;
    # 所有几类连接同时不读、还往 Hub 灌（主客户端打本机口；直连口未升级那一类由第二个客户端开，见 cli2）
    sockfull)      echo "HOLD=90s CLI2_HOLD=80s|-s sockfull,unup=0" ;;
    sockfull128)   echo "HOLD=90s CLI2_HOLD=80s HUBMAX=128M|-s sockfull,unup=0" ;;
    # 没令牌的灌本机口的 linger 小池（8 个假来源），同时持令牌的 52 条 linger（sockfull 只开 linger 一类）
    plainflood)    echo "HOLD=60s|-s plainflood,n=64,cf=8 -s sockfull,hub=0,pairs=0,plain=0,unup=0" ;;
    tls-stacked)   echo "DIRECT|-s relaypair,n=64,first=65534 -s relaywait,n=32 -s sigflood,senders=0,receivers=64,mutual=1,every=100ms,backlog=64,bigpub=1" ;;
    *) return 1 ;;
  esac
}
for s in "$@"; do
  spec=$(scen "$s") || { echo "未知场景 $s"; continue; }
  pre=${spec%%|*}; args=${spec#*|}
  for v in before after; do
    [ -n "${ONLY:-}" ] && [ "$ONLY" != $v ] && continue
    bin=pa-hub; [ $v = before ] && bin=pa-hub-before
    env=(BIN=$bin); dflag=()
    c2=$(cli2 "$s"); [ -n "$c2" ] && env+=("CLI2=$c2")
    H=(--hold 40s)
    for tok in $pre; do case $tok in HOLD=*) H=(--hold "${tok#HOLD=}") ;; *=*) env+=("$tok") ;; DIRECT) dflag=(--direct) ;; esac; done
    # shellcheck disable=SC2086
    env "${env[@]}" /tmp/stress-run.sh "$s-$v" "${dflag[@]}" -- "${H[@]}" $args > /dev/null 2>&1
  done
  ONLY= /tmp/stress-sum.sh "$s"
done
