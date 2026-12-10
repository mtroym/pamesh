#!/bin/bash
# 在一台 Linux 主机（systemd、cgroup v2）上跑一个 pa-hub 内存场景（release 版，cgroup v2 记账）：
#   起临时 unit pa-stress-hub（nobody、只听 127.0.0.1:18790 和直连口 127.0.0.1:18791、Nice=10），
#   起临时 unit pa-stress-client 跑 hubstress（--cgroup 采 memory.current / peak / sock / anon），
#   跑的时候每 2 秒量一次 pa-hub 所有连着的 TCP socket（含 linger 中的）的内核缓冲（ss skmem），取各项最大；
#   跑完打印 cgroup 的 memory.peak、memory.stat、oom 计数，停掉 unit。每个场景都重启 unit，memory.peak 从零算。
# 用法：stress-run.sh setup | stress-run.sh <标签> [--direct] -- <hubstress 参数…> | stress-run.sh cleanup
# 环境变量：BIN=pa-hub|pa-hub-before（默认 pa-hub）；EVSEED=<事件日志样本，拷成 ev.jsonl 再起>；
#           HUBMAX=768M（Hub 的 MemoryMax；默认放宽，量真实峰值；设 128M 看会不会被杀）；
#           TCPMEM_STOP=30000（系统 TCP 内存页数，/proc/net/sockstat 的 TCP mem；超了就提前停压测，免得影响同机的其他服务）；
#           CLI_SNDBUF=65536（压测客户端每条连接的 SO_SNDBUF：不限的话客户端那一侧的发送队列能攒到上百 MB，顶到系统 tcp_mem；0 = 系统默认）；
#           ARENAS=2（MALLOC_ARENA_MAX，和 deploy/pa-hub@.service 一致；设成空则用 glibc 默认）
#           UNUPG=1 / CLI2='<hubstress 场景参数>' / CLI2_HOLD=70s（第二个客户端，打直连口，见下面）
# 完整输出在 /tmp/pa-stress-out/<标签>.txt。不开新的入站端口：只听 127.0.0.1。
# 压测吃 CPU 和内存，不要放在共享的构建机器上跑，用自己的机器或临时实例。
set -u
S=/var/lib/pa-stress
B=/opt/pa-stress
O=/tmp/pa-stress-out
CG=/sys/fs/cgroup/system.slice/pa-stress-hub.service

if [ "${1:-}" = setup ]; then
  sudo install -d -m 0755 $B
  sudo install -m 0755 /tmp/pa-stress/pa-hub /tmp/pa-stress/pa-hub-before /tmp/pa-stress/hubstress $B/
  sudo install -d -o nobody -g nogroup -m 0700 $S $S/acme
  NAME=$(printf 'localhost\0local-test' | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
  T=$(mktemp -d)
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/k.pem" -out "$T/c.pem" -days 7 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost >/dev/null 2>&1
  cat "$T/k.pem" "$T/c.pem" | sudo install -o nobody -g nogroup -m 0600 /dev/stdin "$S/acme/cached_cert_$NAME"
  openssl rand -hex 24 | sudo install -o nobody -g nogroup -m 0600 /dev/stdin $S/token
  openssl rand -hex 24 | sudo install -o nobody -g nogroup -m 0600 /dev/stdin $S/admin-token
  rm -rf "$T" /tmp/pa-stress
  mkdir -p $O
  echo "setup ok: $(ls $B)"
  exit 0
fi
if [ "${1:-}" = cleanup ]; then
  sudo systemctl stop pa-stress-client pa-stress-client2 pa-stress-hub 2>/dev/null
  sudo rm -rf $B $S
  echo "cleanup ok（输出留在 $O）"
  exit 0
fi

TAG=${1:-}
if [[ ! "$TAG" =~ ^[A-Za-z0-9._-]+$ || "$TAG" = "." || "$TAG" = ".." ]]; then
  echo "stress-run.sh：标签只收 [A-Za-z0-9._-]（给了 ${TAG:-<空>}）" >&2
  exit 2
fi
shift
DIRECT=0
[ "${1:-}" = --direct ] && { DIRECT=1; shift; }
[ "${1:-}" = -- ] && shift
BIN=${BIN:-pa-hub}
HUBMAX=${HUBMAX:-768M}
OUT="$O/$TAG.txt"
mkdir -p "$O"

# 上一次中断留下的 unit 先停掉：还在的话下面 systemd-run 同名的 unit 起不来
sudo systemctl stop pa-stress-client pa-stress-client2 pa-stress-hub 2>/dev/null
SSP='' SSF=''
# 中途退出（Ctrl-C、ssh 断开）也停掉这几个 unit、ss 采样，删临时文件；正常跑完再停一遍也没关系。
# SSP 是本脚本 fork 出来的后台子 shell，杀之前核对还活着而且 cmdline 和本脚本一样，免得子 shell 提前退出后误杀复用了 PID 的进程
on_exit() {
  sudo systemctl stop pa-stress-client pa-stress-client2 pa-stress-hub 2>/dev/null
  [ -n "$SSP" ] && kill -0 "$SSP" 2>/dev/null && cmp -s "/proc/$SSP/cmdline" "/proc/$$/cmdline" 2>/dev/null && kill "$SSP" 2>/dev/null
  [ -n "$SSF" ] && rm -f "$SSF"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
T0=$(date "+%Y-%m-%d %H:%M:%S")
sudo rm -f $S/hub.db $S/hub.db-wal $S/hub.db-shm $S/ev.jsonl
[ -n "${EVSEED:-}" ] && sudo install -o nobody -g nogroup -m 0600 "$EVSEED" $S/ev.jsonl
sudo systemd-run --quiet --unit=pa-stress-hub --collect -p User=nobody -p Group=nogroup -p WorkingDirectory=$S \
  -p MemoryMax=$HUBMAX -p MemorySwapMax=0 -p Nice=10 -p RuntimeMaxSec=30min -p LimitNOFILE=65536 \
  -p Environment=MALLOC_ARENA_MAX=${ARENAS:-2} /bin/sh -c "WSPROBE_TOKEN=\$(cat token) exec $B/$BIN serve --listen 127.0.0.1:18790 --admin-listen 127.0.0.1:18792 --admin-token-file $S/admin-token --events $S/ev.jsonl --hub-db $S/hub.db \
    --max-conns 64 --direct-listen 127.0.0.1:18791 --acme-host localhost --acme-http '' --acme-cache $S/acme --acme-directory local-test"
for _ in $(seq 50); do curl -s --noproxy '*' -o /dev/null http://127.0.0.1:18790/healthz && break; sleep 0.1; done
PID=$(systemctl show -p MainPID --value pa-stress-hub)
echo "### $TAG（$BIN，pid $PID，MemoryMax $HUBMAX）" | tee "$OUT"

URL=(--url ws://127.0.0.1:18790)
[ $DIRECT = 1 ] && URL=(--url wss://localhost:18791 --insecure --src 127.0.0.2-127.0.0.41)

# 每 2 秒量一次 pa-hub 这边所有连着的 TCP socket 的 skmem（r = 接收队列、t = 发送队列、rb / tb = 上限、f / w = 预分配 / 待写），
# 各项取最大。`state connected` 除了已建立的，还有 linger 中的（Hub 已经 SHUT_WR：FIN-WAIT-1 / 2）和对方先关的（CLOSE-WAIT），
# 原来只数 established，sockfull 的 linger 两类不在里面。另外单独数 FIN-WAIT 的条数，看 linger 有没有
# 真的占上，按 `ss -p` 分成两栏（`ss -p` 每 2 秒以 root 扫一遍 /proc 的 fd，压测机进程少的话开销小）：
#   - 挂在进程上的（有 users:）：fd 还在 pa-hub 手里，Hub 发了 FIN 在等对方读完、关掉，也就是 linger 中的；
#   - 孤儿（没有 users:）：fd 已经关了。正常关闭以后对方没关的 FIN-WAIT-2 活 tcp_fin_timeout（60 秒），原来混在一起数，
#     拿它判断 linger 有没有占上会偏高。
SSF=$(mktemp)
SPORT="( sport = :18790 or sport = :18791 or sport = :18792 )"
( while systemctl is-active -q pa-stress-hub; do
    { sudo ss -tmHn state connected "$SPORT" | grep -o 'skmem:([^)]*)' |
        awk -F'[(,)]' '{for(i=2;i<=NF;i++){k=$i; gsub(/[0-9]+/,"",k); v=$i; gsub(/[^0-9]/,"",v); s[k]+=v}; n++}
          END{printf "%d %d %d %d %d %d %d ", n, s["r"], s["rb"], s["t"], s["tb"], s["f"], s["w"]}'
      sudo ss -tHnp state fin-wait-1 state fin-wait-2 "$SPORT" | awk '/users:\(/{a++; next} {o++} END{printf "%d %d ", a, o}'
      awk '$1=="TCP:"{for(i=2;i<NF;i+=2) v[$i]=$(i+1)} END{printf "%d %d\n", v["orphan"], v["mem"]}' /proc/net/sockstat
    } >> "$SSF"
    if [ "$(awk '$1=="TCP:"{for(i=2;i<NF;i+=2) if($i=="mem") print $(i+1)}' /proc/net/sockstat)" -gt "${TCPMEM_STOP:-30000}" ]; then
      echo "系统 TCP 内存超过 ${TCPMEM_STOP:-30000} 页，提前停掉压测" >> "$OUT"; sudo systemctl stop pa-stress-client
    fi
    sleep 2
  done ) &
SSP=$!

# 第二个客户端，和主客户端并行，打直连口（--src 127.0.0.2-127.0.0.41 凑来源）：
#   UNUPG=1：占满直连口未升级的名额，主客户端走本机口时才凑得出「全部占满」；
#   CLI2='<场景参数>'：任意场景（比如 sockfull 的直连口那几类），CLI2_HOLD 是它挂多久（默认 70s）。
# 它的输出在结束时接到报告后面（「== 第二个客户端」）。
[ "${UNUPG:-}" = 1 ] && CLI2=${CLI2:-"-s unupgraded,n=64"}
# 参数和主客户端一样当 "$@" 传给 sh：原来拼进 sh -c 的字符串里，CLI2 里的引号、$、; 会被 sh 再解释一遍。
# CLI2 有意按空白分词（一个场景参数一个词）：用 `read -r -d '' -a` 一次读完（跨换行也按 IFS 拆，不丢第二行），
# 不做路径名展开（原来直接写 $CLI2，参数里的 *、?、[ 会按脚本当前目录展开）。
if [ -n "${CLI2:-}" ]; then
  read -r -d '' -a CLI2A <<<"$CLI2" || true
  sudo rm -f $S/cli2.txt
  sudo systemd-run --quiet --unit=pa-stress-client2 --collect -p User=nobody -p Group=nogroup -p WorkingDirectory=$S \
    -p MemoryMax=256M -p Nice=10 -p RuntimeMaxSec=10min -p LimitNOFILE=65536 \
    /bin/sh -c "HUBSTRESS_TOKEN=\$(cat token) exec $B/hubstress \"\$@\" > cli2.txt 2>&1" sh \
    --sndbuf "${CLI_SNDBUF:-65536}" --url wss://localhost:18791 --insecure --src 127.0.0.2-127.0.0.41 --hold "${CLI2_HOLD:-70s}" "${CLI2A[@]}"
fi
sudo systemd-run --quiet --unit=pa-stress-client --collect --wait --pipe -p User=nobody -p Group=nogroup -p WorkingDirectory=$S \
  -p MemoryMax=512M -p Nice=10 -p RuntimeMaxSec=20min -p LimitNOFILE=65536 \
  /bin/sh -c "HUBSTRESS_TOKEN=\$(cat token) HUBSTRESS_ADMIN_TOKEN=\$(cat admin-token) exec $B/hubstress --admin-url http://127.0.0.1:18792 --sndbuf ${CLI_SNDBUF:-65536} --pid $PID --cgroup $CG \"\$@\"" sh "${URL[@]}" "$@" >> "$OUT" 2>&1
# 场景的计数行：时间戳后面是场景名（可以带空格，比如「sockfull hub：」；原来要求名字里没有空格，
# sockfull 每一类的那几行摘不到）。名字只认 ASCII，和 locale 无关
grep -v '（第 [2-9] 次）\|（第 [0-9][0-9]* 次）\|^footprint\|^RSS\|^ *[0-9.]* 起来了' "$OUT" | grep -E '^ *[0-9.]+ [A-Za-z][A-Za-z0-9_ /-]*：|被断开|^==|^连接|^基线|^峰值|^增量|^VmHWM|^memory|只起来' | head -40

echo "memory.peak $(awk '{printf "%.1f MB", $1/1048576}' $CG/memory.peak)；memory.stat：$(grep -E '^(anon|file|sock|kernel|slab) ' $CG/memory.stat | awk '{printf "%s %.1f MB  ", $1, $2/1048576}')" | tee -a "$OUT"
echo "oom：$(grep -E '^(oom|oom_kill) ' $CG/memory.events | tr '\n' ' ')" | tee -a "$OUT"
sudo systemctl stop pa-stress-client2 2>/dev/null
if [ -n "${CLI2:-}" ]; then
  echo "== 第二个客户端（直连口）：$CLI2" >> "$OUT"
  sudo cat $S/cli2.txt 2>/dev/null | grep -v '（第 [2-9] 次）\|（第 [0-9][0-9]* 次）\|^footprint\|^RSS' >> "$OUT"
fi
sudo systemctl stop pa-stress-hub
wait "$SSP" 2>/dev/null
# 已经收掉了：EXIT trap 别再 kill 这个 PID（可能已经被别的进程复用）
SSP=''
echo "停掉 hub 之后：$(grep '^TCP:' /proc/net/sockstat)" | tee -a "$OUT"
# 每行 11 栏：条数 r rb t tb f w、FIN-WAIT 挂在进程上的、FIN-WAIT 孤儿、系统孤儿、系统 TCP 内存（页）
awk 'BEGIN{for(i=1;i<=11;i++)m[i]=0} {for(i=1;i<=11;i++) if($i>m[i]) m[i]=$i} END{printf "ss 最大（%d 次采样）：%d 条（FIN-WAIT 挂在 pa-hub 上的，也就是 linger 中的，最多 %d 条；FIN-WAIT 孤儿最多 %d 条），r %.1f MB，rb %.1f MB，t %.1f MB，tb %.1f MB，f %.1f MB，w %.1f MB；系统孤儿最多 %d 个，系统 TCP 内存最多 %.1f MB\n", NR, m[1], m[8], m[9], m[2]/1e6, m[3]/1e6, m[4]/1e6, m[5]/1e6, m[6]/1e6, m[7]/1e6, m[10], m[11]*4096/1e6}' "$SSF" | tee -a "$OUT"
rm -f "$SSF"
sudo journalctl -u pa-stress-hub --since "$T0" --no-pager -o cat | grep -v '^pa-hub serve on\|^pa-hub direct\|pa-stress-hub.service' | sort | uniq -c | sort -rn | head -5 | tee -a "$OUT"
