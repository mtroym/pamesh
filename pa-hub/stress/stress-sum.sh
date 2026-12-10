#!/bin/bash
# 用法：stress-sum.sh <标签…>（不带 -before/-after）：从 /tmp/pa-stress-out 里摘每个场景修前修后的汇总
for s in "$@"; do for v in before after; do
  f=/tmp/pa-stress-out/$s-$v.txt; [ -f "$f" ] || continue
  echo "== $s / $v"
  grep -E '^峰值|^VmHWM|^memory.peak|^oom|^ss 最大|^连接：活着 0|^停掉 hub 之后|提前停掉' "$f" | sed 's/（[0-9]* 个采样，每项各取最大）//; s/^/   /'
  # 场景的计数行（名字可以带空格，比如「sockfull hub：」，和 stress-run.sh 同一个口径）
  grep -E '^ *[0-9]+\.[0-9]+ [A-Za-z][A-Za-z0-9_ /-]*：' "$f" | grep -v '造 conv：' | sed -E 's/^ *[0-9.]+ /   /' | head -12
  grep -E '^ +[0-9]+ ' "$f" | grep -v pa-stress-hub.service | sed 's/^ */   journal /' | head -3
done; done
