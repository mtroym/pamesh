# 造一个大的事件日志（/stats 的大数据量场景用），写到 argv[1]。300 组 × (200 open + 60 close + 60 report)。
import json, sys, time
t = int(time.time() * 1e3) - 600000
p = "x" * 60
with open(sys.argv[1], "w") as f:
    for g in range(300):
        b = {"cid": f"c{g}-{p}", "net": f"n{g}", "hb": 25, "kind": "node"}
        for k in range(200):
            f.write(json.dumps({"ev": "open", "ts": t, "sid": f"s{g}-{k}", "colo": f"C{k}{p}", "country": f"X{k}{p}", "ipnet": f"N{k}{p}", **b}) + "\n")
        for k in range(60):
            f.write(json.dumps({"ev": "close", "ts": t, "sid": f"s{g}-{k}", "code": 1001 + k, "alive_s": k, **b}) + "\n")
            f.write(json.dumps({"ev": "report", "ts": t, "id": f"r{g}-{k}", "cause": f"c{k}{p}", **b}) + "\n")
