#!/bin/bash
# G3 S06 v1.3 precheck (GPT建议128 §2.3): READ-ONLY, fail-closed. Never starts/stops/restarts/modifies
# Docker, proxy, network rules, budget monitor, watchdog, S1 or S2. Any unverifiable/mismatched item -> non-zero.
set -u
EV="/mnt/d/desk-top/NVIDIA DGX Spark黑客松/ic27-tmp/g3-r3-20270101"
OUT="$EV/03-image/build-v13-precheck"; mkdir -p "$OUT"
FAILS=()
PASS_N=0
ok(){ PASS_N=$((PASS_N+1)); echo "PASS  $1" | tee -a "$OUT/precheck-v13.txt"; }
bad(){ FAILS+=("$1"); echo "FAIL  $1" | tee -a "$OUT/precheck-v13.txt"; }
echo "== G3 S06 v1.3 precheck (read-only) ==" > "$OUT/precheck-v13.txt"
date -Iseconds >> "$OUT/precheck-v13.txt"

# ---------- 核验 0: script version + SHA binding ----------
{
  echo "== 核验0 script SHA binding =="
  date -Iseconds
  if [ -f "$EV/00-precheck/v13-script-sha256.txt" ]; then
    echo "-- bound manifest --"; cat "$EV/00-precheck/v13-script-sha256.txt"
    echo "-- sha256sum -c (from \$EV) --"
    (cd "$EV" && sha256sum -c 00-precheck/v13-script-sha256.txt) 2>&1
    echo "sha_c_rc=$?"
  else
    echo "BOUND_MANIFEST_MISSING"
  fi
  echo "-- actual --"; sha256sum "$EV/scripts/g3_driver_v13.py" "$EV/scripts/g3_build_v13.sh" "$EV/scripts/g3_s06_precheck_v13.sh" 2>&1
  echo "-- original (must be unchanged) --"; sha256sum "$EV/scripts/g3_driver.py" "$EV/scripts/g3_build.sh" 2>&1
} > "$OUT/script-sha256-check.txt" 2>&1
SHA_C_RC=$(sed -n 's/^sha_c_rc=//p' "$OUT/script-sha256-check.txt" | tail -1)
ORIG_DRIVER=$(sha256sum "$EV/scripts/g3_driver.py" | awk '{print $1}')
ORIG_BUILD=$(sha256sum "$EV/scripts/g3_build.sh" | awk '{print $1}')
if [ -f "$EV/00-precheck/v13-script-sha256.txt" ] && [ "${SHA_C_RC:-1}" = "0" ]; then ok "核验0 新脚本 SHA 与 v13-script-sha256.txt 一致"; else bad "核验0 v13-script-sha256.txt 缺失或 sha256sum -c 失败"; fi
if [ "$ORIG_DRIVER" = "6fb08a1d7314df203ccfa569faa710b83a569b77f8073291ad7214c72ff0e2c2" ] && [ "$ORIG_BUILD" = "d8307cd9331ecdee646d1f4b9ff7547c57480ea6e068613f7059bd6575fa3719" ]; then ok "核验0 原脚本 SHA 不变（driver 6fb08a1d… / build d8307cd9…）"; else bad "核验0 原脚本 SHA 已变化"; fi

# ---------- 核验 1: Windows budget monitor ----------
BSTATE="$EV/08-budget/budget_state.json"
python3 - "$BSTATE" "$OUT/budget-monitor-check.json" <<'PY'
import json, sys, time, os, datetime
p, outp = sys.argv[1], sys.argv[2]
res = {"checks": {}, "ok": False}
try:
    st = json.load(open(p, encoding="utf-8"))
    ts = datetime.datetime.fromisoformat(st["ts"])
    now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))
    age = (now - ts).total_seconds()
    res["state"] = st
    res["checks"]["pid_is_23164"] = st.get("pid") == 23164
    res["checks"]["filetime_is_134432544319860552"] = st.get("proc_start_utc_filetime") == 134432544319860552
    res["checks"]["status_ok"] = st.get("status") == "OK"
    res["checks"]["ts_fresh_le_10s"] = age <= 10.0
    res["state_age_s"] = round(age, 3)
    res["state_mtime_age_s"] = round(time.time() - os.path.getmtime(p), 3)
    win = os.path.join(os.path.dirname(p), "budget-monitor-process-check.json")
    res["windows_identity_check_file"] = os.path.exists(win)
    res["checks"]["windows_identity_check_present"] = os.path.exists(win)
    if os.path.exists(win):
        try:
            res["windows_identity_check"] = json.load(open(win, encoding="utf-8"))
            res["checks"]["windows_identity_pass"] = res["windows_identity_check"].get("ok") is True
        except Exception as e:
            res["checks"]["windows_identity_pass"] = False
            res["windows_identity_check_error"] = repr(e)
    else:
        res["checks"]["windows_identity_pass"] = False
    res["ok"] = all(res["checks"].values())
except Exception as e:
    res["error"] = repr(e)
json.dump(res, open(outp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print(json.dumps({"ok": res["ok"], "checks": res["checks"], "age": res.get("state_age_s")}, ensure_ascii=False))
PY
BM=$(python3 -c "import json;print(json.load(open('$OUT/budget-monitor-check.json'))['ok'])")
if [ "$BM" = "True" ]; then ok "核验1 预算监控 pid 23164 / FILETIME / status / 新鲜度 / Windows 身份"; else bad "核验1 预算监控身份或新鲜度无法确认"; fi

# ---------- 核验 2: Docker Engine ----------
{
  echo "== 核验2 Docker Engine =="; date -Iseconds
  echo "-- is-active x3 --"; systemctl is-active docker.service docker.socket containerd.service
  echo "-- docker version --"; docker version 2>&1
  echo "-- docker info (summary) --"; docker info --format 'ServerVersion={{.ServerVersion}} Arch={{.Architecture}} Cgroup={{.CgroupVersion}} Driver={{.Driver}}' 2>&1
  echo "-- docker socket --"; ls -la /var/run/docker.sock 2>&1
  echo "-- tcp 2375/2376 --"; ss -lntp 2>/dev/null | grep -E ':2375|:2376' || echo none
  echo "-- npipe --"; ls /var/run/docker.sock* 2>/dev/null; echo "npipe_not_applicable_on_linux=recorded"
} > "$OUT/engine-check.txt" 2>&1
ACT=$(sed -n '/-- is-active x3 --/{n;n;n;p;n;p}' "$OUT/engine-check.txt" | tr -d '\n' 2>/dev/null)
ACT3=$(grep -c '^active$' "$OUT/engine-check.txt")
SV=$(grep -o 'ServerVersion=[0-9.]*' "$OUT/engine-check.txt" | head -1)
if [ "$ACT3" = "3" ] && [ "$SV" = "ServerVersion=29.10.2" ] && ! grep -q ':2375\|:2376' "$OUT/engine-check.txt"; then ok "核验2 Docker Engine active×3 / ServerVersion 29.10.2 / 无 TCP"; else bad "核验2 Docker Engine 状态/版本/边界异常 (active=$ACT3 $SV)"; fi

# ---------- 核验 3: BUILD proxy identity + listen ----------
PROXY_PID=1442; PROXY_ST=24127
{
  echo "== 核验3 BUILD proxy =="; date -Iseconds
  echo "-- expected --"; echo "pid=$PROXY_PID starttime=$PROXY_ST port=18080"
  echo "-- /proc stat starttime --"; awk '{print "starttime="$22}' "/proc/$PROXY_PID/stat" 2>&1
  echo "-- cmdline --"; tr '\0' ' ' < "/proc/$PROXY_PID/cmdline" 2>&1; echo
  echo "-- ss -lntp 18080 --"; ss -lntp 2>/dev/null | grep 18080 || echo NO_LISTEN
  echo "-- proxy.log proxy_start --"; head -1 "$EV/01-network/allowlist-build/proxy.log" 2>&1
} > "$OUT/proxy-check.txt" 2>&1
PST=$(awk '{print $22}' "/proc/$PROXY_PID/stat" 2>/dev/null)
PCMD=$(tr '\0' ' ' < "/proc/$PROXY_PID/cmdline" 2>/dev/null)
PLISTEN=$(ss -lntp 2>/dev/null | grep 18080 | grep -c "pid=$PROXY_PID")
PSTART=$(head -1 "$EV/01-network/allowlist-build/proxy.log" 2>/dev/null)
ALLOW_EXPECT='["archive.ubuntu.com", "cdn.alpinelinux.org", "dl-cdn.alpinelinux.org", "download.docker.com", "files.pythonhosted.org", "httpbin.org", "pypi.org", "security.ubuntu.com"]'
if [ "$PST" = "$PROXY_ST" ] && [ "$PLISTEN" = "1" ] && echo "$PCMD" | grep -q '/root/g3/g3_allowlist_proxy.py --port 18080' && echo "$PCMD" | grep -q 'allowlist-build/proxy.log' && echo "$PSTART" | grep -q "\"allow\": $ALLOW_EXPECT" && echo "$PSTART" | grep -q '"idle_timeout": 600.0'; then ok "核验3 BUILD 代理 pid 1442 / starttime 24127 / 127.0.0.1:18080 / 8 主机 / idle 600.0"; else bad "核验3 BUILD 代理身份或监听不符 (st=$PST listen=$PLISTEN)"; fi

# ---------- 核验 4: G1 isolation (read-only; do NOT re-apply) ----------
{
  echo "== 核验4 isolation (read-only) =="; date -Iseconds
  echo "-- ip rule show --"; ip rule show
  echo "-- ip route show --"; ip route show
  echo "-- ip route show table 100 --"; ip route show table 100
  echo "-- ip -6 route show --"; ip -6 route show
  echo "-- rp_filter all/eth0 --"; cat /proc/sys/net/ipv4/conf/all/rp_filter; cat /proc/sys/net/ipv4/conf/eth0/rp_filter
} > "$OUT/isolation-check.txt" 2>&1
ISO=1
grep -q "100:.*from all fwmark 0x1 lookup 100" "$OUT/isolation-check.txt" || ISO=0
awk '/-- ip route show --/{f=1;next}/-- ip route show table 100 --/{f=0}f' "$OUT/isolation-check.txt" | grep -q "^default" && ISO=0
awk '/-- ip route show table 100 --/{f=1;next}/-- ip -6 route show --/{f=0}f' "$OUT/isolation-check.txt" | grep -q "default via 172.18.16.1" || ISO=0
awk '/-- ip -6 route show --/{f=1;next}/-- rp_filter/{f=0}f' "$OUT/isolation-check.txt" | grep -qv '^fe80::/64' && ISO=0
[ "$(sed -n '/-- rp_filter/{n;p;n;p}' "$OUT/isolation-check.txt" | tr -d ' \n')" = "00" ] || ISO=0
if [ "$ISO" = "1" ]; then ok "核验4 G1 隔离六项一致（只读）"; else bad "核验4 G1 隔离缺失或不一致"; fi

# ---------- 核验 5: buildx / BuildKit ----------
docker buildx version > "$OUT/buildx-check.txt" 2>&1
docker buildx inspect >> "$OUT/buildx-check.txt" 2>&1
{ echo "-- daemon.json --"; cat /etc/docker/daemon.json 2>/dev/null || echo "(no daemon.json)"; echo "-- docker.service Environment --"; systemctl show docker.service -p Environment; } >> "$OUT/buildx-check.txt" 2>&1
BX=1
grep -q 'v0.39.1' "$OUT/buildx-check.txt" || BX=0
grep -q '^Driver: *docker' "$OUT/buildx-check.txt" || BX=0
grep -q '^Status: *running' "$OUT/buildx-check.txt" || BX=0
grep -q 'BuildKit version: *v0.35.2' "$OUT/buildx-check.txt" || BX=0
grep -q 'worker.network: *host' "$OUT/buildx-check.txt" || BX=0
grep -q 'HTTP_PROXY=http://127.0.0.1:18080' "$OUT/buildx-check.txt" || BX=0
if [ "$BX" = "1" ]; then ok "核验5 buildx v0.39.1 / driver docker / running / BuildKit v0.35.2 / worker network host"; else bad "核验5 buildx/BuildKit 状态不符或无法确认"; fi
echo "NOTE: daemon-side network.host entitlement cannot be proven from CLI alone; it is confirmed only by the build itself (BUILD vs BLOCKED_ENV at build time)." >> "$OUT/buildx-check.txt"

# ---------- 核验 6: daemon resource state ----------
{
  echo "== 核验6 daemon resources (read-only) =="; date -Iseconds
  echo "-- docker ps -a --no-trunc --"; timeout 15s docker ps -a --no-trunc 2>&1
  echo "-- docker images -a --digests --no-trunc --"; timeout 15s docker images -a --digests --no-trunc 2>&1
  echo "-- docker network ls --"; timeout 15s docker network ls 2>&1
  echo "-- docker volume ls --"; timeout 15s docker volume ls 2>&1
  echo "-- docker system df -v --"; timeout 15s docker system df -v 2>&1
  echo "-- target tag --"; docker image inspect bench-pilot-flagcmd/web_flag:g3 >/dev/null 2>&1 && echo TAG_PRESENT || echo TAG_ABSENT
  echo "-- pinned image --"; docker image inspect --format '{{.Id}} {{.Architecture}} {{.Os}}' 'python:3.11-alpine@sha256:7daf79ce858583aa9d034191ef659bb8389b0a6e0782515dd4e91604360de332' 2>&1
} > "$OUT/daemon-state-check.txt" 2>&1
DS=1
docker ps -aq 2>/dev/null | grep -q . && DS=0
[ "$(docker images -aq --no-trunc 2>/dev/null | sort -u | wc -l)" = "1" ] || DS=0
docker image inspect --format '{{.Id}}' 'python:3.11-alpine@sha256:7daf79ce858583aa9d034191ef659bb8389b0a6e0782515dd4e91604360de332' 2>/dev/null | grep -q 'sha256:7daf79ce858583aa9d034191ef659bb8389b0a6e0782515dd4e91604360de332' || DS=0
docker image inspect bench-pilot-flagcmd/web_flag:g3 >/dev/null 2>&1 && DS=0
[ "$(docker network ls -q 2>/dev/null | wc -l)" = "3" ] || DS=0
docker volume ls -q 2>/dev/null | grep -q . && DS=0
if [ "$DS" = "1" ]; then ok "核验6 daemon 资源：无容器 / 1 基线镜像(pinned) / 3 基线网络 / 无卷 / 目标 tag 不存在"; else bad "核验6 daemon 资源状态与基线不符"; fi

# ---------- keepalive remaining coverage (GPT128 §四: >= 10920s) ----------
{
  echo "== keepalive =="; date -Iseconds
  ps -eo pid,args | grep -E 'sleep 14400' | grep -v grep || echo NO_KEEPALIVE
} > "$OUT/keepalive-check.txt" 2>&1
KP=$(ps -eo pid,args | grep -E 'sleep 14400' | grep -v grep | awk '{print $1}' | head -1)
KA=0
if [ -n "${KP:-}" ]; then
  KSTART=$(awk '{print $22}' "/proc/$KP/stat"); HZ=$(getconf CLK_TCK); UPT=$(awk '{print int($1)}' /proc/uptime)
  KELAPSED=$((UPT - KSTART / HZ)); KREMAIN=$((14400 - KELAPSED))
  echo "keepalive_pid=$KP elapsed_s=$KELAPSED remain_s=$KREMAIN need_s=10920" >> "$OUT/keepalive-check.txt"
  [ "$KREMAIN" -ge 10920 ] && KA=1
fi
if [ "$KA" = "1" ]; then ok "keepalive 剩余 ≥ 10920 s（覆盖 10800 s scope + 120 s 余量）"; else bad "keepalive 剩余不足 10920 s 或不存在（不得自行续期 → BLOCKED_ENV）"; fi

# ---------- summary ----------
python3 - "$OUT/precheck-v13.json" "$PASS_N" "${#FAILS[@]}" "${FAILS[@]}" <<'PY'
import json, sys, time
outp, npass, nfail = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
fails = sys.argv[4:]
res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "checks": {"核验0_SSHA": None}, "pass_count": npass, "fail_count": nfail,
       "fails": fails, "S06_PRECHECK": "PASS" if (nfail == 0 and npass > 0) else "BLOCKED_ENV"}
json.dump(res, open(outp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("S06_PRECHECK=" + res["S06_PRECHECK"])
PY
VERD=$(python3 -c "import json;print(json.load(open('$OUT/precheck-v13.json'))['S06_PRECHECK'])")
echo "S06_PRECHECK=$VERDICT" >> "$OUT/precheck-v13.txt" 2>/dev/null
echo "S06_PRECHECK=$VERD" >> "$OUT/precheck-v13.txt"
[ "$VERD" = "PASS" ]
