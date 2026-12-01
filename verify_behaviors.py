"""webview-cookie-sync 六项修复的端到端行为自检（不依赖仓库契约测试）。

运行：
    python3 verify_behaviors.py
    python3 -I verify_behaviors.py   # 隔离模式也可（脚本自行把仓库根加入 sys.path）

覆盖：
  0. 15 个入口 f(1) 均返回非 None 的 dict 且 ok；Report 支持属性访问
  1. 会话按共享存储同步（WebView 登录 -> 原生 200；反向轮转同步；独立容器对照 401）
  2. 票据按幂等消费（连点 3 次：consumed/replayed/replayed，同一落地页零白屏；
     连点合并器；过期/未知兜底；旧链路第二次白屏）
  3. 返回按导航栈桥接（固定 5 次返回的动作序列；SPA 镜像失步 reconcile；
     旧实现第 3 次即退出并跳过 2 层 web 历史）
  4. 过期按时刻比较（6 时区扫描判定不变；旧挂钟模型跨太平洋->北京提前 16h；
     HTTP Date / Max-Age 都折算为 UTC 瞬间）
  5. 清理按凭据白名单（清 7 项、保 3 凭据、清理后与下次启动均 200；
     旧清理清空 3 凭据 -> 401；空白名单失败安全；显式 key 白名单）
  6. 弹窗按容器策略（allow 2 / block 4 / route_native 1；OAuth 弹窗共享存储
     并登录成功；自动弹窗/不可信/intent 拦截；窗口上限；旧一刀切拦掉合法 OAuth）
  7. 九个生命周期入口、JSON 持久化往返、降级矩阵、多种子确定性、canonical 重放一致、
     自定义脚本未知 op 结构化失败
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mobile.wvcookie as wv  # noqa: E402

failures: list[str] = []
checks_run = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global checks_run
    checks_run += 1
    status = "PASS" if cond else "FAIL"
    if not cond:
        failures.append(f"{name} {detail}")
    print(f"[{status}] {name}" + (f" -- {detail}" if detail and not cond else ""))


ENTRIES = [
    "wvc_session_share", "wvc_ticket_once", "wvc_back_bridge",
    "wvc_expiry_instant", "wvc_credential_keep", "wvc_popup_policy",
    "load_wvcookie", "build_wvcookie", "render_wvcookie", "validate_wvcookie",
    "metrics_wvcookie", "audit_wvcookie", "fallback_wvcookie",
    "determinism_wvcookie", "replay_wvcookie",
]

# ---------------------------------------------------------------------------
# 0. 统一契约
# ---------------------------------------------------------------------------
reports = {}
for name in ENTRIES:
    try:
        r = getattr(wv, name)(1)
    except Exception as exc:  # noqa: BLE001
        check(f"{name}(1) returns", False, f"raised {type(exc).__name__}: {exc}")
        continue
    reports[name] = r
    check(f"{name}(1) non-None dict", isinstance(r, dict) and r is not None)
    check(f"{name}(1) ok", r.get("ok") is True, f"ok={r.get('ok')}")
    check(f"{name}(1) attribute access", getattr(r, "ok", None) is not None)

check("Report nested attribute access",
      reports["wvc_session_share"].fixed.native_request.status == 200)

# ---------------------------------------------------------------------------
# 1. 会话按共享存储同步
# ---------------------------------------------------------------------------
s = reports["wvc_session_share"]
check("session all requirement checks met", s["all_requirements_met"] is True,
      str(s["requirement_checks"]))
check("session fixed uses one shared store", s["fixed"]["shared_storage"] is True)
check("session native after web login 200",
      s["fixed"]["native_request"]["status"] == 200,
      str(s["fixed"]["native_request"]))
check("session native authenticated with web session id",
      s["fixed"]["native_request"]["session_id"] == "SESS-WV-SHARE-0001")
check("session web/native same session",
      s["fixed"]["web_request"]["session_id"] == s["fixed"]["native_request"]["session_id"])
rot = s["fixed"]["reverse_rotation"]
check("session reverse rotation old->new",
      rot["old_value"] == "SESS-WV-SHARE-0001" and rot["new_value"] == "SESS-WV-SHARE-0002")
check("session native rotation propagates to webview", rot["web_sees_new_value"] is True)
check("session store revision advanced to 2",
      s["fixed"]["store_revision_after_rotation"] == 2)
check("session naive web login works (200)", s["naive"]["web_request"]["status"] == 200)
check("session naive native still 401",
      s["naive"]["native_request"]["status"] == 401
      and s["naive"]["native_request"]["authenticated"] is False)
check("session naive split brain flagged", s["naive"]["split_brain"] is True)
check("session naive rotation does not sync",
      s["naive"]["web_stale_after_native_rotation"] == "SESS-WV-SHARE-0001")

# 共享存储持久化往返
store = wv.SharedSessionStore(now=wv.CANONICAL_NOW)
store.put(wv.parse_set_cookie(
    "sessionid=VERIFY-PERSIST; Domain=example.com; Path=/; Max-Age=3600; Secure",
    now=wv.CANONICAL_NOW), source="webview")
with tempfile.TemporaryDirectory() as td:
    p = Path(td) / "shared.json"
    p.write_text(json.dumps(store.snapshot()), encoding="utf-8")
    restored = wv.SharedSessionStore.from_snapshot(json.loads(p.read_text(encoding="utf-8")))
    auth = restored.authenticate("https://api.example.com/me", now=wv.CANONICAL_NOW + 120)
    check("session shared store JSON round-trip keeps login",
          auth["authenticated"] and auth["session_id"] == "VERIFY-PERSIST", str(auth))

# ---------------------------------------------------------------------------
# 2. 票据按幂等消费
# ---------------------------------------------------------------------------
t = reports["wvc_ticket_once"]
check("ticket all requirement checks met", t["all_requirements_met"] is True,
      str(t["requirement_checks"]))
f = t["fixed"]
check("ticket tap statuses consumed/replayed/replayed",
      [x["status"] for x in f["taps"]] == ["consumed", "replayed", "replayed"])
check("ticket effective redemption exactly 1", f["effective_redemptions"] == 1)
check("ticket idempotent replays count 2", f["idempotent_replays"] == 2)
check("ticket all landings identical", f["both_landings_equal"] is True)
check("ticket fixed zero white screens", f["white_screen_count"] == 0)
check("ticket every tap renders a page", all(x["page"] for x in f["taps"]))
g = f["tap_guard"]
check("ticket coalescer merges rapid second tap",
      g["acquire_results"] == [True, False, True] and g["coalesced"] == 1)
check("ticket expired gets fallback page",
      f["expired"]["status"] == "expired" and f["expired"]["white_screen"] is False
      and f["expired"]["page"] == "TicketExpiredPage")
check("ticket unknown gets structured landing",
      f["unknown"]["status"] == "unknown" and f["unknown"]["white_screen"] is False)
n = t["naive"]
check("ticket naive first consume ok", n["taps"][0]["status"] == "consumed")
check("ticket naive second consume missing", n["taps"][1]["status"] == "missing"
      and n["taps"][1]["error_code"] == "TICKET_ALREADY_CONSUMED")
check("ticket naive second jump white screen",
      n["second_white_screen"] is True and n["white_screen_count"] == 1)

# 直接对 TicketStore 做三次重复消费
ts = wv.TicketStore(now=10_000)
ts.issue("T", target="native://p", payload={"k": "v"}, ttl=100)
a = ts.consume("T", now=10_001)
b1 = ts.consume("T", now=10_002)
b2 = ts.consume("T", now=10_003)
check("ticket store repeat receipts stable",
      a["status"] == "consumed" and b1["status"] == "replayed"
      and b2["replay_count"] == 2 and b1["landing"] == a["landing"]
      and b1["result"]["payload"] == {"k": "v"})

# ---------------------------------------------------------------------------
# 3. 返回按导航栈桥接
# ---------------------------------------------------------------------------
b = reports["wvc_back_bridge"]
check("back all requirement checks met", b["all_requirements_met"] is True,
      str(b["requirement_checks"]))
bf = b["fixed"]
check("back fixed action sequence",
      bf["actions"] == ["native_stack_pop", "web_history_back", "web_history_back",
                         "native_stack_pop", "exit_app"], str(bf["actions"]))
check("back exit only at press 5", bf["exit_press"] == 5)
check("back preserves two web history steps", bf["web_back_count"] == 2)
check("back trace final decision exits at root", bf["trace"][-1]["action"] == "exit_app"
      and bf["trace"][-1]["activity"] == "HomeActivity")
d = b["desync_repair"]
check("back desync stale mirror detected",
      d["stale_mirror_depth"] == 1 and d["actual_web_depth"] == 3)
check("back reconcile corrections detail",
      len(d["corrections"]) == 1 and d["corrections"][0]["missing_entries"] == 2)
check("back reconcile repairs mirror to 3", d["reconciled_mirror_depth"] == 3)
check("back reconciled sequence",
      d["reconciled_actions"] == ["web_history_back", "web_history_back",
                                   "native_stack_pop"])
nb = b["naive"]
check("back naive skips two web layers", nb["skipped_web_layers"] == 2)
check("back naive exits at press 3", nb["exit_press"] == 3)
check("back naive symptom reproduced", nb["actions"][2] == "exit_app")

# ---------------------------------------------------------------------------
# 4. 过期按时刻比较
# ---------------------------------------------------------------------------
e = reports["wvc_expiry_instant"]
check("expiry all requirement checks met", e["all_requirements_met"] is True,
      str(e["requirement_checks"]))
check("expiry fixed valid at check instant", e["fixed"]["expired_at_check"] is False)
check("expiry fixed expired exactly at expiry instant",
      e["fixed"]["expired_at_expiry_instant"] is True)
check("expiry fixed verdict stable across 6 offsets",
      all(row["fixed_expired_at_check"] is False for row in e["sweep"]))
check("expiry naive flags premature after crossing", e["naive"]["expired_at_check"] is True)
check("expiry naive premature exactly offset delta 16h",
      e["naive"]["premature_seconds"] == 57_600 and e["naive"]["premature_hours"] == 16.0,
      str(e["naive"]["premature_seconds"]))
check("expiry naive cutoff lands 2026-12-02T04:00:00Z",
      e["naive"]["buggy_cutoff_iso"] == "2026-12-02T04:00:00Z",
      e["naive"]["buggy_cutoff_iso"])
check("expiry HTTP-date parsed as UTC instant", e["header_probe"]["match"] is True)
check("expiry Max-Age builds same instant",
      e["header_probe"]["max_age_expires_at"] == e["canonical"]["expires_at"])
check("expiry session cookie timezone independent", e["session_cookie_expired"] is False)

# ---------------------------------------------------------------------------
# 5. 清理按凭据白名单
# ---------------------------------------------------------------------------
c = reports["wvc_credential_keep"]
check("cleanup all requirement checks met", c["all_requirements_met"] is True,
      str(c["requirement_checks"]))
cf = c["fixed"]
check("cleanup removes exactly 7 items", cf["removed_count"] == 7)
check("cleanup keeps exactly 3 credentials", cf["kept_count"] == 3
      and cf["protected_credential_count"] == 3)
check("cleanup freed bytes deterministic", cf["removed_bytes"] == 31_000_096,
      str(cf["removed_bytes"]))
check("cleanup kept credential ids",
      set(cf["kept_keys"]) == {"cred-session", "cred-access", "cred-refresh"})
check("cleanup removes tracking/preference cookies",
      "cookie-tracking" in cf["removed_keys"] and "cookie-pref" in cf["removed_keys"])
check("cleanup login survives and authenticated", cf["login_survived"] is True
      and cf["post_cleanup_auth"]["status"] == 200
      and cf["post_cleanup_auth"]["session_id"] == "SESS-WV-CLEAN-0001")
check("cleanup next launch still logged in",
      cf["next_launch_auth"]["authenticated"] is True
      and cf["next_launch_auth"]["session_id"] == "SESS-WV-CLEAN-0001")
cn = c["naive"]
check("cleanup naive wipes 3 credentials", cn["credentials_wiped"] == 3)
check("cleanup naive post-cleanup 401", cn["post_cleanup_auth"]["status"] == 401)
check("cleanup naive forces re-login", cn["relogin_required"] is True
      and cn["next_launch_logged_in"] is False)
sf = c["empty_whitelist_safeguard"]
check("cleanup empty whitelist fails safe",
      sf["safeguard"] is True and sf["protected_credential_count"] == 3)

# 显式 key 白名单
vault = [{"id": "cache", "kind": "http_cache", "bytes": 1},
         {"id": "secret", "kind": "login_cookie", "name": "sessionid",
          "domain": "evil.example", "credential": True}]
wl = wv.CredentialWhitelist(domains=(), names=(),
                             keys=("evil.example|/|sessionid",))
r = wv.CacheCleaner().clean(vault, wl)
check("cleanup explicit key protects arbitrary-domain credential",
      r["removed_keys"] == ["cache"] and r["kept_keys"] == ["secret"])

# ---------------------------------------------------------------------------
# 6. 弹窗按容器策略
# ---------------------------------------------------------------------------
p = reports["wvc_popup_policy"]
check("popup all requirement checks met", p["all_requirements_met"] is True,
      str(p["requirement_checks"]))
pf = p["fixed"]
check("popup decision counts allow2/block4/route1",
      pf["counts"] == {"allow": 2, "block": 4, "route_native": 1}, str(pf["counts"]))
by_id = {row["id"]: row for row in pf["trace"]}
check("popup OAuth trusted gesture allowed in managed container",
      by_id["pop-oauth"]["decision"] == "allow"
      and by_id["pop-oauth"]["container"] == "managed_popup_webview"
      and by_id["pop-oauth"]["shares_shared_store"] is True)
check("popup OAuth session propagates into shared store",
      pf["oauth_session_propagated"] is True)
check("popup auto ad blocked no gesture",
      by_id["pop-auto-ad"]["decision"] == "block"
      and by_id["pop-auto-ad"]["reason"] == "AUTO_POPUP_WITHOUT_GESTURE")
check("popup auto tracker blocked", by_id["pop-auto-tracker"]["decision"] == "block")
check("popup same-origin gesture allowed",
      by_id["pop-same-origin"]["decision"] == "allow")
check("popup custom scheme routed native",
      by_id["pop-scheme"]["decision"] == "route_native"
      and by_id["pop-scheme"]["container"] == "native")
check("popup untrusted gesture host blocked",
      by_id["pop-untrusted-click"]["decision"] == "block"
      and by_id["pop-untrusted-click"]["reason"] == "HOST_NOT_TRUSTED")
check("popup intent scheme blocked",
      by_id["pop-intent"]["decision"] == "block"
      and by_id["pop-intent"]["reason"] == "UNSUPPORTED_SCHEME")
check("popup window limit enforced",
      [x["decision"] for x in pf["capacity_probe"]] == ["allow", "allow", "block"]
      and pf["capacity_probe"][-1]["reason"] == "POPUP_WINDOW_LIMIT")
pn = p["naive"]
check("popup naive blocks OAuth", pn["oauth_decision"] == "block")
check("popup naive blocks both legitimate popups",
      pn["legitimate_blocked_ids"] == ["pop-oauth", "pop-same-origin"])
check("popup naive OAuth flow cannot complete", pn["oauth_completed"] is False)
check("popup malformed request default deny",
      wv.PopupContainerPolicy().evaluate({"url": ""})["decision"] == "block")

# ---------------------------------------------------------------------------
# 7. 生命周期 / 流水线 / 持久化 / 降级 / 确定性 / 重放
# ---------------------------------------------------------------------------
lv = reports["load_wvcookie"]
check("load(1) bootstraps shared document", lv["loaded"] is True
      and lv["cookie_count"] >= 1 and lv["cookie_document"]["schema"] == wv.SCHEMA_VERSION)

with tempfile.TemporaryDirectory() as td:
    doc = wv.canonical_cookie_document()
    p = Path(td) / "wvc_cookies.json"
    p.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    lr = wv.load_wvcookie(str(p))
    check("load from JSON path restores 3 cookies",
          lr["ok"] and lr["cookie_count"] == 3 and lr["source"] == str(p))

bd = reports["build_wvcookie"]
check("build all components ready",
      bd["built"] is True and all(v == "ready" for v in bd["components"].values()))
check("build counts present", bd["counts"]["cookies"] >= 1 and bd["counts"]["tickets"] == 1)

rd = reports["render_wvcookie"]
check("render green with lines", rd["rendered"] is True and rd["line_count"] >= 10
      and rd["ok"] is True, f"ok={rd['ok']}")
check("render emits Set-Cookie lines", any(x.startswith("Set-Cookie:") for x in rd["cookie_lines"]))
check("render navigation actions e2e sequence",
      rd["navigation_actions"] == ["native_stack_pop", "web_history_back",
                                    "native_stack_pop", "exit_app"])
check("render popup counts", rd["popup_counts"] == {"allow": 2, "block": 4, "route_native": 1})

vd = reports["validate_wvcookie"]
check("validate canonical world ok", vd["ok"] is True and vd["valid_config"] is True)
check("validate rejects bad configs", vd["bad_config_rejected"] is True)
check("validate all invariant checks true", all(vd["checks"].values()), str(vd["checks"]))

md = reports["metrics_wvcookie"]
check("metrics all requirements met", md["all_requirements_met"] is True
      and all(md["checks"].values()))
m = md["metrics"]
check("metrics key quanta",
      m["session_fixed_native_status"] == 200
      and m["session_naive_native_status"] == 401
      and m["ticket_effective_redemptions"] == 1
      and m["ticket_white_screens_naive"] == 1
      and m["back_fixed_exit_press"] == 5 and m["back_naive_exit_press"] == 3
      and m["expiry_naive_premature_seconds"] == 57_600
      and m["cleanup_protected_credentials"] == 3
      and m["cleanup_login_survived"] is True
      and m["popup_counts"] == {"allow": 2, "block": 4, "route_native": 1})

au = reports["audit_wvcookie"]
check("audit all stages ran", au["all_stages_ran"] is True
      and all(au["stage_coverage"].values()), str(au["stage_coverage"]))
check("audit seq monotonic", au["seq_monotonic"] is True and au["event_count"] >= 8)
check("audit contains six stage event families",
      all(au["by_type"].get(t, 0) > 0 for t in (
          "SESSION_SHARED_SYNC", "TICKET_IDEMPOTENT_CONSUME", "BACK_BRIDGE_DISPATCH",
          "EXPIRY_INSTANT_COMPARED", "CREDENTIAL_WHITELIST_CLEAN",
          "POPUP_POLICY_DECISION", "E2E_FLOW_COMPLETE")))

fb = reports["fallback_wvcookie"]
check("fallback matrix all safe", fb["all_safe"] is True)
check("fallback all errors structured", fb["all_errors_structured"] is True)
check("fallback six scenarios recovered",
      fb["scenario_count"] == 6
      and all(x["recovered"] and x["safe"] and x["structured_error"] for x in fb["scenarios"]))
single = wv.fallback_wvcookie("CLEANUP_WHITELIST_EMPTY")
check("fallback single scenario by name",
      single["scenario"] == "CLEANUP_WHITELIST_EMPTY" and single["recovered"] is True)
try:
    wv.fallback_wvcookie("NO_SUCH")
    check("fallback unknown scenario raises", False)
except wv.WVCookieConfigError:
    check("fallback unknown scenario raises", True)

for seed in (1, 2, 3, 7, 42):
    det = wv.determinism_wvcookie(seed=seed)
    check(f"determinism seed={seed} identical",
          det["deterministic"] is True and det["diff"] == []
          and det["sim_rerun_identical"] is True, str(det["diff"][:3]))

rp = reports["replay_wvcookie"]
check("replay canonical 8 steps ok", rp["ok"] is True and rp["replayed"] == 8
      and rp["run_ok"] is True and rp["validation_ok"] is True)
check("replay matches canonical pipeline snapshot", rp["replay_matches"] is True)

custom = wv.replay_wvcookie([{"op": "load_document"}, {"op": "unknown_op"}])
check("replay custom unknown op structured failure",
      custom["run_ok"] is False and custom["steps"][1]["ok"] is False
      and "unknown op" in custom["steps"][1]["error"]
      and "known_ops" in custom["steps"][1])

# 直接跑 canonical 流水线并校验
world, run = wv.run_canonical_pipeline(seed=1)
verdict = wv.validate_world(world)
check("canonical pipeline run ok", run["ok"] is True)
check("canonical world verdict ok", verdict["ok"] is True, str(verdict["errors"]))
e2e = world["e2e"]
check("e2e all 8 stages ok", e2e["all_stages_ok"] is True
      and len(e2e["stages"]) == 8,
      str([s for s in e2e["stages"] if not s["ok"]]))

print()
print(f"checks run: {checks_run}, failures: {len(failures)}")
if failures:
    print("SOME FAILED")
    for f in failures:
        print(" -", f)
    sys.exit(1)
print("ALL PASS")
sys.exit(0)
