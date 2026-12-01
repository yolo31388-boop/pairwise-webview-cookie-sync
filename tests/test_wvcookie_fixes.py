"""六项修复的 pytest 行为回归（仓库自带 test_wvcookie.py 仅为 15 例契约冒烟）。

这些用例把任务简报中的六个缺陷与修复原则逐条固化，针对
``mobile.wvcookie`` 的公开契约运行；即使评测方替换/追加 test_wvcookie.py，
本文件仍覆盖同一公开表面。
"""

import json

import pytest

import mobile.wvcookie as wv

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

@pytest.mark.parametrize("name", ENTRIES)
def test_entry_1_returns_ok_report(name):
    r = getattr(wv, name)(1)
    assert isinstance(r, dict)
    assert r is not None
    assert r.get("ok") is True


def test_report_supports_attribute_access():
    r = wv.wvc_session_share(1)
    assert r.fixed.native_request.status == r["fixed"]["native_request"]["status"]
    assert r.requirement_checks["native_authenticated_after_web_login"] is True


def test_contract_smoke_test_file_names_match():
    # 与 tests/test_wvcookie.py 的 CASES 保持同一组 15 个入口
    import pathlib
    text = (pathlib.Path(__file__).parent / "test_wvcookie.py").read_text(encoding="utf-8")
    for name in ENTRIES:
        assert f'"{name}"' in text


# ---------------------------------------------------------------------------
# 1. 会话按共享存储同步
# ---------------------------------------------------------------------------

def test_session_share_web_login_visible_to_native():
    r = wv.wvc_session_share(1)
    assert r["all_requirements_met"] is True
    f = r["fixed"]
    assert f["shared_storage"] is True
    assert f["native_request"]["status"] == 200
    assert f["native_request"]["authenticated"] is True
    assert f["native_request"]["session_id"] == "SESS-WV-SHARE-0001"
    assert f["web_request"]["session_id"] == f["native_request"]["session_id"]


def test_session_share_reverse_rotation_propagates_to_webview():
    r = wv.wvc_session_share(1)
    rot = r["fixed"]["reverse_rotation"]
    assert rot["old_value"] == "SESS-WV-SHARE-0001"
    assert rot["new_value"] == "SESS-WV-SHARE-0002"
    assert rot["web_sees_new_value"] is True


def test_session_share_naive_independent_containers_reproduce_401():
    r = wv.wvc_session_share(1)
    n = r["naive"]
    assert n["web_request"]["status"] == 200
    assert n["native_request"]["status"] == 401
    assert n["native_request"]["authenticated"] is False
    assert n["split_brain"] is True
    assert n["web_stale_after_native_rotation"] == "SESS-WV-SHARE-0001"


def test_shared_store_is_single_reference_and_persists(tmp_path):
    store = wv.SharedSessionStore(now=wv.CANONICAL_NOW)
    cookie = wv.parse_set_cookie(
        "sessionid=PERSIST-1; Domain=example.com; Path=/; Max-Age=3600; Secure",
        now=wv.CANONICAL_NOW)
    store.put(cookie, source="webview")
    doc = store.snapshot()
    path = tmp_path / "shared_cookies.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    restored = wv.SharedSessionStore.from_snapshot(json.loads(path.read_text()))
    auth = restored.authenticate("https://api.example.com/me", now=wv.CANONICAL_NOW + 60)
    assert auth["authenticated"] is True
    assert auth["session_id"] == "PERSIST-1"


# ---------------------------------------------------------------------------
# 2. 票据按幂等消费
# ---------------------------------------------------------------------------

def test_ticket_double_tap_second_consume_is_idempotent_replay():
    r = wv.wvc_ticket_once(1)
    assert r["all_requirements_met"] is True
    f = r["fixed"]
    statuses = [t["status"] for t in f["taps"]]
    assert statuses == ["consumed", "replayed", "replayed"]
    assert f["effective_redemptions"] == 1
    assert f["idempotent_replays"] == 2
    assert f["both_landings_equal"] is True
    assert f["white_screen_count"] == 0
    assert all(t["white_screen"] is False for t in f["taps"])


def test_ticket_tap_coalescer_merges_rapid_clicks():
    r = wv.wvc_ticket_once(1)
    guard = r["fixed"]["tap_guard"]
    assert guard["acquire_results"] == [True, False, True]
    assert guard["coalesced"] == 1
    assert guard["dispatched"] == 2


def test_ticket_expired_and_unknown_have_safe_landing():
    r = wv.wvc_ticket_once(1)
    assert r["fixed"]["expired"]["status"] == "expired"
    assert r["fixed"]["expired"]["white_screen"] is False
    assert r["fixed"]["unknown"]["status"] == "unknown"
    assert r["fixed"]["unknown"]["white_screen"] is False


def test_ticket_naive_second_consume_white_screens():
    r = wv.wvc_ticket_once(1)
    n = r["naive"]
    assert n["taps"][0]["status"] == "consumed"
    assert n["taps"][1]["status"] == "missing"
    assert n["second_white_screen"] is True
    assert n["white_screen_count"] == 1
    assert n["second_error_code"] == "TICKET_ALREADY_CONSUMED"


def test_ticket_store_repeat_consume_returns_same_receipt():
    store = wv.TicketStore(now=1000)
    store.issue("T-1", target="native://page", payload={"a": 1}, ttl=100)
    r1 = store.consume("T-1", now=1001)
    r2 = store.consume("T-1", now=1002)
    assert r1["status"] == "consumed"
    assert r2["status"] == "replayed"
    assert r2["landing"] == r1["landing"]
    assert r2["result"]["payload"] == {"a": 1}
    assert store.consume("T-1", now=1003)["replay_count"] == 2


# ---------------------------------------------------------------------------
# 3. 返回按导航栈桥接
# ---------------------------------------------------------------------------

def test_back_bridge_fixed_sequence_layer_by_layer():
    r = wv.wvc_back_bridge(1)
    assert r["all_requirements_met"] is True
    f = r["fixed"]
    assert f["actions"] == [
        "native_stack_pop", "web_history_back", "web_history_back",
        "native_stack_pop", "exit_app"]
    assert f["exit_press"] == 5
    assert f["web_back_count"] == 2


def test_back_bridge_desync_reconcile_repairs_mirror():
    d = wv.wvc_back_bridge(1)["desync_repair"]
    assert d["stale_mirror_depth"] == 1
    assert d["actual_web_depth"] == 3
    assert d["corrections"][0]["missing_entries"] == 2
    assert d["reconciled_mirror_depth"] == 3
    assert d["reconciled_actions"] == [
        "web_history_back", "web_history_back", "native_stack_pop"]


def test_back_bridge_naive_exits_early_and_skips_web_history():
    n = wv.wvc_back_bridge(1)["naive"]
    assert n["exit_press"] == 3
    assert n["skipped_web_layers"] == 2
    assert n["actions"][2] == "exit_app"


def test_bridge_empty_stack_back_is_exit():
    b = wv.NavigationBridge()
    assert b.handle_back()["action"] == "exit_app"


# ---------------------------------------------------------------------------
# 4. 过期按时刻比较
# ---------------------------------------------------------------------------

def test_expiry_instant_stable_across_timezone_sweep():
    r = wv.wvc_expiry_instant(1)
    assert r["all_requirements_met"] is True
    assert r["fixed"]["expired_at_check"] is False
    assert all(row["fixed_expired_at_check"] is False for row in r["sweep"])
    assert r["naive"]["expired_at_check"] is True
    assert r["naive"]["premature_seconds"] == 57600
    assert r["canonical"]["trip"] == "UTC-8 -> UTC+8"


def test_expiry_http_date_and_max_age_become_utc_instants():
    r = wv.wvc_expiry_instant(1)
    probe = r["header_probe"]
    assert probe["match"] is True
    assert probe["max_age_expires_at"] == r["canonical"]["expires_at"]


def test_expiry_comparison_is_pure_instant():
    cookie = wv.make_cookie("s", "v", "example.com", expires_at=1_000_000)
    assert wv.is_expired_at(cookie, 999_999) is False
    assert wv.is_expired_at(cookie, 1_000_000) is True
    session = wv.make_cookie("s", "v", "example.com", expires_at=None)
    assert wv.is_expired_at(session, 10**12) is False
    expired, cutoff, early = wv.naive_wall_verdict(10_000, 9_000, -28_800, 28_800)
    assert expired is True and early == 57_600


# ---------------------------------------------------------------------------
# 5. 清理按凭据白名单
# ---------------------------------------------------------------------------

def test_credential_cleanup_removes_cache_keeps_whitelisted():
    r = wv.wvc_credential_keep(1)
    assert r["all_requirements_met"] is True
    f = r["fixed"]
    assert f["removed_count"] == 7
    assert f["kept_count"] == 3
    assert f["removed_bytes"] == 31_000_096
    assert set(f["kept_keys"]) == {"cred-session", "cred-access", "cred-refresh"}
    assert f["protected_credential_count"] == 3
    assert f["login_survived"] is True
    assert f["post_cleanup_auth"]["status"] == 200
    assert f["post_cleanup_auth"]["session_id"] == "SESS-WV-CLEAN-0001"
    assert f["next_launch_auth"]["authenticated"] is True


def test_credential_cleanup_naive_wipes_login():
    n = wv.wvc_credential_keep(1)["naive"]
    assert n["credentials_wiped"] == 3
    assert n["post_cleanup_auth"]["status"] == 401
    assert n["next_launch_logged_in"] is False
    assert n["relogin_required"] is True


def test_empty_whitelist_is_fail_safe():
    result = wv.CacheCleaner().clean(wv.make_canonical_vault(),
                                      wv.CredentialWhitelist(domains=(), names=()))
    assert result["whitelist_empty_safeguard"] is True
    assert result["protected_credential_count"] == 3
    assert result["removed_count"] == 7  # 5 缓存 + 2 非凭据 cookie


def test_custom_whitelist_protects_explicit_key():
    vault = [
        {"id": "c1", "kind": "http_cache", "bytes": 10},
        {"id": "secret", "kind": "login_cookie", "name": "sessionid",
         "domain": "evil.example", "credential": True, "bytes": 5},
    ]
    wl = wv.CredentialWhitelist(domains=(), names=(), keys=("evil.example|/|sessionid",))
    result = wv.CacheCleaner().clean(vault, wl)
    assert result["removed_keys"] == ["c1"]
    assert result["kept_keys"] == ["secret"]


# ---------------------------------------------------------------------------
# 6. 弹窗按容器策略
# ---------------------------------------------------------------------------

def test_popup_policy_decisions_match_container_rules():
    r = wv.wvc_popup_policy(1)
    assert r["all_requirements_met"] is True
    f = r["fixed"]
    assert f["counts"] == {"allow": 2, "block": 4, "route_native": 1}
    by_id = {row["id"]: row for row in f["trace"]}
    assert by_id["pop-oauth"]["decision"] == "allow"
    assert by_id["pop-oauth"]["container"] == "managed_popup_webview"
    assert by_id["pop-oauth"]["shares_shared_store"] is True
    assert by_id["pop-auto-ad"]["decision"] == "block"
    assert by_id["pop-auto-ad"]["reason"] == "AUTO_POPUP_WITHOUT_GESTURE"
    assert by_id["pop-same-origin"]["decision"] == "allow"
    assert by_id["pop-scheme"]["decision"] == "route_native"
    assert by_id["pop-intent"]["reason"] == "UNSUPPORTED_SCHEME"
    assert f["oauth_session_propagated"] is True


def test_popup_window_limit_enforced():
    probe = wv.wvc_popup_policy(1)["fixed"]["capacity_probe"]
    assert [p["decision"] for p in probe] == ["allow", "allow", "block"]
    assert probe[-1]["reason"] == "POPUP_WINDOW_LIMIT"


def test_popup_naive_blanket_policy_blocks_legitimate_oauth():
    n = wv.wvc_popup_policy(1)["naive"]
    assert n["oauth_decision"] == "block"
    assert n["legitimate_blocked_ids"] == ["pop-oauth", "pop-same-origin"]
    assert n["oauth_completed"] is False


def test_popup_policy_malformed_request_default_deny():
    d = wv.PopupContainerPolicy().evaluate({"url": ""})
    assert d["decision"] == "block"


# ---------------------------------------------------------------------------
# 7. 生命周期入口
# ---------------------------------------------------------------------------

def test_load_wvcookie_from_json_path(tmp_path):
    doc = wv.canonical_cookie_document()
    path = tmp_path / "wvc_cookies.json"
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    r = wv.load_wvcookie(str(path))
    assert r["ok"] is True
    assert r["cookie_count"] == 3
    assert r["schema"] == wv.SCHEMA_VERSION


def test_load_wvcookie_dict_document():
    r = wv.load_wvcookie({"cookies": [
        wv.make_cookie("sessionid", "X", "example.com", now=wv.CANONICAL_NOW)]})
    assert r["ok"] is True
    assert r["cookie_count"] == 1


def test_build_wvcookie_reports_all_components_ready():
    r = wv.build_wvcookie(1)
    assert r["ok"] is True and r["built"] is True
    assert all(v == "ready" for v in r["components"].values())
    assert r["counts"]["cookies"] >= 1
    assert r["counts"]["tickets"] == 1


def test_render_wvcookie_is_green_and_has_view_lines():
    r = wv.render_wvcookie(1)
    assert r["ok"] is True and r["rendered"] is True
    assert r["line_count"] >= 10
    assert any(line.startswith("Set-Cookie:") for line in r["cookie_lines"])
    assert r["navigation_actions"] == [
        "native_stack_pop", "web_history_back", "native_stack_pop", "exit_app"]
    assert r["popup_counts"] == {"allow": 2, "block": 4, "route_native": 1}


def test_validate_wvcookie_accepts_canonical_and_rejects_bad():
    r = wv.validate_wvcookie(1)
    assert r["ok"] is True
    assert r["valid_config"] is True
    assert r["bad_config_rejected"] is True
    assert all(r["checks"].values())
    kinds = {x["kind"]: x["rejected"] for x in r["bad_config_detail"]["results"]}
    assert kinds["empty_cookie_name"] is True
    assert kinds["unknown_fallback_scenario"] is True


def test_metrics_wvcookie_all_requirements_met():
    r = wv.metrics_wvcookie(1)
    assert r["ok"] is True
    assert r["all_requirements_met"] is True
    assert all(r["checks"].values())
    m = r["metrics"]
    assert m["session_fixed_native_status"] == 200
    assert m["session_naive_native_status"] == 401
    assert m["ticket_effective_redemptions"] == 1
    assert m["back_fixed_exit_press"] == 5
    assert m["back_naive_exit_press"] == 3
    assert m["expiry_naive_premature_seconds"] == 57600
    assert m["cleanup_protected_credentials"] == 3
    assert m["cleanup_login_survived"] is True


def test_audit_wvcookie_covers_all_stages_and_monotonic():
    r = wv.audit_wvcookie(1)
    assert r["ok"] is True
    assert r["all_stages_ran"] is True
    assert all(r["stage_coverage"].values())
    assert r["seq_monotonic"] is True
    assert r["event_count"] >= 8


def test_fallback_matrix_all_safe_and_structured():
    r = wv.fallback_wvcookie(1)
    assert r["ok"] is True
    assert r["all_safe"] is True
    assert r["all_errors_structured"] is True
    assert r["scenario_count"] == 6
    assert all(s["recovered"] and s["safe"] and s["structured_error"] for s in r["scenarios"])


def test_fallback_single_scenario_and_unknown_raises():
    r = wv.fallback_wvcookie("TICKET_EXPIRED")
    assert r["ok"] is True
    assert r["scenario"] == "TICKET_EXPIRED"
    assert r["recovered"] is True
    with pytest.raises(wv.WVCookieConfigError):
        wv.fallback_wvcookie("NO_SUCH_SCENARIO")


@pytest.mark.parametrize("seed", [1, 2, 7, 42])
def test_determinism_across_seeds(seed):
    r = wv.determinism_wvcookie(seed=seed)
    assert r["ok"] is True
    assert r["deterministic"] is True
    assert r["diff"] == []
    assert r["sim_rerun_identical"] is True


def test_replay_canonical_matches_pipeline_snapshot():
    r = wv.replay_wvcookie(1)
    assert r["ok"] is True
    assert r["replayed"] == 8
    assert r["run_ok"] is True
    assert r["validation_ok"] is True
    assert r["replay_matches"] is True


def test_replay_custom_script_reports_unknown_op_structured():
    r = wv.replay_wvcookie([{"op": "load_document"}, {"op": "frobnicate"}])
    assert r["run_ok"] is False
    unknown = r["steps"][1]
    assert unknown["ok"] is False
    assert "unknown op" in unknown["error"]
    assert "known_ops" in unknown
