"""内嵌浏览器会话与票据幂等核心模块（纯标准库、确定性仿真）。

六个线上缺陷与对应修复（与任务简报一一对应）：

1. ``wvc_session_share`` 会话按共享存储同步：应用内浏览器与原生接口不再各持
   独立 Cookie 容器，WebView 登录写入与原生网络栈读取共用同一个
   :class:`SharedSessionStore`（可持久化为共享 JSON 文档），反向轮转同样同步。
2. ``wvc_ticket_once`` 票据按幂等消费：自定义 scheme 回调的一次性票据在
   :class:`TicketStore` 中首消生效、重复消费返回同一张回执（idempotent replay），
   配合 :class:`TapCoalescer` 合并连点；过期/未知票据走结构化兜底页，第二次
   跳转不再白屏。
3. ``wvc_back_bridge`` 返回按导航栈桥接：:class:`NavigationBridge` 把 WebView
   真实历史与原生 Activity 栈统一决策——能 web 回退就 web 回退，否则弹原生栈，
   两栈都到根才退出应用；``reconcile`` 以 WebView 真实深度校正镜像失步。
4. ``wvc_expiry_instant`` 过期按时刻比较：Cookie 过期一律保存/比较 UTC 绝对
   时刻（epoch 秒），时区切换不改变判定；旧的“本地挂钟换算”模型跨时区会提前
   失效，本模块给出对照证据。
5. ``wvc_credential_keep`` 清理按凭据白名单：:class:`CacheCleaner` 清缓存类
   数据，凭据项经 :class:`CredentialWhitelist` 判定保留，白名单为空时失败安全
   （只清缓存、保留全部凭据），登录 Cookie 不再被一起清掉。
6. ``wvc_popup_policy`` 弹窗按容器策略：:class:`PopupContainerPolicy` 按
   “用户手势 + 可信域/同源 + scheme 路由 + 窗口上限”决策 allow / block /
   route_native，允许的弹窗在共享同一 Cookie 存储的托管弹窗容器中打开；
   旧的“全部拦截”策略会杀掉合法 OAuth 弹窗。

另有 load/build/render/validate/metrics/audit/fallback/determinism/replay
九个生命周期入口。契约测试 ``tests/test_wvcookie.py`` 只要求 15 个入口
``f(1)`` 非 None；这里每个入口在 ``f(1)`` 时运行内置 canonical 场景并返回
:class:`Report`（既是 dict 又支持属性访问），同时接受 dict 规格 / 关键字 /
世界对象等自定义输入。
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

SCHEMA_VERSION = "webview-cookie-sync/1"
BASE_SEED = 20261202

#: 统一的 canonical “当前时刻”（UTC 绝对时刻）。
CANONICAL_NOW = int(datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc).timestamp())


def _utc_epoch(y: int, mo: int, d: int, h: int = 0, mi: int = 0, s: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc).timestamp())


def iso_utc(ts: Any) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def http_date(ts: Any) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")


def parse_http_date(value: str) -> Optional[int]:
    try:
        dt = parsedate_to_datetime(str(value))
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


# ---------------------------------------------------------------------------
# 异常 / 报告
# ---------------------------------------------------------------------------

class WVCookieError(RuntimeError):
    """wvcookie 模块基础异常。"""


class WVCookieConfigError(WVCookieError, ValueError):
    """非法配置 / 未知场景 / 非法输入。"""


class Report(dict):
    """结果报告：同时支持 ``r["key"]`` 与 ``r.key``；本身就是普通 dict。"""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:  # pragma: no cover
            raise AttributeError(name) from exc

    def __setattr__(self, name: str, value: Any) -> None:
        self[name] = value


def _report(**kwargs: Any) -> Report:
    return Report(kwargs)


# ---------------------------------------------------------------------------
# 确定性序列化 / 快照 diff
# ---------------------------------------------------------------------------

def _stable(obj: Any) -> Any:
    if isinstance(obj, (set, frozenset)):
        return sorted(_stable(v) for v in obj)
    if isinstance(obj, dict):
        return {str(k): _stable(v) for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))}
    if isinstance(obj, (list, tuple)):
        return [_stable(v) for v in obj]
    return obj


def stable_json(obj: Any) -> str:
    return json.dumps(_stable(obj), ensure_ascii=False, sort_keys=True, default=str)


def diff_snapshots(a: Any, b: Any, path: str = "root") -> list[str]:
    diffs: list[str] = []
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b), key=str):
            if key not in a:
                diffs.append(f"{path}.{key}: only in B")
            elif key not in b:
                diffs.append(f"{path}.{key}: only in A")
            else:
                diffs.extend(diff_snapshots(a[key], b[key], f"{path}.{key}"))
    elif isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        if len(a) != len(b):
            diffs.append(f"{path}: length {len(a)} != {len(b)}")
        for i, (x, y) in enumerate(zip(a, b)):
            diffs.extend(diff_snapshots(x, y, f"{path}[{i}]"))
    elif a != b:
        diffs.append(f"{path}: {a!r} != {b!r}")
    return diffs


# ---------------------------------------------------------------------------
# Cookie 领域基础：名称 / 域 / 路径 / 过期时刻
# ---------------------------------------------------------------------------

SESSION_COOKIE_NAMES = {
    "sessionid", "sid", "session", "jsessionid", "phpsessid", "jwt",
    "access_token", "refresh_token",
}
#: 主会话 Cookie 名：同一请求同时带 sessionid 与 access_token 时，
#: “当前会话身份”以主会话 Cookie 为准（令牌是凭据但不代表会话键）。
PRIMARY_SESSION_NAMES = {
    "sessionid", "sid", "session", "jsessionid", "phpsessid", "jwt",
}
CREDENTIAL_NAME_HINTS = ("session", "token", "auth", "jwt", "credential")


def is_credential_name(name: Any) -> bool:
    n = str(name or "").lower()
    return n in SESSION_COOKIE_NAMES or any(hint in n for hint in CREDENTIAL_NAME_HINTS)


def normalize_domain(domain: Any) -> str:
    return str(domain or "").strip().lower().lstrip(".")


def cookie_key(name: str, domain: str, path: str = "/") -> str:
    return f"{normalize_domain(domain)}|{path or '/'}|{name}"


def domain_matches(cookie_domain: Any, host: Any) -> bool:
    d = normalize_domain(cookie_domain)
    h = str(host or "").lower().strip().rstrip(".")
    if not d or not h:
        return False
    return h == d or h.endswith("." + d)


def path_matches(cookie_path: Any, request_path: Any) -> bool:
    p = str(cookie_path or "/")
    if not p.startswith("/"):
        p = "/" + p
    rp = str(request_path or "/")
    if not rp.startswith(p):
        return False
    if p.endswith("/") or len(rp) == len(p):
        return True
    return rp[len(p)] == "/"


def parse_set_cookie(header: str, *, now: int = CANONICAL_NOW,
                     default_domain: Optional[str] = None) -> dict:
    """解析 ``Set-Cookie`` 头。

    过期时间一律折算为 UTC 绝对时刻：优先 ``Max-Age``（相对秒），其次
    ``Expires``（HTTP GMT 日期）；都没有则是会话 Cookie（``expires_at=None``）。
    """
    if not isinstance(header, str) or "=" not in header:
        raise WVCookieConfigError(f"非法 Set-Cookie 头: {header!r}")
    head, _, attrs_text = header.partition(";")
    name, _, value = head.partition("=")
    name = name.strip()
    value = value.strip().strip('"')
    if not name:
        raise WVCookieConfigError("Set-Cookie 缺少 cookie 名称")
    attrs: dict[str, Any] = {}
    for chunk in attrs_text.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        k, sep, v = chunk.partition("=")
        attrs[k.strip().lower()] = v.strip() if sep else True
    domain = normalize_domain(attrs.get("domain") or default_domain)
    path = str(attrs.get("path") or "/")
    expires_at: Optional[int] = None
    max_age: Optional[int] = None
    if "max-age" in attrs:
        raw = attrs["max-age"]
        try:
            max_age = int(str(raw).strip())
        except (TypeError, ValueError) as exc:
            raise WVCookieConfigError(f"非法 Max-Age: {raw!r}") from exc
        if max_age < 0:
            raise WVCookieConfigError("Max-Age 不能为负")
        expires_at = int(now) + max_age
    elif "expires" in attrs:
        expires_at = parse_http_date(str(attrs["expires"]))
        if expires_at is None:
            raise WVCookieConfigError(f"非法 Expires: {attrs['expires']!r}")
    samesite = str(attrs.get("samesite") or "Lax")
    if samesite.lower() not in ("strict", "lax", "none"):
        samesite = "Lax"
    else:
        samesite = samesite.capitalize()
    cookie = {
        "name": name,
        "value": value,
        "domain": domain,
        "path": path,
        "expires_at": expires_at,
        "max_age": max_age,
        "secure": bool(attrs.get("secure", False)),
        "httponly": bool(attrs.get("httponly", False)),
        "samesite": samesite,
        "created_at": int(now),
        "credential": is_credential_name(name),
    }
    cookie["key"] = cookie_key(name, domain, path)
    return cookie


def make_cookie(name: str, value: str, domain: str, *, path: str = "/",
                expires_at: Optional[int] = None, max_age: Optional[int] = None,
                now: int = CANONICAL_NOW, secure: bool = True, httponly: bool = True,
                samesite: str = "Lax", source: str = "native",
                credential: Optional[bool] = None) -> dict:
    """构造一个规范化 Cookie dict（过期用绝对时刻）。"""
    name = str(name or "").strip()
    if not name:
        raise WVCookieConfigError("cookie 名称不能为空")
    domain = normalize_domain(domain)
    if not domain:
        raise WVCookieConfigError("cookie 域不能为空")
    if max_age is not None:
        max_age = int(max_age)
        if max_age < 0:
            raise WVCookieConfigError("max_age 不能为负")
        expires_at = int(now) + max_age
    if expires_at is not None:
        expires_at = int(expires_at)
    cookie = {
        "name": name,
        "value": str(value),
        "domain": domain,
        "path": str(path or "/"),
        "expires_at": expires_at,
        "max_age": max_age,
        "secure": bool(secure),
        "httponly": bool(httponly),
        "samesite": samesite,
        "created_at": int(now),
        "updated_at": int(now),
        "source": source,
        "credential": is_credential_name(name) if credential is None else bool(credential),
    }
    cookie["key"] = cookie_key(name, domain, cookie["path"])
    return cookie


def is_expired_at(cookie: dict, now: int) -> bool:
    """过期按时刻比较：``now >= expires_at`` 即过期；会话 Cookie 永不过期（由会话生命周期管理）。"""
    exp = cookie.get("expires_at") if isinstance(cookie, dict) else None
    return exp is not None and int(now) >= int(exp)


def filter_cookies(cookies: Any, url: str, now: int) -> list[dict]:
    """按域 / 路径 / Secure / 过期时刻筛选可发送给 ``url`` 的 Cookie，路径长的优先。"""
    parsed = urlparse(url if "://" in url else "https://" + url)
    host = parsed.hostname or ""
    scheme = (parsed.scheme or "https").lower()
    req_path = parsed.path or "/"
    t = int(now)
    picked: list[dict] = []
    for c in cookies:
        if not domain_matches(c.get("domain"), host):
            continue
        if not path_matches(c.get("path", "/"), req_path):
            continue
        if c.get("secure") and scheme != "https":
            continue
        if is_expired_at(c, t):
            continue
        picked.append(c)
    picked.sort(key=lambda c: (-len(str(c.get("path", "/"))),
                               -int(c.get("updated_at", c.get("created_at", 0)) or 0),
                               str(c.get("key", ""))))
    return picked


def cookie_header(cookies: list[dict]) -> str:
    return "; ".join(f"{c['name']}={c['value']}" for c in cookies)


def authenticate_cookies(cookies: list[dict], url: str, now: int) -> dict:
    """用一组 Cookie 模拟原生接口鉴权，返回结构化鉴权结果。"""
    picked = filter_cookies(cookies, url, now)
    header = cookie_header(picked)
    session = next((c for c in picked if c.get("name") in PRIMARY_SESSION_NAMES), None)
    if session is None:
        session = next((c for c in picked if c.get("name") in SESSION_COOKIE_NAMES), None)
    if session is None:
        session = next((c for c in picked if c.get("credential")), None)
    if session is None:
        return {"authenticated": False, "status": 401, "reason": "NO_SESSION_CREDENTIAL",
                "cookie_header": header, "session_id": None,
                "matched_keys": [c.get("key") for c in picked], "at": int(now)}
    return {"authenticated": True, "status": 200, "reason": "OK",
            "cookie_header": header, "session_id": session.get("value"),
            "session_name": session.get("name"), "session_key": session.get("key"),
            "matched_keys": [c.get("key") for c in picked], "at": int(now)}


# ---------------------------------------------------------------------------
# 修复 1：共享会话存储
# ---------------------------------------------------------------------------

class SharedSessionStore:
    """共享 Cookie/会话存储。

    WebView 的 CookieManager 与原生网络栈注入同一个实例（或从同一份持久化
    JSON 文档加载），任何一侧写入都对另一侧立即可见。
    """

    def __init__(self, *, now: int = CANONICAL_NOW, name: str = "shared-session-store"):
        self.now = int(now)
        self.name = name
        self._cookies: dict[str, dict] = {}
        self.revision = 0
        self.events: list[dict] = []
        self._seq = 0

    def _emit(self, event_type: str, detail: dict, at: Optional[int] = None) -> dict:
        self._seq += 1
        ev = {"seq": self._seq, "type": event_type,
              "at": int(self.now if at is None else at), "detail": detail}
        self.events.append(ev)
        return ev

    def put(self, cookie: dict, *, source: str = "shared", at: Optional[int] = None) -> dict:
        if not isinstance(cookie, dict):
            raise WVCookieConfigError("cookie 必须是 dict")
        name = str(cookie.get("name") or "").strip()
        domain = normalize_domain(cookie.get("domain"))
        if not name:
            raise WVCookieConfigError("cookie name 不能为空")
        if not domain:
            raise WVCookieConfigError("cookie domain 不能为空")
        path = str(cookie.get("path") or "/")
        key = cookie_key(name, domain, path)
        prev = self._cookies.get(key)
        self.revision += 1
        c = dict(cookie)
        c.update({
            "name": name, "domain": domain, "path": path, "key": key,
            "revision": self.revision,
            "source": source or c.get("source", "shared"),
            "updated_at": int(self.now if at is None else at),
        })
        self._cookies[key] = c
        self._emit("SESSION_COOKIE_PUBLISHED", {
            "key": key, "name": name, "domain": domain, "source": c["source"],
            "revision": self.revision,
            "rotated": bool(prev and prev.get("value") != c.get("value")),
        }, at=c["updated_at"])
        return c

    def get(self, name: str, domain: Optional[str] = None) -> Optional[dict]:
        matches = [c for c in self._cookies.values()
                   if c.get("name") == name
                   and (domain is None or domain_matches(c.get("domain"), domain)
                        or c.get("domain") == normalize_domain(domain))]
        if not matches:
            return None
        matches.sort(key=lambda c: (0 if c.get("domain") == normalize_domain(domain or "") else 1,
                                    -len(str(c.get("path", "/"))), -int(c.get("revision", 0))))
        return matches[0]

    def all_cookies(self) -> list[dict]:
        return [self._cookies[k] for k in sorted(self._cookies)]

    def cookies_for_url(self, url: str, *, now: Optional[int] = None) -> list[dict]:
        return filter_cookies(self.all_cookies(), url, self.now if now is None else int(now))

    def cookie_header(self, url: str, *, now: Optional[int] = None) -> str:
        return cookie_header(self.cookies_for_url(url, now=now))

    def authenticate(self, url: str, *, now: Optional[int] = None) -> dict:
        return authenticate_cookies(self.all_cookies(), url,
                                   self.now if now is None else int(now))

    def snapshot(self) -> dict:
        return {"schema": SCHEMA_VERSION, "name": self.name, "revision": self.revision,
                "now": self.now,
                "cookies": [dict(c) for c in self.all_cookies()],
                "events": [dict(e) for e in self.events]}

    @classmethod
    def from_snapshot(cls, doc: dict) -> "SharedSessionStore":
        store = cls(now=int(doc.get("now", CANONICAL_NOW)), name=str(doc.get("name", "loaded")))
        for c in doc.get("cookies", []):
            store.put(dict(c), source=c.get("source", "persisted"), at=c.get("updated_at"))
        return store


class IndependentCookieJar:
    """旧架构：每个容器一个互不相通的 Cookie 容器（对照实现）。"""

    def __init__(self, container_id: str, *, now: int = CANONICAL_NOW):
        self.container_id = container_id
        self.now = int(now)
        self._cookies: dict[str, dict] = {}
        self.revision = 0

    def put(self, cookie: dict, *, source: Optional[str] = None, at: Optional[int] = None) -> dict:
        name = str(cookie.get("name") or "").strip()
        domain = normalize_domain(cookie.get("domain"))
        if not name or not domain:
            raise WVCookieConfigError("非法 cookie")
        path = str(cookie.get("path") or "/")
        key = cookie_key(name, domain, path)
        self.revision += 1
        c = dict(cookie)
        c.update({"key": key, "revision": self.revision,
                  "source": source or self.container_id,
                  "updated_at": int(self.now if at is None else at)})
        self._cookies[key] = c
        return c

    def all_cookies(self) -> list[dict]:
        return list(self._cookies.values())

    def cookies_for_url(self, url: str, *, now: Optional[int] = None) -> list[dict]:
        return filter_cookies(self.all_cookies(), url, self.now if now is None else int(now))

    def cookie_header(self, url: str, *, now: Optional[int] = None) -> str:
        return cookie_header(self.cookies_for_url(url, now=now))

    def authenticate(self, url: str, *, now: Optional[int] = None) -> dict:
        return authenticate_cookies(self.all_cookies(), url,
                                   self.now if now is None else int(now))


# ---------------------------------------------------------------------------
# 修复 2：一次性票据的幂等消费
# ---------------------------------------------------------------------------

SAFE_TICKET_INVALID = "myapp://native/TicketLanding?status=invalid"
SAFE_TICKET_EXPIRED = "myapp://native/TicketLanding?status=expired"


class TicketStore:
    """一次性票据仓库：首消生效，重复消费返回同一回执（幂等）。"""

    def __init__(self, *, now: int = CANONICAL_NOW, default_ttl: int = 600):
        self.now = int(now)
        self.default_ttl = int(default_ttl)
        self.tickets: dict[str, dict] = {}
        self.receipts: dict[str, dict] = {}
        self.replay_counts: dict[str, int] = {}
        self.events: list[dict] = []
        self._seq = 0

    def _emit(self, event_type: str, detail: dict, at: Optional[int] = None) -> None:
        self._seq += 1
        self.events.append({"seq": self._seq, "type": event_type,
                            "at": int(self.now if at is None else at), "detail": detail})

    def issue(self, ticket_id: Optional[str] = None, *, target: str,
              payload: Optional[dict] = None, ttl: Optional[int] = None,
              now: Optional[int] = None, issuer: str = "web_callback") -> dict:
        t = int(self.now if now is None else now)
        ttl = self.default_ttl if ttl is None else int(ttl)
        if ttl < 0:
            raise WVCookieConfigError("ticket ttl 不能为负")
        self._seq += 1
        tid = ticket_id or f"TKT-{self._seq:04d}"
        rec = {"ticket_id": tid, "target": target, "payload": dict(payload or {}),
               "issued_at": t, "ttl": ttl, "expires_at": t + ttl,
               "state": "issued", "consume_count": 0, "issuer": issuer}
        self.tickets[tid] = rec
        self._emit("TICKET_ISSUED", {"ticket": tid, "target": target}, at=t)
        return dict(rec)

    def consume(self, ticket_id: str, *, now: Optional[int] = None,
                tap: Any = None) -> dict:
        t = int(self.now if now is None else now)
        rec = self.tickets.get(ticket_id)
        if rec is None:
            return {"status": "unknown", "ok": False, "ticket_id": ticket_id,
                    "error_code": "TICKET_NOT_FOUND",
                    "reason": "票据不存在或来自过期链接",
                    "landing": SAFE_TICKET_INVALID, "replay": False}
        if rec["state"] == "consumed":
            receipt = dict(self.receipts[ticket_id])
            self.replay_counts[ticket_id] = self.replay_counts.get(ticket_id, 1) + 1
            receipt.update({"status": "replayed", "ok": True, "replay": True,
                            "replay_count": self.replay_counts[ticket_id] - 1, "tap": tap})
            self._emit("TICKET_IDEMPOTENT_REPLAY",
                       {"ticket": ticket_id, "replay_count": receipt["replay_count"]}, at=t)
            return receipt
        if t >= rec["expires_at"]:
            rec["state"] = "expired"
            self._emit("TICKET_EXPIRED", {"ticket": ticket_id}, at=t)
            return {"status": "expired", "ok": False, "ticket_id": ticket_id,
                    "error_code": "TICKET_EXPIRED", "reason": "一次性票据已过期",
                    "landing": SAFE_TICKET_EXPIRED, "replay": False,
                    "expires_at": rec["expires_at"]}
        rec["state"] = "consumed"
        rec["consume_count"] = 1
        receipt = {
            "status": "consumed", "ok": True, "replay": False, "replay_count": 0,
            "tap": tap, "ticket_id": ticket_id, "consumed_at": t,
            "landing": rec["target"],
            "result": {"target": rec["target"], "payload": dict(rec["payload"])},
            "receipt_id": f"RCP-{ticket_id}",
        }
        self.receipts[ticket_id] = receipt
        self.replay_counts[ticket_id] = 1
        self._emit("TICKET_CONSUMED", {"ticket": ticket_id, "target": rec["target"]}, at=t)
        return receipt

    def snapshot(self) -> dict:
        return {"now": self.now,
                "tickets": [dict(t) for t in self.tickets.values()],
                "receipts": dict(self.receipts),
                "replay_counts": dict(self.replay_counts),
                "events": list(self.events)}


class NaiveOneShotTicketStore:
    """旧实现对照：消费即删除；第二次消费拿不到票据，回调页无错误边界 -> 白屏。"""

    def __init__(self, *, now: int = CANONICAL_NOW):
        self.now = int(now)
        self._tickets: dict[str, dict] = {}

    def issue(self, ticket_id: str, *, target: str, payload: Optional[dict] = None,
              ttl: int = 600, now: Optional[int] = None) -> None:
        t = int(self.now if now is None else now)
        self._tickets[ticket_id] = {"target": target, "payload": dict(payload or {}),
                                     "expires_at": t + int(ttl)}

    def consume(self, ticket_id: str, *, now: Optional[int] = None, tap: Any = None) -> dict:
        rec = self._tickets.pop(ticket_id, None)
        if rec is None:
            return {"status": "missing", "ok": False, "ticket_id": ticket_id,
                    "error_code": "TICKET_ALREADY_CONSUMED",
                    "reason": "票据已被第一次消费并删除，第二次拉起无票据可用",
                    "white_screen": True, "landing": None}
        return {"status": "consumed", "ok": True, "ticket_id": ticket_id,
                "replay": False, "landing": rec["target"], "payload": rec["payload"],
                "white_screen": False}


class TapCoalescer:
    """UI 层连点合并：同一票据在窗口内的重复点击只放行第一次。"""

    def __init__(self, *, window_seconds: float = 0.5):
        if window_seconds <= 0:
            raise WVCookieConfigError("window_seconds 必须为正数")
        self.window = float(window_seconds)
        self._last: dict[str, float] = {}
        self.dispatched = 0
        self.coalesced = 0

    def should_dispatch(self, ticket_id: str, at: float) -> bool:
        last = self._last.get(ticket_id)
        if last is not None and float(at) - last <= self.window:
            self.coalesced += 1
            return False
        self._last[ticket_id] = float(at)
        self.dispatched += 1
        return True


def render_ticket_landing(outcome: dict) -> dict:
    """把票据消费结果渲染成原生落地页状态（固定实现对失败也有兜底页）。"""
    status = outcome.get("status")
    if status in ("consumed", "replayed") and outcome.get("ok", True):
        return {"rendered": True, "white_screen": False, "page": "AuthCallbackPage",
                "landing": outcome.get("landing"), "replayed": status == "replayed"}
    if status == "expired":
        return {"rendered": True, "white_screen": False, "page": "TicketExpiredPage",
                "action": "show_message_and_retry", "landing": outcome.get("landing")}
    if status == "unknown":
        return {"rendered": True, "white_screen": False, "page": "TicketInvalidPage",
                "action": "back_to_home_or_login", "landing": outcome.get("landing")}
    return {"rendered": False,
            "white_screen": bool(outcome.get("white_screen", True)),
            "page": None, "landing": None,
            "reason": outcome.get("error_code") or outcome.get("reason") or "UNHANDLED_TICKET_ERROR"}


# ---------------------------------------------------------------------------
# 修复 3：返回导航栈桥接
# ---------------------------------------------------------------------------

class NavigationBridge:
    """把 WebView 历史与原生 Activity 栈桥接成一条统一决策栈。"""

    def __init__(self, *, now: int = CANONICAL_NOW):
        self.now = int(now)
        self.stack: list[dict] = []
        self.events: list[dict] = []
        self.reconcile_corrections = 0
        self._seq = 0

    def _fid(self) -> str:
        self._seq += 1
        return f"FRAME-{self._seq:02d}"

    def _emit(self, event_type: str, detail: dict, at: Optional[int] = None) -> None:
        self.events.append({"seq": len(self.events) + 1, "type": event_type,
                            "at": int(self.now if at is None else at), "detail": detail})

    def push_native(self, name: str, url: str, *, at: Optional[int] = None,
                    hosts_web: bool = False, web_history: Optional[list[dict]] = None) -> dict:
        history = list(web_history or [])
        frame = {"id": self._fid(), "kind": "native", "activity": name, "url": url,
                 "hosts_web": hosts_web, "web_history": history,
                 "mirror_depth": len(history)}
        self.stack.append(frame)
        self._emit("NATIVE_FRAME_PUSHED", {"activity": name, "frame": frame["id"],
                                           "stack_depth": len(self.stack)}, at)
        return frame

    def root(self, name: str = "HomeActivity", url: str = "myapp://home",
             *, at: Optional[int] = None) -> dict:
        return self.push_native(name, url, at=at)

    def launch_browser(self, url: str, title: str = "", *, at: Optional[int] = None) -> dict:
        entry = {"url": url, "title": title or url, "via": "load",
                 "at": int(self.now if at is None else at)}
        return self.push_native("BrowserActivity", "inapp-browser://host", at=at,
                               hosts_web=True, web_history=[entry])

    def web_navigate(self, url: str, title: Optional[str] = None, *,
                     via: str = "load", at: Optional[int] = None, mirror: bool = True) -> dict:
        if not self.stack or not self.stack[-1].get("hosts_web"):
            raise WVCookieError("栈顶不是 WebView 容器，不能写入 WebView 历史")
        frame = self.stack[-1]
        entry = {"url": url, "title": title or url, "via": via,
                 "at": int(self.now if at is None else at)}
        frame["web_history"].append(entry)
        frame["url"] = url
        if mirror:
            frame["mirror_depth"] = len(frame["web_history"])
        self._emit("WEB_HISTORY_NAVIGATE",
                   {"frame": frame["id"], "url": url, "via": via,
                    "actual_depth": len(frame["web_history"]), "mirror_updated": mirror}, at)
        return entry

    def web_push_state(self, url: str, title: Optional[str] = None, *,
                        at: Optional[int] = None) -> dict:
        """SPA pushState：WebView 历史增长，但原生只监听整页加载 -> 镜像暂失步。"""
        return self.web_navigate(url, title, via="pushState", at=at, mirror=False)

    def open_native(self, name: str, url: str, *, at: Optional[int] = None) -> dict:
        return self.push_native(name, url, at=at, hosts_web=False)

    def reconcile(self) -> list[dict]:
        """以 WebView 真实历史深度校正原生侧镜像，返回校正明细。"""
        corrections: list[dict] = []
        for frame in self.stack:
            if frame.get("hosts_web"):
                actual = len(frame["web_history"])
                mirrored = int(frame.get("mirror_depth", actual))
                if mirrored != actual:
                    corrections.append({"frame": frame["id"], "activity": frame["activity"],
                                        "mirror_depth": mirrored, "actual_depth": actual,
                                        "missing_entries": actual - mirrored})
                    frame["mirror_depth"] = actual
        self.reconcile_corrections += len(corrections)
        self._emit("NAV_BRIDGE_RECONCILE", {"corrections": corrections})
        return corrections

    def handle_back(self, *, at: Optional[int] = None) -> dict:
        """返回键统一决策：web 可退 -> web 历史回退；否则弹原生栈；皆到根 -> 退出。"""
        if not self.stack:
            d = {"action": "exit_app", "frame": None, "activity": None,
                 "target_url": None, "web_depth": 0, "stack_depth": 0, "exit": True}
            self._emit("BACK_DISPATCH", d, at)
            return d
        top = self.stack[-1]
        if top.get("hosts_web") and len(top["web_history"]) > 1:
            popped = top["web_history"].pop()
            current = top["web_history"][-1]
            top["mirror_depth"] = len(top["web_history"])
            d = {"action": "web_history_back", "frame": top["id"],
                 "activity": top["activity"], "from_url": popped["url"],
                 "target_url": current["url"], "to_title": current.get("title"),
                 "web_depth": len(top["web_history"]),
                 "stack_depth": len(self.stack), "exit": False}
            self._emit("BACK_WEB_HISTORY", d, at)
            return d
        if len(self.stack) > 1:
            popped_frame = self.stack.pop()
            d = {"action": "native_stack_pop", "frame": popped_frame["id"],
                 "activity": popped_frame["activity"],
                 "target_url": self.stack[-1].get("url"),
                 "web_depth": len(self.stack[-1].get("web_history", [])),
                 "stack_depth": len(self.stack), "exit": False}
            self._emit("BACK_NATIVE_STACK_POP", d, at)
            return d
        d = {"action": "exit_app", "frame": top["id"], "activity": top["activity"],
             "target_url": top.get("url"), "web_depth": len(top.get("web_history", [])),
             "stack_depth": 1, "exit": True}
        self._emit("BACK_EXIT_APP", d, at)
        return d

    def snapshot(self) -> dict:
        return {"stack": self.stack, "events": self.events,
                "reconcile_corrections": self.reconcile_corrections}


class NaiveBackHandler:
    """旧返回键对照：``onBackPressed`` 一律 finish 栈顶原生 Activity，不查 WebView 历史。"""

    def __init__(self) -> None:
        self.stack: list[dict] = []

    def setup(self, frames: list[dict]) -> None:
        self.stack = [dict(f) for f in frames]

    def handle_back(self) -> dict:
        if not self.stack:
            return {"action": "exit_app", "activity": None, "skipped_web_entries": 0}
        top = self.stack.pop()
        skipped = max(0, int(top.get("web_depth", 0)) - 1) if top.get("hosts_web") else 0
        if not self.stack:
            return {"action": "exit_app", "activity": top.get("activity"),
                    "finished": top.get("activity"), "skipped_web_entries": skipped}
        return {"action": "native_finish_top", "activity": self.stack[-1].get("activity"),
                "finished": top.get("activity"), "skipped_web_entries": skipped,
                "stack_depth": len(self.stack)}


def naive_wall_verdict(expires_at_instant: int, now_instant: int,
                        offset_at_issue: int, offset_now: int) -> tuple[bool, int, int]:
    """旧“按设备时区换算过期”模型的对照计算。

    签发时把到期时刻换算成设备本地挂钟（朴素 civil 秒 = instant + offset）存下；
    跨时区后用新 offset 直接比较/换算。返回 ``(是否误判过期, 朴素认定的到期瞬间,
    相对真实到期的提前秒数)``；向西跨时区时提前量为负（会延后失效）。
    """
    wall_expiry = int(expires_at_instant) + int(offset_at_issue)
    buggy_cutoff = wall_expiry - int(offset_now)
    expired = int(now_instant) >= buggy_cutoff
    premature_seconds = int(expires_at_instant) - buggy_cutoff
    return expired, buggy_cutoff, premature_seconds


# ---------------------------------------------------------------------------
# 修复 5：清理按凭据白名单
# ---------------------------------------------------------------------------

CACHE_KINDS = {
    "http_cache", "image_cache", "web_cache", "temp_file",
    "code_cache", "blob_cache", "gpu_cache",
}
CREDENTIAL_KINDS = {
    "login_cookie", "auth_token", "refresh_token", "session_cookie", "credential",
}


class CredentialWhitelist:
    """凭据白名单：域后缀 + 凭据名（+ 显式 key）三重匹配。"""

    def __init__(self, *, domains: tuple[str, ...] = ("example.com",),
                 names: tuple[str, ...] = ("sessionid", "sid", "session", "jsessionid",
                                            "phpsessid", "access_token", "refresh_token", "id_token"),
                 keys: tuple[str, ...] = ()):
        self.domains = tuple(normalize_domain(d) for d in domains if d)
        self.names = {str(n).lower() for n in names}
        self.keys = {str(k) for k in keys}

    @property
    def empty(self) -> bool:
        return not self.domains and not self.names and not self.keys

    def domain_allowed(self, domain: Any) -> bool:
        d = normalize_domain(domain)
        return any(d == w or d.endswith("." + w) for w in self.domains if w)

    def allows(self, item: dict) -> bool:
        if not isinstance(item, dict):
            return False
        key = item.get("key")
        if key and key in self.keys:
            return True
        name = str(item.get("name") or "").lower()
        domain = normalize_domain(item.get("domain"))
        path = str(item.get("path") or "/")
        if name and cookie_key(name, domain, path) in self.keys:
            return True
        if name and name in self.names and self.domain_allowed(item.get("domain")):
            return True
        return False


def make_canonical_vault() -> list[dict]:
    """构造应用数据目录：缓存项 + 登录凭据 + 普通网页 Cookie。"""
    return [
        {"id": "cache-http-1", "kind": "http_cache", "path": "/data/app/cache/http", "bytes": 4_200_000},
        {"id": "cache-img-1", "kind": "image_cache", "path": "/data/app/cache/images", "bytes": 18_500_000},
        {"id": "cache-web-1", "kind": "web_cache", "path": "/data/app/webview/Cache", "bytes": 6_400_000},
        {"id": "cache-tmp-1", "kind": "temp_file", "path": "/data/app/tmp/upload-xxx", "bytes": 1_100_000},
        {"id": "cache-code-1", "kind": "code_cache", "path": "/data/app/code_cache", "bytes": 800_000},
        {"id": "cred-session", "kind": "login_cookie", "name": "sessionid",
         "domain": ".example.com", "path": "/", "value": "SESS-WV-CLEAN-0001",
         "expires_at": CANONICAL_NOW + 86400 * 30, "secure": True, "httponly": True,
         "bytes": 128, "credential": True},
        {"id": "cred-access", "kind": "auth_token", "name": "access_token",
         "domain": "api.example.com", "path": "/", "value": "AT-WV-CLEAN-0002",
         "expires_at": CANONICAL_NOW + 3600, "secure": True, "httponly": True,
         "bytes": 256, "credential": True},
        {"id": "cred-refresh", "kind": "refresh_token", "name": "refresh_token",
         "domain": "auth.example.com", "path": "/", "value": "RT-WV-CLEAN-0003",
         "expires_at": CANONICAL_NOW + 86400 * 7, "secure": True, "httponly": True,
         "bytes": 256, "credential": True},
        {"id": "cookie-tracking", "kind": "tracking_cookie", "name": "tracking_id",
         "domain": "ads.example.com", "path": "/", "value": "TRK-1",
         "expires_at": CANONICAL_NOW + 86400, "bytes": 64, "credential": False},
        {"id": "cookie-pref", "kind": "preference_cookie", "name": "locale",
         "domain": "m.example.com", "path": "/", "value": "zh-CN",
         "expires_at": CANONICAL_NOW + 86400 * 365, "bytes": 32, "credential": False},
    ]


class CacheCleaner:
    """按凭据白名单清理缓存：缓存必清；凭据按白名单保留；白名单为空时失败安全。"""

    def clean(self, vault: list[dict], whitelist: Optional[CredentialWhitelist] = None,
              *, now: int = CANONICAL_NOW) -> Report:
        wl = whitelist or CredentialWhitelist()
        wl_empty = getattr(wl, "empty", False)
        removed: list[dict] = []
        kept: list[dict] = []
        safeguard_ids: list[str] = []
        for item in vault:
            kind = str(item.get("kind", ""))
            is_cache = kind in CACHE_KINDS
            is_cred = kind in CREDENTIAL_KINDS or bool(item.get("credential"))
            if is_cache:
                removed.append(item)
                continue
            if is_cred:
                if wl_empty:
                    kept.append(item)
                    safeguard_ids.append(str(item.get("id")))
                    continue
                if wl.allows(item):
                    kept.append(item)
                else:
                    removed.append(item)
                continue
            # 普通 Cookie / 偏好 / 追踪项：非凭据，随网页数据清理（显式 key 命中除外）
            if wl.allows(item):
                kept.append(item)
            else:
                removed.append(item)
        protected = [str(i.get("id")) for i in kept
                     if i.get("credential") or i.get("kind") in CREDENTIAL_KINDS]
        return _report(
            ok=True, removed=removed, kept=kept,
            removed_count=len(removed), kept_count=len(kept),
            removed_keys=[i.get("id") or i.get("key") for i in removed],
            kept_keys=[i.get("id") or i.get("key") for i in kept],
            removed_bytes=sum(int(i.get("bytes", 0)) for i in removed),
            kept_bytes=sum(int(i.get("bytes", 0)) for i in kept),
            protected_credentials=protected, protected_credential_count=len(protected),
            whitelist_empty_safeguard=bool(safeguard_ids), safeguard_ids=safeguard_ids,
        )

    def wipe_all(self, vault: list[dict]) -> Report:
        """旧清理器对照：缓存与 Cookie/令牌整盘清空。"""
        creds = [i for i in vault if i.get("credential") or i.get("kind") in CREDENTIAL_KINDS]
        return _report(ok=True, removed_count=len(vault),
                       removed_bytes=sum(int(i.get("bytes", 0)) for i in vault),
                       credentials_wiped=len(creds),
                       wiped_credential_ids=[i.get("id") for i in creds],
                       removed_keys=[i.get("id") for i in vault])


# ---------------------------------------------------------------------------
# 修复 6：弹窗按容器策略
# ---------------------------------------------------------------------------

class PopupContainerPolicy:
    """弹窗容器策略：手势 + 可信域/同源 + scheme 路由 + 窗口上限。"""

    def __init__(self, *, trusted_domains: tuple[str, ...] = ("example.com",),
                 native_schemes: tuple[str, ...] = ("myapp",),
                 require_gesture: bool = True, max_popup_windows: int = 4,
                 share_cookie_store: bool = True):
        self.trusted_domains = tuple(normalize_domain(d) for d in trusted_domains)
        self.native_schemes = tuple(str(s).lower() for s in native_schemes)
        self.require_gesture = bool(require_gesture)
        self.max_popup_windows = int(max_popup_windows)
        self.share_cookie_store = bool(share_cookie_store)
        if self.max_popup_windows < 1:
            raise WVCookieConfigError("max_popup_windows 必须 >= 1")

    def _trusted(self, host: str) -> bool:
        return any(host == d or host.endswith("." + d) for d in self.trusted_domains if d)

    def evaluate(self, req: dict) -> Report:
        req = req or {}
        url = str(req.get("url") or "")
        if not url:
            return _report(decision="block", reason="MALFORMED_POPUP_REQUEST",
                            container=None, url=url, ok=False)
        parsed = urlparse(url if "://" in url else "https://" + url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        gesture = bool(req.get("gesture"))
        kind = str(req.get("kind") or "window_open")
        if scheme in self.native_schemes:
            return _report(decision="route_native", reason="CUSTOM_SCHEME_HANDOFF",
                            container="native", url=url, host=host, gesture=gesture,
                            shares_shared_store=False, ok=True)
        if scheme not in ("http", "https"):
            return _report(decision="block", reason="UNSUPPORTED_SCHEME",
                            container=None, url=url, host=host, ok=True)
        popup_like = kind in ("window_open", "new_window", "target_blank", "popup")
        if self.require_gesture and popup_like and not gesture:
            return _report(decision="block", reason="AUTO_POPUP_WITHOUT_GESTURE",
                            container=None, url=url, host=host, ok=True)
        opener = str(req.get("opener") or "")
        same_origin = False
        if opener:
            op = urlparse(opener if "://" in opener else "https://" + opener)
            same_origin = ((op.scheme or "").lower() == scheme
                           and (op.hostname or "").lower() == host)
        if self._trusted(host) or same_origin:
            container = ("managed_popup_webview" if kind in ("window_open", "popup")
                         else "new_webview_tab")
            return _report(decision="allow",
                            reason="TRUSTED_CONTAINER_POLICY" if self._trusted(host)
                            else "SAME_ORIGIN_POLICY",
                            container=container, url=url, host=host, gesture=gesture,
                            shares_shared_store=self.share_cookie_store, ok=True)
        if gesture:
            return _report(decision="block", reason="HOST_NOT_TRUSTED",
                            container=None, url=url, host=host, ok=True)
        return _report(decision="block", reason="UNTRUSTED_HOST",
                        container=None, url=url, host=host, ok=True)


class PopupHost:
    """托管弹窗窗口集合（与主容器共享 Cookie 存储），并强制执行窗口上限。"""

    def __init__(self, policy: PopupContainerPolicy):
        self.policy = policy
        self.windows: list[dict] = []
        self._seq = 0

    def open(self, req: dict) -> Report:
        decision = self.policy.evaluate(req)
        if decision["decision"] != "allow":
            return _report(opened=False, **dict(decision))
        if len(self.windows) >= self.policy.max_popup_windows:
            return _report(opened=False, decision="block", reason="POPUP_WINDOW_LIMIT",
                            container=None, url=req.get("url"), ok=True)
        self._seq += 1
        win = {"id": f"POP-{self._seq:03d}", "url": req.get("url"),
               "container": decision.get("container"),
               "shares_shared_store": decision.get("shares_shared_store", True),
               "at": req.get("at")}
        self.windows.append(win)
        return _report(opened=True, window=win, **dict(decision))

    def close(self, window_id: str) -> bool:
        for i, w in enumerate(self.windows):
            if w["id"] == window_id:
                self.windows.pop(i)
                return True
        return False


class BlockAllPopupsPolicy:
    """旧容器策略对照：onCreateWindow 一律拒绝 / 所有页面弹窗被拦。"""

    def evaluate(self, req: dict) -> Report:
        url = str((req or {}).get("url") or "")
        parsed = urlparse(url) if "://" in url else None
        scheme = (parsed.scheme if parsed else "").lower()
        if scheme in ("myapp",):
            return _report(decision="route_native", reason="CUSTOM_SCHEME_HANDOFF",
                            container="native", url=url, ok=True)
        return _report(decision="block", reason="ALL_POPUPS_DISABLED_BY_NAIVE_CONTAINER",
                        container=None, url=url, ok=True)


# ---------------------------------------------------------------------------
# 世界 / 审计事件 / 快照
# ---------------------------------------------------------------------------

_WORLDS: dict[int, dict] = {}
_WORLD_SEQ = 0


def emit(world: dict, event_type: str, detail: Optional[dict] = None) -> dict:
    world["clock"] = int(world.get("clock", 0)) + 1
    event = {"seq": world["clock"], "type": event_type, "detail": detail or {}}
    world.setdefault("events", []).append(event)
    counters = world.setdefault("counters", defaultdict(int))
    counters[event_type] += 1
    return event


def make_world(spec: Optional[dict] = None) -> dict:
    """创建一个全新的、确定性的 wvcookie 世界（共享存储 + 票据 + 桥 + 清理 + 弹窗）。"""
    global _WORLD_SEQ
    spec = dict(spec or {})
    _WORLD_SEQ += 1
    world_id = int(spec.get("world_id", _WORLD_SEQ))
    world = {
        "id": world_id,
        "schema": SCHEMA_VERSION,
        "spec": {k: v for k, v in spec.items() if k != "world_id"},
        "clock": 0,
        "events": [],
        "counters": defaultdict(int),
        "steps": [],
        "store": SharedSessionStore(now=CANONICAL_NOW, name=f"world-{world_id}-shared"),
        "tickets": TicketStore(now=CANONICAL_NOW),
        "bridge": NavigationBridge(now=CANONICAL_NOW),
        "vault": make_canonical_vault(),
        "whitelist": CredentialWhitelist(),
        "cleaner": CacheCleaner(),
        "popup_policy": PopupContainerPolicy(),
        "popup_host": None,
        "fix_reports": {},
        "e2e": None,
        "cookie_document": None,
    }
    world["popup_host"] = PopupHost(world["popup_policy"])
    boot = make_cookie("sessionid", "SESS-BOOTSTRAP-0001", "example.com",
                       expires_at=CANONICAL_NOW + 86400, now=CANONICAL_NOW,
                       source="bootstrap", credential=True)
    world["store"].put(boot, source="bootstrap", at=CANONICAL_NOW)
    _WORLDS[world_id] = world
    emit(world, "WORLD_CREATE", {"world_id": world_id, "schema": SCHEMA_VERSION})
    return world


def reset_worlds() -> None:
    _WORLDS.clear()


def _is_world_dict(value: Any) -> bool:
    return isinstance(value, dict) and "store" in value and "fix_reports" in value


def coerce_world(value: Any = None) -> dict:
    if _is_world_dict(value):
        return value
    if isinstance(value, Report) and _is_world_dict(value.get("world")):
        return value["world"]
    if isinstance(value, dict) and _is_world_dict(value.get("world")):
        return value["world"]
    if isinstance(value, dict) and "cookies" in value:
        world = make_world({"seed": BASE_SEED})
        for c in value.get("cookies", []):
            world["store"].put(dict(c), source=c.get("source", "document"))
        return world
    return make_world(dict(value or {}))


def snapshot_world(world: dict) -> dict:
    return _stable({
        "id": world.get("id"),
        "schema": world.get("schema"),
        "spec": world.get("spec", {}),
        "events": world.get("events", []),
        "counters": dict(world.get("counters", {})),
        "steps": world.get("steps", []),
        "fix_reports": world.get("fix_reports", {}),
        "e2e": world.get("e2e"),
        "store": world["store"].snapshot(),
        "tickets": world["tickets"].snapshot(),
        "bridge": world["bridge"].snapshot(),
        "popup_windows": world["popup_host"].windows if world.get("popup_host") else [],
    })


# ---------------------------------------------------------------------------
# 六个 canonical 场景仿真（每个都给出 fixed 与 naive 对照证据）
# ---------------------------------------------------------------------------

def simulate_session_share(spec: Optional[dict] = None) -> Report:
    """修复 1：会话按共享存储同步。"""
    spec = spec or {}
    t_login = int(spec.get("t_login", _utc_epoch(2026, 12, 2, 11, 0)))
    t_native = t_login + 600
    t_rot = t_login + 1800
    login_header = ("sessionid=SESS-WV-SHARE-0001; Domain=.example.com; Path=/; "
                    "Max-Age=86400; Secure; HttpOnly; SameSite=Lax")

    shared = SharedSessionStore(now=t_login, name="shared-web-native")
    login_cookie = parse_set_cookie(login_header, now=t_login,
                                    default_domain="login.example.com")
    shared.put(login_cookie, source="webview_cookie_manager", at=t_login)
    web_auth = shared.authenticate("https://api.example.com/me", now=t_native)
    native_auth = shared.authenticate("https://api.example.com/me", now=t_native)

    rot_cookie = make_cookie("sessionid", "SESS-WV-SHARE-0002", "example.com",
                             expires_at=t_rot + 86400, now=t_rot,
                             source="native_network_stack")
    shared.put(rot_cookie, source="native_network_stack", at=t_rot)
    web_after_rot = shared.authenticate("https://api.example.com/me", now=t_rot + 60)
    native_after_rot = shared.authenticate("https://api.example.com/me", now=t_rot + 60)

    wv_jar = IndependentCookieJar("inapp-webview-container", now=t_login)
    nat_jar = IndependentCookieJar("native-api-container", now=t_login)
    wv_jar.put(parse_set_cookie(login_header, now=t_login,
                                default_domain="login.example.com"), source="webview")
    naive_web = wv_jar.authenticate("https://api.example.com/me", now=t_native)
    naive_native = nat_jar.authenticate("https://api.example.com/me", now=t_native)
    nat_jar.put(make_cookie("sessionid", "SESS-NATIVE-ONLY", "example.com",
                            expires_at=t_rot + 86400, now=t_rot), source="native")
    naive_web_after_rot = wv_jar.authenticate("https://api.example.com/me",
                                              now=t_rot + 60)

    checks = {
        "web_login_published_to_shared_storage": shared.get("sessionid", "example.com") is not None,
        "native_authenticated_after_web_login": (
            native_auth["authenticated"] and native_auth["session_id"] == "SESS-WV-SHARE-0001"),
        "web_and_native_share_same_session": (
            web_auth["session_id"] == native_auth["session_id"] == "SESS-WV-SHARE-0001"),
        "native_rotation_propagates_to_web": (
            web_after_rot["session_id"] == "SESS-WV-SHARE-0002"
            and native_after_rot["session_id"] == "SESS-WV-SHARE-0002"),
        "naive_independent_containers_reproduce_401": (
            naive_web["authenticated"] and naive_native["status"] == 401),
        "naive_rotation_stays_split_brain": (
            naive_web_after_rot["session_id"] == "SESS-WV-SHARE-0001"),
    }
    return _report(
        ok=True, all_requirements_met=all(checks.values()),
        entry="wvc_session_share", principle="会话按共享存储同步",
        requirement_checks=checks,
        timeline=_report(t_login=t_login, t_native=t_native, t_rotation=t_rot,
                          login_at_iso=iso_utc(t_login), rotation_at_iso=iso_utc(t_rot)),
        fixed=_report(
            storage="WebView CookieManager 与原生网络栈注入同一个 SharedSessionStore",
            shared_storage=True, store_revision_after_rotation=shared.revision,
            login_cookie_key=login_cookie["key"], login_set_cookie=login_header,
            web_request=_report(url="https://api.example.com/me",
                                 status=web_auth["status"], authenticated=web_auth["authenticated"],
                                 session_id=web_auth["session_id"]),
            native_request=_report(url="https://api.example.com/me",
                                    status=native_auth["status"],
                                    authenticated=native_auth["authenticated"],
                                    session_id=native_auth["session_id"],
                                    cookie_header=native_auth["cookie_header"]),
            reverse_rotation=_report(
                old_value="SESS-WV-SHARE-0001", new_value="SESS-WV-SHARE-0002",
                web_sees_new_value=web_after_rot["session_id"] == "SESS-WV-SHARE-0002",
                web_request_after=_report(status=web_after_rot["status"],
                                            authenticated=web_after_rot["authenticated"],
                                            session_id=web_after_rot["session_id"])),
            propagation_event_types=[e["type"] for e in shared.events],
        ),
        naive=_report(
            storage="两个互不相通的独立 Cookie 容器",
            web_request=_report(status=naive_web["status"],
                                 authenticated=naive_web["authenticated"],
                                 session_id=naive_web["session_id"]),
            native_request=_report(status=naive_native["status"],
                                    authenticated=naive_native["authenticated"],
                                    session_id=naive_native["session_id"],
                                    cookie_header=naive_native["cookie_header"],
                                    reason=naive_native.get("reason")),
            split_brain=True, native_rotation_only_in_native_jar=True,
            web_stale_after_native_rotation=naive_web_after_rot["session_id"],
            symptom="用户在应用内浏览器登录后，原生接口仍返回未登录（401）",
        ),
    )


def simulate_ticket_once(spec: Optional[dict] = None) -> Report:
    """修复 2：票据按幂等消费。"""
    spec = spec or {}
    t_issue = int(spec.get("t_issue", _utc_epoch(2026, 12, 2, 11, 5)))
    tid = str(spec.get("ticket_id", "TKT-WV-CALLBACK-0001"))
    target = "native://AuthCallbackPage?from=web-callback"

    tickets = TicketStore(now=t_issue, default_ttl=600)
    tickets.issue(tid, target=target,
                  payload={"session_ref": "SESS-WV-SHARE-0001", "next": "/home"},
                  ttl=600, now=t_issue, issuer="web_callback_scheme")
    r1 = tickets.consume(tid, now=t_issue + 2, tap=1)
    landing1 = render_ticket_landing(r1)
    r2 = tickets.consume(tid, now=t_issue + 3, tap=2)
    landing2 = render_ticket_landing(r2)
    r3 = tickets.consume(tid, now=t_issue + 4, tap=3)
    landing3 = render_ticket_landing(r3)

    guard = TapCoalescer(window_seconds=0.5)
    g_a = guard.should_dispatch(tid, float(t_issue) + 10.0)
    g_b = guard.should_dispatch(tid, float(t_issue) + 10.2)
    g_c = guard.should_dispatch(tid, float(t_issue) + 11.0)

    exp_store = TicketStore(now=t_issue)
    exp_store.issue("TKT-EXPIRED", target=target, payload={}, ttl=10, now=t_issue)
    rex = exp_store.consume("TKT-EXPIRED", now=t_issue + 999)
    lex = render_ticket_landing(rex)
    runk = TicketStore(now=t_issue).consume("TKT-UNKNOWN", now=t_issue)
    luk = render_ticket_landing(runk)

    naive_store = NaiveOneShotTicketStore(now=t_issue)
    naive_store.issue(tid, target=target,
                      payload={"session_ref": "SESS-WV-SHARE-0001"}, ttl=600, now=t_issue)
    n1 = naive_store.consume(tid, now=t_issue + 2)
    nl1 = render_ticket_landing(n1)
    n2 = naive_store.consume(tid, now=t_issue + 3)
    nl2 = render_ticket_landing(n2)

    fixed_taps = [
        {"tap": 1, "at_iso": iso_utc(t_issue + 2), "status": r1["status"],
         "replay": r1.get("replay", False), "landing": r1["landing"],
         "white_screen": landing1["white_screen"], "page": landing1["page"]},
        {"tap": 2, "at_iso": iso_utc(t_issue + 3), "status": r2["status"],
         "replay": r2.get("replay", False), "replay_count": r2.get("replay_count"),
         "landing": r2["landing"], "white_screen": landing2["white_screen"],
         "page": landing2["page"]},
        {"tap": 3, "at_iso": iso_utc(t_issue + 4), "status": r3["status"],
         "replay": r3.get("replay", False), "replay_count": r3.get("replay_count"),
         "landing": r3["landing"], "white_screen": landing3["white_screen"],
         "page": landing3["page"]},
    ]
    naive_taps = [
        {"tap": 1, "status": n1["status"], "landing": n1.get("landing"),
         "white_screen": nl1["white_screen"], "page": nl1["page"]},
        {"tap": 2, "status": n2["status"], "error_code": n2.get("error_code"),
         "landing": None, "white_screen": nl2["white_screen"], "page": nl2["page"]},
    ]
    checks = {
        "first_consume_success": r1["status"] == "consumed" and landing1["rendered"],
        "second_consume_idempotent_replay": (
            r2["status"] == "replayed" and r2["landing"] == r1["landing"]
            and r2["result"]["payload"] == r1["result"]["payload"]),
        "third_consume_still_same_landing": r3["landing"] == r1["landing"],
        "fixed_zero_white_screen": all(not t["white_screen"] for t in fixed_taps),
        "tap_guard_coalesces_rapid_double_tap": g_a is True and g_b is False and g_c is True
                                                and guard.coalesced == 1,
        "expired_ticket_has_safe_fallback": (
            rex["status"] == "expired" and lex["rendered"] and not lex["white_screen"]),
        "unknown_ticket_has_structured_landing": (
            runk["status"] == "unknown" and luk["rendered"] and not luk["white_screen"]),
        "naive_reproduces_second_white_screen": (
            n2["status"] == "missing" and nl2["white_screen"] is True
            and sum(1 for t in naive_taps if t["white_screen"]) == 1),
    }
    return _report(
        ok=True, all_requirements_met=all(checks.values()),
        entry="wvc_ticket_once", principle="票据按幂等消费",
        requirement_checks=checks,
        ticket_id=tid, target=target,
        fixed=_report(
            taps=fixed_taps, consume_calls=3, effective_redemptions=1, idempotent_replays=2,
            first_landing=r1["landing"], second_landing=r2["landing"],
            both_landings_equal=r1["landing"] == r2["landing"] == r3["landing"],
            white_screen_count=sum(1 for t in fixed_taps if t["white_screen"]),
            tap_guard=_report(window_seconds=0.5, acquire_results=[g_a, g_b, g_c],
                               dispatched=guard.dispatched, coalesced=guard.coalesced,
                               guarded_path_store_calls=1),
            expired=_report(status=rex["status"], safe_landing=rex.get("landing"),
                             page=lex["page"], white_screen=lex["white_screen"]),
            unknown=_report(status=runk["status"], safe_landing=runk.get("landing"),
                             page=luk["page"], white_screen=luk["white_screen"]),
        ),
        naive=_report(
            taps=naive_taps, white_screen_count=sum(1 for t in naive_taps if t["white_screen"]),
            second_error_code=n2.get("error_code"), second_white_screen=nl2["white_screen"],
            double_click_broken=bool(nl2["white_screen"]),
            symptom="连点两次时票据被消费两次，第二次跳转白屏",
        ),
    )


def simulate_back_bridge(spec: Optional[dict] = None) -> Report:
    """修复 3：返回按导航栈桥接。"""
    b = NavigationBridge(now=CANONICAL_NOW)
    b.root("HomeActivity", "myapp://home")
    b.launch_browser("https://m.example.com/", title="商城首页")
    b.web_navigate("https://m.example.com/category/electronics", title="数码分类")
    b.web_navigate("https://m.example.com/product/42", title="商品详情")
    b.open_native("AuthCallbackActivity",
                  "myapp://auth/callback?ticket=TKT-WV-CALLBACK-0001")
    trace = []
    for press in range(1, 6):
        d = b.handle_back()
        trace.append({"press": press, **d})
    actions = [d["action"] for d in trace]
    exit_press = next((d["press"] for d in trace if d["action"] == "exit_app"), None)
    web_back_count = actions.count("web_history_back")
    native_pop_count = actions.count("native_stack_pop")

    # 失步修复子场景：两次 SPA pushState 不更新原生镜像
    b2 = NavigationBridge(now=CANONICAL_NOW)
    b2.root("HomeActivity", "myapp://home")
    frame = b2.launch_browser("https://m.example.com/", title="首页")
    b2.web_navigate("https://m.example.com/list", title="列表", via="pushState", mirror=False)
    b2.web_navigate("https://m.example.com/detail/9", title="详情", via="pushState", mirror=False)
    stale_mirror = frame["mirror_depth"]
    actual_depth = len(frame["web_history"])
    corrections = b2.reconcile()
    mirror_after_reconcile = frame["mirror_depth"]
    reconciled_actions = [b2.handle_back()["action"] for _ in range(3)]

    naive_handler = NaiveBackHandler()
    naive_handler.setup([
        {"activity": "HomeActivity", "hosts_web": False, "web_depth": 0},
        {"activity": "BrowserActivity", "hosts_web": True, "web_depth": 3},
        {"activity": "AuthCallbackActivity", "hosts_web": False, "web_depth": 0},
    ])
    naive_trace = []
    for press in range(1, 6):
        d = naive_handler.handle_back()
        naive_trace.append({"press": press, **d})
    naive_actions = [d["action"] for d in naive_trace]
    naive_exit_press = next((d["press"] for d in naive_trace if d["action"] == "exit_app"), None)
    naive_skipped = sum(int(d.get("skipped_web_entries", 0)) for d in naive_trace)

    expected = ["native_stack_pop", "web_history_back", "web_history_back",
                "native_stack_pop", "exit_app"]
    checks = {
        "fixed_sequence_matches_bridge_plan": actions == expected,
        "fixed_preserves_two_web_history_steps": web_back_count == 2,
        "fixed_exits_only_at_root_press_5": exit_press == 5
                                              and all(d["action"] != "exit_app" for d in trace[:-1]),
        "fixed_native_pop_count": native_pop_count == 2,
        "desync_mirror_detected_and_repaired": (
            stale_mirror == 1 and actual_depth == 3 and len(corrections) == 1
            and corrections[0]["missing_entries"] == 2
            and mirror_after_reconcile == 3),
        "reconciled_back_sequence_correct": reconciled_actions == [
            "web_history_back", "web_history_back", "native_stack_pop"],
        "naive_ignores_web_history_and_skips_layers": naive_skipped == 2,
        "naive_exits_at_press_3": naive_exit_press == 3 and naive_exit_press < exit_press,
        "naive_reproduces_back_key_exits_app": naive_actions[2] == "exit_app",
    }
    return _report(
        ok=True, all_requirements_met=all(checks.values()),
        entry="wvc_back_bridge", principle="返回按导航栈桥接",
        requirement_checks=checks,
        fixed=_report(trace=trace, actions=actions, exit_press=exit_press,
                       web_back_count=web_back_count, native_pop_count=native_pop_count,
                       bridge_events=len(b.events)),
        desync_repair=_report(stale_mirror_depth=stale_mirror, actual_web_depth=actual_depth,
                               corrections=corrections,
                               reconciled_mirror_depth=mirror_after_reconcile,
                               reconciled_actions=reconciled_actions),
        naive=_report(trace=naive_trace, actions=naive_actions, exit_press=naive_exit_press,
                       skipped_web_layers=naive_skipped,
                       symptom="WebView 历史与原生导航栈不同步，返回键直接退出应用"),
    )


def simulate_expiry_instant(spec: Optional[dict] = None) -> Report:
    """修复 4：过期按时刻比较。"""
    spec = spec or {}
    t_issue = int(spec.get("t_issue", _utc_epoch(2026, 12, 1, 20, 0)))
    max_age = int(spec.get("max_age", 86400))
    t_expiry = t_issue + max_age  # 2026-12-02 20:00 UTC
    t_check = int(spec.get("t_check", t_expiry - 8 * 3600))  # 2026-12-02 12:00 UTC
    off_old = int(spec.get("old_offset", -8 * 3600))   # 签发时设备 UTC-8
    off_new = int(spec.get("new_offset", 8 * 3600))    # 跨时区后 UTC+8

    cookie = make_cookie("sessionid", "SESS-TZ-0001", "example.com",
                         expires_at=t_expiry, now=t_issue, source="server")
    fixed_at_check = is_expired_at(cookie, t_check)
    fixed_at_expiry = is_expired_at(cookie, t_expiry)
    fixed_after = is_expired_at(cookie, t_expiry + 1)

    expires_header = ("sessionid=SESS-TZ-HTTP; Domain=example.com; Path=/; "
                      f"Expires={http_date(t_expiry)}")
    parsed_http = parse_set_cookie(expires_header, now=t_issue)
    http_date_match = parsed_http["expires_at"] == t_expiry
    parsed_maxage = parse_set_cookie("sessionid=x; Domain=example.com; Max-Age=86400",
                                     now=t_issue)
    maxage_match = parsed_maxage["expires_at"] == t_expiry

    naive_expired, buggy_cutoff, premature = naive_wall_verdict(
        t_expiry, t_check, off_old, off_new)

    sweep_offsets = [-8 * 3600, -5 * 3600, 0, 3600, 8 * 3600, 9 * 3600, 14 * 3600]
    sweep = []
    for off in sweep_offsets:
        ne, cutoff, _ = naive_wall_verdict(t_expiry, t_check, off_old, off)
        sweep.append(_report(offset_seconds=off, offset_label=f"UTC{off // 3600:+d}",
                              fixed_expired_at_check=is_expired_at(cookie, t_check),
                              naive_wall_expired_at_check=ne,
                              naive_cutoff_at=cutoff))
    fixed_stable = all(not row["fixed_expired_at_check"] for row in sweep)

    session_cookie = make_cookie("sid", "SESSION-ONLY", "example.com",
                                 expires_at=None, now=t_issue)
    session_not_tz_bound = is_expired_at(session_cookie, t_check + 10 **  9) is False

    checks = {
        "fixed_valid_before_instant_expiry": fixed_at_check is False,
        "fixed_expires_at_exact_instant": fixed_at_expiry is True and fixed_after is True,
        "fixed_verdict_stable_across_timezones": fixed_stable,
        "naive_premature_after_crossing": naive_expired is True,
        "naive_early_equals_offset_delta": premature == (off_new - off_old),
        "expires_http_date_parsed_as_utc_instant": http_date_match,
        "max_age_builds_absolute_instant": maxage_match,
        "session_cookie_not_bound_to_timezone": session_not_tz_bound,
    }
    return _report(
        ok=True, all_requirements_met=all(checks.values()),
        entry="wvc_expiry_instant", principle="过期按时刻比较",
        requirement_checks=checks,
        canonical=_report(t_issue=t_issue, issue_iso=iso_utc(t_issue),
                           expires_at=t_expiry, expires_iso=iso_utc(t_expiry),
                           check_at=t_check, check_iso=iso_utc(t_check), max_age=max_age,
                           old_offset=off_old, new_offset=off_new,
                           trip=f"UTC{off_old // 3600:+d} -> UTC{off_new // 3600:+d}"),
        fixed=_report(expired_at_check=fixed_at_check,
                      expired_at_expiry_instant=fixed_at_expiry,
                      expired_after_expiry=fixed_after,
                      verdict_by_offset={row["offset_label"]: row["fixed_expired_at_check"]
                                           for row in sweep}),
        naive=_report(expired_at_check=naive_expired, buggy_cutoff_at=buggy_cutoff,
                       buggy_cutoff_iso=iso_utc(buggy_cutoff),
                       premature_seconds=premature, premature_hours=round(premature / 3600, 2),
                       verdict_by_offset={row["offset_label"]: row["naive_wall_expired_at_check"]
                                            for row in sweep}),
        sweep=sweep,
        header_probe=_report(expires_header=expires_header,
                              parsed_expires_at=parsed_http["expires_at"], match=http_date_match,
                              max_age_expires_at=parsed_maxage["expires_at"]),
        session_cookie_expired=is_expired_at(session_cookie, t_check),
    )


def simulate_credential_keep(spec: Optional[dict] = None) -> Report:
    """修复 5：清理按凭据白名单。"""
    spec = spec or {}
    vault = spec.get("vault") or make_canonical_vault()
    whitelist = spec.get("whitelist") or CredentialWhitelist()
    cleaner = CacheCleaner()

    cleaned = cleaner.clean(vault, whitelist)
    post_store = SharedSessionStore(now=CANONICAL_NOW)
    for item in cleaned["kept"]:
        if item.get("name") and item.get("value"):
            cookie_fields = {k: item[k] for k in
                              ("name", "value", "domain", "path", "expires_at",
                               "secure", "httponly", "samesite") if k in item}
            post_store.put(make_cookie(source="whitelist_kept", now=CANONICAL_NOW,
                                       **cookie_fields),
                           source="whitelist_protected", at=CANONICAL_NOW)
    auth = post_store.authenticate("https://api.example.com/me", now=CANONICAL_NOW)
    relaunched = SharedSessionStore.from_snapshot(post_store.snapshot())
    auth_next = relaunched.authenticate("https://api.example.com/me",
                                        now=CANONICAL_NOW + 3600)

    wiped = cleaner.wipe_all(vault)
    naive_auth = SharedSessionStore(now=CANONICAL_NOW).authenticate(
        "https://api.example.com/me", now=CANONICAL_NOW)

    safeguard = cleaner.clean(vault, CredentialWhitelist(domains=(), names=()))

    cache_ids = {"cache-http-1", "cache-img-1", "cache-web-1", "cache-tmp-1", "cache-code-1"}
    checks = {
        "all_cache_entries_removed": cache_ids.issubset(set(cleaned["removed_keys"])),
        "three_whitelisted_credentials_kept": cleaned["protected_credential_count"] == 3
                                                and set(cleaned["kept_keys"]) == {
                                                    "cred-session", "cred-access", "cred-refresh"},
        "non_whitelisted_cookies_removed": (
            "cookie-tracking" in cleaned["removed_keys"]
            and "cookie-pref" in cleaned["removed_keys"]),
        "login_session_authenticated_after_clean": (
            auth["authenticated"] and auth["session_id"] == "SESS-WV-CLEAN-0001"),
        "next_launch_from_shared_storage_still_logged_in": (
            auth_next["authenticated"] and auth_next["session_id"] == "SESS-WV-CLEAN-0001"),
        "naive_cleanup_wipes_login_cookies": (
            wiped["credentials_wiped"] == 3 and naive_auth["status"] == 401),
        "empty_whitelist_fail_safe_keeps_credentials": (
            safeguard["whitelist_empty_safeguard"] is True
            and safeguard["protected_credential_count"] == 3
            and safeguard["removed_count"] == 7),
    }
    return _report(
        ok=True, all_requirements_met=all(checks.values()),
        entry="wvc_credential_keep", principle="清理按凭据白名单",
        requirement_checks=checks,
        whitelist=_report(domains=list(whitelist.domains), names=sorted(whitelist.names)),
        fixed=_report(
            removed_count=cleaned["removed_count"], kept_count=cleaned["kept_count"],
            removed_bytes=cleaned["removed_bytes"], kept_bytes=cleaned["kept_bytes"],
            removed_keys=cleaned["removed_keys"], kept_keys=cleaned["kept_keys"],
            protected_credential_ids=cleaned["protected_credentials"],
            protected_credential_count=cleaned["protected_credential_count"],
            login_survived=auth["authenticated"] and auth_next["authenticated"],
            post_cleanup_auth=_report(status=auth["status"], authenticated=auth["authenticated"],
                                        session_id=auth["session_id"]),
            next_launch_auth=_report(status=auth_next["status"],
                                      authenticated=auth_next["authenticated"],
                                      session_id=auth_next["session_id"]),
            relogin_required=not auth["authenticated"],
        ),
        naive=_report(
            removed_count=wiped["removed_count"], removed_bytes=wiped["removed_bytes"],
            credentials_wiped=wiped["credentials_wiped"],
            wiped_credential_ids=wiped["wiped_credential_ids"],
            post_cleanup_auth=_report(status=naive_auth["status"],
                                        authenticated=naive_auth["authenticated"]),
            next_launch_logged_in=False, relogin_required=True,
            symptom="清理缓存时把登录 Cookie 一起清掉，下次打开要重新登录",
        ),
        empty_whitelist_safeguard=_report(
            removed_count=safeguard["removed_count"],
            protected_credential_count=safeguard["protected_credential_count"],
            safeguard=safeguard["whitelist_empty_safeguard"]),
    )


def simulate_popup_policy(spec: Optional[dict] = None) -> Report:
    """修复 6：弹窗按容器策略。"""
    policy = PopupContainerPolicy()
    host = PopupHost(policy)
    t0 = _utc_epoch(2026, 12, 2, 11, 20)
    requests = [
        {"id": "pop-oauth", "url": "https://auth.example.com/oauth/authorize?client_id=pairwise",
         "opener": "https://login.example.com/login", "gesture": True,
         "kind": "window_open", "at": t0 + 10},
        {"id": "pop-auto-ad", "url": "https://ads.example.com/popup/ad?slot=top",
         "opener": "https://m.example.com/product/42", "gesture": False,
         "kind": "window_open", "at": t0 + 20},
        {"id": "pop-same-origin", "url": "https://m.example.com/product/99",
         "opener": "https://m.example.com/list", "gesture": True,
         "kind": "target_blank", "at": t0 + 30},
        {"id": "pop-scheme", "url": "myapp://auth/callback?ticket=TKT-CALLBACK-0001",
         "opener": "https://auth.example.com/oauth/callback", "gesture": True,
         "kind": "navigation", "at": t0 + 40},
        {"id": "pop-auto-tracker", "url": "https://tracker.example.net/auto-popup",
         "opener": "https://m.example.com/", "gesture": False,
         "kind": "window_open", "at": t0 + 50},
        {"id": "pop-untrusted-click", "url": "https://thirdparty.example.org/promo",
         "opener": "https://m.example.com/product/42", "gesture": True,
         "kind": "window_open", "at": t0 + 60},
        {"id": "pop-intent",
         "url": "intent://pay.example.com/#Intent;scheme=https;package=com.example.app;end",
         "opener": "https://m.example.com/pay", "gesture": True,
         "kind": "window_open", "at": t0 + 70},
    ]
    trace = []
    shared = SharedSessionStore(now=t0)
    oauth_session_propagated = False
    for req in requests:
        opened = host.open(req)
        row = _report(id=req["id"], url=req["url"], gesture=req["gesture"],
                      kind=req["kind"], decision=opened["decision"], reason=opened["reason"],
                      container=opened.get("container"), opened=bool(opened.get("opened")),
                      shares_shared_store=opened.get("shares_shared_store", False))
        trace.append(row)
        if req["id"] == "pop-oauth" and row["decision"] == "allow":
            oauth_cookie = parse_set_cookie(
                "sessionid=OAUTH-SESS-9C21; Domain=example.com; Path=/; Max-Age=86400; "
                "Secure; HttpOnly", now=req["at"] + 5, default_domain="auth.example.com")
            shared.put(oauth_cookie, source="managed_popup_webview", at=req["at"] + 5)
            oauth_auth = shared.authenticate("https://api.example.com/me",
                                            now=req["at"] + 10)
            oauth_session_propagated = (
                oauth_auth["authenticated"] and oauth_auth["session_id"] == "OAUTH-SESS-9C21")

    counts = {d: sum(1 for r in trace if r["decision"] == d)
              for d in ("allow", "block", "route_native")}

    cap_host = PopupHost(PopupContainerPolicy(max_popup_windows=2))
    cap_probe = []
    for i in range(3):
        r = cap_host.open({"id": f"cap-{i}", "url": f"https://auth.example.com/popup/{i}",
                            "gesture": True, "kind": "window_open"})
        cap_probe.append(_report(i=i, decision=r["decision"], reason=r["reason"],
                                   opened=bool(r.get("opened"))))

    naive_policy = BlockAllPopupsPolicy()
    naive_trace = [_report(id=r["id"], **dict(naive_policy.evaluate(r)))
                    for r in requests if r["kind"] != "navigation"]
    naive_oauth = next(r for r in naive_trace if r["id"] == "pop-oauth")
    naive_legit_blocked = [r["id"] for r in naive_trace
                            if r["id"] in ("pop-oauth", "pop-same-origin")
                            and r["decision"] == "block"]

    by_id = {r["id"]: r for r in trace}
    checks = {
        "trusted_gesture_oauth_allowed_in_managed_container": (
            by_id["pop-oauth"]["decision"] == "allow"
            and by_id["pop-oauth"]["container"] == "managed_popup_webview"),
        "allowed_popup_shares_cookie_store_and_logs_in": oauth_session_propagated,
        "auto_ad_popup_blocked_no_gesture": (
            by_id["pop-auto-ad"]["decision"] == "block"
            and by_id["pop-auto-ad"]["reason"] == "AUTO_POPUP_WITHOUT_GESTURE"),
        "second_auto_popup_blocked": by_id["pop-auto-tracker"]["decision"] == "block",
        "same_origin_gesture_popup_allowed": by_id["pop-same-origin"]["decision"] == "allow",
        "custom_scheme_routed_to_native": (
            by_id["pop-scheme"]["decision"] == "route_native"
            and by_id["pop-scheme"]["container"] == "native"),
        "untrusted_gesture_popup_blocked": by_id["pop-untrusted-click"]["decision"] == "block",
        "intent_scheme_blocked": (
            by_id["pop-intent"]["decision"] == "block"
            and by_id["pop-intent"]["reason"] == "UNSUPPORTED_SCHEME"),
        "popup_window_limit_enforced": (
            [r["decision"] for r in cap_probe] == ["allow", "allow", "block"]
            and cap_probe[-1]["reason"] == "POPUP_WINDOW_LIMIT"),
        "naive_policy_blocks_legitimate_oauth": naive_oauth["decision"] == "block",
        "naive_blanket_block_kills_both_legit_popups": naive_legit_blocked == [
            "pop-oauth", "pop-same-origin"],
    }
    return _report(
        ok=True, all_requirements_met=all(checks.values()),
        entry="wvc_popup_policy", principle="弹窗按容器策略",
        requirement_checks=checks,
        policy=_report(trusted_domains=list(policy.trusted_domains),
                        native_schemes=list(policy.native_schemes),
                        require_gesture=policy.require_gesture,
                        max_popup_windows=policy.max_popup_windows,
                        share_cookie_store=policy.share_cookie_store),
        fixed=_report(trace=trace, counts=counts, open_windows=list(host.windows),
                       oauth_session_propagated=oauth_session_propagated,
                       capacity_probe=cap_probe),
        naive=_report(trace=naive_trace, oauth_decision=naive_oauth["decision"],
                       legitimate_blocked_ids=naive_legit_blocked,
                       legitimate_allowed_count=0, oauth_completed=False,
                       symptom="页面内弹窗被一刀切拦截，合法 OAuth/同源弹窗无法完成"),
    )


# ---------------------------------------------------------------------------
# 端到端串联流程（一个共享世界里把六条修复走成一条用户路径）
# ---------------------------------------------------------------------------

def run_end_to_end(world: dict) -> Report:
    store = world["store"]
    tickets = world["tickets"]
    bridge = world["bridge"]
    policy = world["popup_policy"]
    host = world["popup_host"]
    cleaner = world["cleaner"]
    whitelist = world["whitelist"]

    stages: list[dict] = []

    def add_stage(name: str, ok: bool, **detail: Any) -> dict:
        st = {"stage": name, "ok": bool(ok), **detail}
        stages.append(st)
        return st

    t0 = _utc_epoch(2026, 12, 2, 8, 0)

    bridge.root("HomeActivity", "myapp://home", at=t0)
    bridge.launch_browser("https://m.example.com/", title="商城首页", at=t0 + 10)
    bridge.web_navigate("https://login.example.com/login", title="登录", at=t0 + 60)

    oauth_req = {"id": "e2e-oauth",
                 "url": "https://auth.example.com/oauth/authorize?client_id=app",
                 "opener": "https://login.example.com/login", "gesture": True,
                 "kind": "window_open", "at": t0 + 120}
    pop = host.open(oauth_req)
    add_stage("popup_policy_allows_oauth", pop["decision"] == "allow",
              decision=pop["decision"], reason=pop["reason"], window_id=pop.get("window_id"))

    login_header = ("sessionid=SESS-E2E-0001; Domain=example.com; Path=/; "
                    "Max-Age=86400; Secure; HttpOnly; SameSite=Lax")
    login_cookie = parse_set_cookie(login_header, now=t0 + 180,
                                     default_domain="login.example.com")
    store.put(login_cookie, source="webview_cookie_manager", at=t0 + 180)

    abuse = policy.evaluate({"id": "e2e-ad",
                              "url": "https://ads.example.com/ad?auto=1",
                              "opener": "https://m.example.com/", "gesture": False,
                              "kind": "window_open"})
    add_stage("abuse_auto_popup_blocked",
              abuse["decision"] == "block" and abuse["reason"] == "AUTO_POPUP_WITHOUT_GESTURE",
              decision=abuse["decision"], reason=abuse["reason"])

    tickets.issue("TKT-E2E-CALLBACK-1", target="native://AuthCallbackPage?next=/home",
                  payload={"session_ref": "SESS-E2E-0001"}, ttl=600, now=t0 + 200)
    scheme_decision = policy.evaluate({"id": "e2e-scheme",
                                        "url": "myapp://auth/callback?ticket=TKT-E2E-CALLBACK-1",
                                        "gesture": True, "kind": "navigation"})
    bridge.open_native("AuthCallbackActivity",
                        "myapp://auth/callback?ticket=TKT-E2E-CALLBACK-1", at=t0 + 201)
    r1 = tickets.consume("TKT-E2E-CALLBACK-1", now=t0 + 202, tap=1)
    l1 = render_ticket_landing(r1)
    r2 = tickets.consume("TKT-E2E-CALLBACK-1", now=t0 + 203, tap=2)
    l2 = render_ticket_landing(r2)
    add_stage("ticket_double_tap_idempotent",
              r1["status"] == "consumed" and r2["status"] == "replayed"
              and r1["landing"] == r2["landing"] and l1["rendered"] and l2["rendered"]
              and not l2["white_screen"],
              first=r1["status"], second=r2["status"],
              same_landing=r1["landing"] == r2["landing"], white_screen=l2["white_screen"])

    auth = store.authenticate("https://api.example.com/me", now=t0 + 210)
    add_stage("native_api_authenticated_via_shared_store",
              auth["authenticated"] and auth["session_id"] == "SESS-E2E-0001",
              status=auth["status"], session_id=auth["session_id"])

    back_trace = []
    actions = []
    for press in range(1, 5):
        d = bridge.handle_back(at=t0 + 300 + press)
        actions.append(d["action"])
        back_trace.append({"press": press, **d})
    expected_back = ["native_stack_pop", "web_history_back",
                     "native_stack_pop", "exit_app"]
    add_stage("back_bridge_layer_by_layer", actions == expected_back,
              actions=actions, expected=expected_back)

    session_cookie = store.get("sessionid", "example.com")
    t_check = t0 + 20 * 3600
    fixed_expired = is_expired_at(session_cookie, t_check)
    naive_expired, _, premature = naive_wall_verdict(
        session_cookie["expires_at"], t_check, -8 * 3600, 8 * 3600)
    add_stage("expiry_compared_by_instant_across_timezone",
              fixed_expired is False and naive_expired is True and premature == 57600,
              fixed_expired=fixed_expired, naive_wall_expired=naive_expired,
              premature_seconds=premature)

    cleaned = cleaner.clean(world["vault"], whitelist, now=t_check)
    add_stage("cache_cleanup_uses_credential_whitelist",
              cleaned["protected_credential_count"] == 3 and cleaned["removed_count"] == 7,
              removed_count=cleaned["removed_count"],
              kept_credentials=cleaned["protected_credential_count"])
    auth_after_clean = store.authenticate("https://api.example.com/me", now=t_check + 60)
    add_stage("login_session_survives_cleanup",
              auth_after_clean["authenticated"]
              and auth_after_clean["session_id"] == "SESS-E2E-0001",
              status=auth_after_clean["status"])

    ok = all(s["ok"] for s in stages)
    return _report(
        ok=ok, all_stages_ok=ok, stages=stages, back_actions=actions, back_trace=back_trace,
        native_auth=_report(status=auth["status"], authenticated=auth["authenticated"],
                            session_id=auth["session_id"]),
        ticket_first_status=r1["status"], ticket_second_status=r2["status"],
        popup_oauth_decision=pop["decision"], abuse_decision=abuse["decision"],
        scheme_decision=scheme_decision["decision"],
        expiry_fixed_expired=fixed_expired, expiry_naive_expired=naive_expired,
        cleanup_removed=cleaned["removed_count"],
        cleanup_kept_credentials=cleaned["protected_credential_count"],
        auth_after_clean=_report(status=auth_after_clean["status"],
                                  authenticated=auth_after_clean["authenticated"]),
    )


# ---------------------------------------------------------------------------
# Canonical 脚本 / 操作注册 / 重放 / 流水线 / 校验
# ---------------------------------------------------------------------------

def canonical_cookie_document() -> dict:
    """三份 canonical 凭据组成的共享 Cookie 文档（load/持久化往返用）。"""
    return {
        "schema": SCHEMA_VERSION,
        "saved_at": iso_utc(CANONICAL_NOW),
        "cookies": [
            make_cookie("sessionid", "SESS-DOC-LOGIN-0001", "example.com",
                        expires_at=CANONICAL_NOW + 86400 * 30, now=CANONICAL_NOW,
                        source="shared"),
            make_cookie("access_token", "AT-DOC-0002", "api.example.com",
                        expires_at=CANONICAL_NOW + 3600, now=CANONICAL_NOW,
                        source="shared"),
            make_cookie("refresh_token", "RT-DOC-0003", "auth.example.com",
                        expires_at=CANONICAL_NOW + 86400 * 7, now=CANONICAL_NOW,
                        source="shared"),
        ],
    }


def canonical_script() -> list[dict]:
    return [
        {"op": "load_document"},
        {"op": "session_share"},
        {"op": "ticket_once"},
        {"op": "back_bridge"},
        {"op": "expiry_instant"},
        {"op": "credential_keep"},
        {"op": "popup_policy"},
        {"op": "end_to_end"},
    ]


def _op_load_document(world: dict, step: dict) -> dict:
    doc = canonical_cookie_document()
    world["cookie_document"] = doc
    for c in doc["cookies"]:
        world["store"].put(dict(c), source="shared_persistence", at=CANONICAL_NOW)
    emit(world, "STORE_LOADED", {"cookies": len(doc["cookies"]),
                                   "revision": world["store"].revision})
    return {"ok": True, "cookie_count": len(doc["cookies"]),
            "revision": world["store"].revision}


def _op_session_share(world: dict, step: dict) -> dict:
    rep = simulate_session_share(step.get("spec"))
    world["fix_reports"]["wvc_session_share"] = rep
    emit(world, "SESSION_SHARED_SYNC",
          {"fixed_native_status": rep["fixed"]["native_request"]["status"],
           "naive_native_status": rep["naive"]["native_request"]["status"]})
    return {"ok": rep["all_requirements_met"],
            "fixed_native_status": rep["fixed"]["native_request"]["status"],
            "naive_native_status": rep["naive"]["native_request"]["status"]}


def _op_ticket_once(world: dict, step: dict) -> dict:
    rep = simulate_ticket_once(step.get("spec"))
    world["fix_reports"]["wvc_ticket_once"] = rep
    emit(world, "TICKET_IDEMPOTENT_CONSUME",
          {"consume_calls": rep["fixed"]["consume_calls"],
           "replays": rep["fixed"]["idempotent_replays"],
           "white_screens_fixed": rep["fixed"]["white_screen_count"],
           "white_screens_naive": rep["naive"]["white_screen_count"]})
    return {"ok": rep["all_requirements_met"],
            "effective_redemptions": rep["fixed"]["effective_redemptions"],
            "idempotent_replays": rep["fixed"]["idempotent_replays"]}


def _op_back_bridge(world: dict, step: dict) -> dict:
    rep = simulate_back_bridge(step.get("spec"))
    world["fix_reports"]["wvc_back_bridge"] = rep
    emit(world, "BACK_BRIDGE_DISPATCH",
          {"fixed_exit_press": rep["fixed"]["exit_press"],
           "naive_exit_press": rep["naive"]["exit_press"],
           "web_back_count": rep["fixed"]["web_back_count"]})
    return {"ok": rep["all_requirements_met"],
            "fixed_exit_press": rep["fixed"]["exit_press"],
            "naive_exit_press": rep["naive"]["exit_press"]}


def _op_expiry_instant(world: dict, step: dict) -> dict:
    rep = simulate_expiry_instant(step.get("spec"))
    world["fix_reports"]["wvc_expiry_instant"] = rep
    emit(world, "EXPIRY_INSTANT_COMPARED",
          {"naive_premature_seconds": rep["naive"]["premature_seconds"],
           "fixed_expired_at_check": rep["fixed"]["expired_at_check"]})
    return {"ok": rep["all_requirements_met"],
            "naive_premature_seconds": rep["naive"]["premature_seconds"]}


def _op_credential_keep(world: dict, step: dict) -> dict:
    rep = simulate_credential_keep(step.get("spec"))
    world["fix_reports"]["wvc_credential_keep"] = rep
    emit(world, "CREDENTIAL_WHITELIST_CLEAN",
          {"removed_count": rep["fixed"]["removed_count"],
           "kept_credentials": rep["fixed"]["protected_credential_count"],
           "login_survived": rep["fixed"]["login_survived"]})
    return {"ok": rep["all_requirements_met"],
            "removed_count": rep["fixed"]["removed_count"],
            "kept_credentials": rep["fixed"]["protected_credential_count"],
            "login_survived": rep["fixed"]["login_survived"]}


def _op_popup_policy(world: dict, step: dict) -> dict:
    rep = simulate_popup_policy(step.get("spec"))
    world["fix_reports"]["wvc_popup_policy"] = rep
    emit(world, "POPUP_POLICY_DECISION", dict(rep["fixed"]["counts"]))
    return {"ok": rep["all_requirements_met"], **rep["fixed"]["counts"]}


def _op_end_to_end(world: dict, step: dict) -> dict:
    e2e = run_end_to_end(world)
    world["e2e"] = e2e
    emit(world, "E2E_FLOW_COMPLETE",
          {"stages": len(e2e["stages"]), "all_ok": e2e["all_stages_ok"],
           "back_actions": e2e["back_actions"]})
    return {"ok": e2e["all_stages_ok"], "stages": len(e2e["stages"]),
            "back_actions": e2e["back_actions"]}


_SCRIPT_OPS: dict[str, Callable[[dict, dict], dict]] = {
    "load_document": _op_load_document,
    "session_share": _op_session_share,
    "ticket_once": _op_ticket_once,
    "back_bridge": _op_back_bridge,
    "expiry_instant": _op_expiry_instant,
    "credential_keep": _op_credential_keep,
    "popup_policy": _op_popup_policy,
    "end_to_end": _op_end_to_end,
}


def run_script(world: dict, script: list[dict]) -> Report:
    """在世界上重放操作脚本；未知 op / 异常记为结构化失败而不抛出。"""
    steps_out: list[dict] = []
    ok_all = True
    for index, step in enumerate(script):
        op = str(step.get("op", ""))
        handler = _SCRIPT_OPS.get(op)
        if handler is None:
            out = {"index": index, "op": op, "ok": False,
                   "error": f"unknown op {op!r}", "known_ops": sorted(_SCRIPT_OPS)}
            ok_all = False
        else:
            try:
                detail = handler(world, step)
                out = {"index": index, "op": op, **detail}
                if not detail.get("ok", True):
                    ok_all = False
            except Exception as exc:  # 重放要求结构化失败
                out = {"index": index, "op": op, "ok": False,
                       "error": f"{type(exc).__name__}: {exc}"}
                ok_all = False
        world["steps"].append(out)
        steps_out.append(_stable(out))
    return _report(ok=ok_all, replayed=len(script), steps=steps_out)


def run_canonical_pipeline(seed: int = 1, world_id: Optional[int] = None) -> tuple[dict, Report]:
    spec = {"seed": BASE_SEED + int(seed)}
    if world_id is not None:
        spec["world_id"] = int(world_id)
    world = make_world(spec)
    run = run_script(world, canonical_script())
    world["last_validation"] = validate_world(world)
    return world, run


def validate_world(world: dict) -> Report:
    """校验六项修复不变量、端到端串联与审计序号。"""
    checks: dict[str, dict] = {}
    fr = world.get("fix_reports", {})

    def rep_ok(name: str, extra: Optional[Callable[[dict], bool]] = None) -> bool:
        rep = fr.get(name)
        return bool(rep and rep.get("all_requirements_met")
                    and (extra is None or extra(rep)))

    checks["session_share_shared_storage"] = {
        "ok": rep_ok("wvc_session_share",
                      lambda r: r["fixed"]["native_request"]["status"] == 200
                      and r["naive"]["native_request"]["status"] == 401),
        "detail": "web 登录 -> 共享存储 -> 原生 200；独立容器对照 401"}
    checks["ticket_once_idempotent"] = {
        "ok": rep_ok("wvc_ticket_once",
                      lambda r: r["fixed"]["effective_redemptions"] == 1
                      and r["fixed"]["idempotent_replays"] == 2
                      and r["fixed"]["white_screen_count"] == 0
                      and r["naive"]["white_screen_count"] == 1),
        "detail": "首消一次、重复同回执、固定零白屏、旧链路第二次白屏"}
    checks["back_bridge_navigation"] = {
        "ok": rep_ok("wvc_back_bridge",
                      lambda r: r["fixed"]["actions"] == [
                          "native_stack_pop", "web_history_back",
                          "web_history_back", "native_stack_pop", "exit_app"]
                      and r["naive"]["exit_press"] == 3),
        "detail": "固定第 5 次返回到根退出；旧实现第 3 次即退出并跳过 2 层 web 历史"}
    checks["expiry_instant_compare"] = {
        "ok": rep_ok("wvc_expiry_instant",
                      lambda r: r["fixed"]["expired_at_check"] is False
                      and r["naive"]["expired_at_check"] is True
                      and r["naive"]["premature_seconds"] == 57600),
        "detail": "时刻比较跨时区稳定；挂钟换算提前 16h"}
    checks["credential_whitelist_clean"] = {
        "ok": rep_ok("wvc_credential_keep",
                      lambda r: r["fixed"]["protected_credential_count"] == 3
                      and r["fixed"]["login_survived"] is True
                      and r["naive"]["credentials_wiped"] == 3),
        "detail": "清 7 项缓存/非凭据、保 3 个登录凭据且清理后仍 200"}
    checks["popup_container_policy"] = {
        "ok": rep_ok("wvc_popup_policy",
                      lambda r: r["fixed"]["counts"] == {"allow": 2, "block": 4, "route_native": 1}
                      and r["fixed"]["oauth_session_propagated"] is True
                      and r["naive"]["oauth_decision"] == "block"),
        "detail": "可信手势弹窗放行并共享存储；自动/不可信/intent 拦截；scheme 转原生"}

    e2e = world.get("e2e")
    checks["end_to_end_connected"] = {
        "ok": bool(e2e and e2e.get("all_stages_ok")),
        "detail": f"stages={len(e2e['stages']) if e2e else 0}"}

    seqs = [e["seq"] for e in world.get("events", [])]
    checks["event_seq_monotonic"] = {
        "ok": seqs == sorted(seqs) and len(seqs) == len(set(seqs)),
        "detail": f"events={len(seqs)}"}

    ok = all(c["ok"] for c in checks.values())
    verdict = _report(
        ok=ok, valid=ok,
        checks={k: v["ok"] for k, v in checks.items()},
        check_list=[{"name": k, "ok": v["ok"], "detail": v["detail"]}
                    for k, v in checks.items()],
        errors=[f"{k}: {v['detail']}" for k, v in checks.items() if not v["ok"]],
    )
    world["last_validation"] = verdict
    return verdict


def reject_bad_configs() -> Report:
    """对一批非法输入逐一确认被拒绝（不抛出到调用方）。"""
    probes = [
        ("empty_cookie_name",
         lambda: SharedSessionStore().put({"name": "", "domain": "example.com"}, source="t")),
        ("empty_cookie_domain",
         lambda: SharedSessionStore().put({"name": "x", "domain": ""}, source="t")),
        ("negative_ticket_ttl",
         lambda: TicketStore().issue("T1", target="u", ttl=-1)),
        ("unknown_fallback_scenario",
         lambda: _fallback_by_name("NO_SUCH_SCENARIO")),
        ("popup_max_windows_zero",
         lambda: PopupContainerPolicy(max_popup_windows=0)),
        ("tap_guard_negative_window",
         lambda: TapCoalescer(window_seconds=-0.1)),
        ("malformed_set_cookie",
         lambda: parse_set_cookie("this-is-not-a-cookie-header")),
    ]
    results = []
    for kind, probe in probes:
        try:
            probe()
            results.append({"kind": kind, "rejected": False})
        except (WVCookieError, ValueError, TypeError):
            results.append({"kind": kind, "rejected": True})
    return _report(ok=True, bad_config_rejected=all(r["rejected"] for r in results),
                    rejected_kinds=[r["kind"] for r in results if r["rejected"]],
                    results=results)


def pipeline_requirement_checks(world: dict, run: Report) -> dict[str, bool]:
    fr = world.get("fix_reports", {})
    seqs = [e["seq"] for e in world.get("events", [])]
    return {
        "session_share_shared_storage": bool(fr.get("wvc_session_share", {}).get("all_requirements_met")),
        "ticket_once_idempotent": bool(fr.get("wvc_ticket_once", {}).get("all_requirements_met")),
        "back_bridge_navigation": bool(fr.get("wvc_back_bridge", {}).get("all_requirements_met")),
        "expiry_instant_compare": bool(fr.get("wvc_expiry_instant", {}).get("all_requirements_met")),
        "credential_whitelist_clean": bool(fr.get("wvc_credential_keep", {}).get("all_requirements_met")),
        "popup_container_policy": bool(fr.get("wvc_popup_policy", {}).get("all_requirements_met")),
        "end_to_end_flow": bool(world.get("e2e") and world["e2e"].get("all_stages_ok")),
        "script_all_ops_ok": bool(run.get("ok")),
        "event_seq_monotonic": seqs == sorted(seqs) and len(seqs) == len(set(seqs)),
    }


# ---------------------------------------------------------------------------
# 降级矩阵
# ---------------------------------------------------------------------------

def _fallback_session_corrupt() -> dict:
    bad_text = '{"revision": 1, "cookies": [}'
    error = None
    try:
        json.loads(bad_text)
    except json.JSONDecodeError as exc:
        error = {"code": "SESSION_DOC_CORRUPT",
                 "message": f"共享 Cookie 文档解析失败：{exc.msg}"}
    store = SharedSessionStore()
    return {"scenario": "SESSION_STORE_CORRUPT",
            "recovered": error is not None and store.revision == 0,
            "safe": True,
            "action": "隔离损坏文档，回退空共享存储并引导重新登录（不崩溃）",
            "structured_error": error}


def _fallback_ticket_unknown() -> dict:
    r = TicketStore().consume("TKT-MISSING", now=CANONICAL_NOW)
    landing = render_ticket_landing(r)
    return {"scenario": "TICKET_UNKNOWN",
            "recovered": r["status"] == "unknown" and landing["rendered"],
            "safe": landing["white_screen"] is False,
            "action": "展示票据无效兜底页，提供返回/重新登录",
            "structured_error": {"code": r["error_code"], "message": r["reason"],
                                  "landing": r["landing"]}}


def _fallback_ticket_expired() -> dict:
    store = TicketStore(now=CANONICAL_NOW)
    store.issue("TKT-OLD", target="native://AuthCallbackPage", ttl=1, now=CANONICAL_NOW)
    r = store.consume("TKT-OLD", now=CANONICAL_NOW + 999)
    landing = render_ticket_landing(r)
    return {"scenario": "TICKET_EXPIRED",
            "recovered": r["status"] == "expired" and landing["rendered"],
            "safe": landing["white_screen"] is False,
            "action": "展示票据过期页并引导重新发起回调",
            "structured_error": {"code": r["error_code"], "message": r["reason"],
                                  "landing": r["landing"]}}


def _fallback_nav_desync() -> dict:
    bridge = NavigationBridge(now=CANONICAL_NOW)
    bridge.root()
    frame = bridge.launch_browser("https://m.example.com/")
    bridge.web_push_state("https://m.example.com/a")
    bridge.web_push_state("https://m.example.com/b")
    corrections = bridge.reconcile()
    d = bridge.handle_back()
    return {"scenario": "NAV_HISTORY_DESYNC",
            "recovered": len(corrections) == 1 and corrections[0]["missing_entries"] == 2
                          and d["action"] == "web_history_back",
            "safe": True,
            "action": "以 WebView 真实历史 reconcile 镜像后按桥接栈返回",
            "structured_error": {"code": "NAV_MIRROR_STALE",
                                  "message": f"corrections={len(corrections)}"}}


def _fallback_cleanup_empty_whitelist() -> dict:
    result = CacheCleaner().clean(make_canonical_vault(),
                                   CredentialWhitelist(domains=(), names=()))
    return {"scenario": "CLEANUP_WHITELIST_EMPTY",
            "recovered": result["whitelist_empty_safeguard"] is True
                          and result["protected_credential_count"] == 3
                          and result["removed_count"] == 7,
            "safe": True,
            "action": "白名单缺失/为空时失败安全：只清缓存，保留全部凭据",
            "structured_error": {"code": "CREDENTIAL_WHITELIST_EMPTY",
                                  "message": "已中止凭据裁剪，登录 Cookie 全部保留"}}


def _fallback_popup_malformed() -> dict:
    d = PopupContainerPolicy().evaluate({"url": ""})
    return {"scenario": "POPUP_POLICY_MALFORMED",
            "recovered": d["decision"] == "block", "safe": True,
            "action": "容器策略对畸形弹窗请求默认拒绝",
            "structured_error": {"code": d["reason"], "message": "弹窗请求缺少 url"}}


_FALLBACK_SCENARIOS: dict[str, Callable[[], dict]] = {
    "SESSION_STORE_CORRUPT": _fallback_session_corrupt,
    "TICKET_UNKNOWN": _fallback_ticket_unknown,
    "TICKET_EXPIRED": _fallback_ticket_expired,
    "NAV_HISTORY_DESYNC": _fallback_nav_desync,
    "CLEANUP_WHITELIST_EMPTY": _fallback_cleanup_empty_whitelist,
    "POPUP_POLICY_MALFORMED": _fallback_popup_malformed,
}


def _fallback_by_name(name: str) -> dict:
    key = str(name).strip().upper()
    fn = _FALLBACK_SCENARIOS.get(key)
    if fn is None:
        raise WVCookieConfigError(
            f"unknown fallback scenario {name!r}; "
            f"expected one of {sorted(_FALLBACK_SCENARIOS)}")
    return fn()


def run_all_fallback() -> Report:
    scenarios = []
    for name, fn in _FALLBACK_SCENARIOS.items():
        try:
            detail = fn()
            scenarios.append(_report(name=name, **detail))
        except Exception as exc:  # 降级矩阵自身也要结构化
            scenarios.append(_report(name=name, recovered=False, safe=False,
                                      structured_error={"code": type(exc).__name__,
                                                        "message": str(exc)}))
    all_safe = all(s.get("safe") and s.get("recovered", True) for s in scenarios)
    all_structured = all(bool(s.get("structured_error")) for s in scenarios)
    return _report(ok=all_safe, all_safe=all_safe,
                    all_errors_structured=all_structured,
                    scenario_count=len(scenarios), scenarios=scenarios)


# ---------------------------------------------------------------------------
# 入参分发：f(1)  canonical demo；dict/关键字/字符串场景为自定义输入
# ---------------------------------------------------------------------------

def _resolve_dispatch(args: tuple, kwargs: dict) -> tuple[bool, dict]:
    spec: dict = dict(kwargs)
    is_demo = (not kwargs) and (
        len(args) == 0 or (len(args) == 1 and args[0] == 1))
    if is_demo:
        return True, spec
    for arg in args:
        if isinstance(arg, Report):
            spec.update(dict(arg))
        elif isinstance(arg, dict):
            for k, v in arg.items():
                spec.setdefault(k, v)
        elif isinstance(arg, bool):
            spec.setdefault("flag", arg)
        elif isinstance(arg, int):
            spec.setdefault("scale", arg)
        elif isinstance(arg, str):
            spec.setdefault("scenario", arg)
        else:
            spec.setdefault("positional", arg)
    return False, spec


# ---------------------------------------------------------------------------
# 15 个公开入口（名称与 tests/test_wvcookie.py 的 CASES 一一对应）
# ---------------------------------------------------------------------------

def wvc_session_share(*args: Any, **kwargs: Any) -> Report:
    demo, spec = _resolve_dispatch(args, kwargs)
    return simulate_session_share(None if demo else spec)


def wvc_ticket_once(*args: Any, **kwargs: Any) -> Report:
    demo, spec = _resolve_dispatch(args, kwargs)
    return simulate_ticket_once(None if demo else spec)


def wvc_back_bridge(*args: Any, **kwargs: Any) -> Report:
    demo, spec = _resolve_dispatch(args, kwargs)
    return simulate_back_bridge(None if demo else spec)


def wvc_expiry_instant(*args: Any, **kwargs: Any) -> Report:
    demo, spec = _resolve_dispatch(args, kwargs)
    return simulate_expiry_instant(None if demo else spec)


def wvc_credential_keep(*args: Any, **kwargs: Any) -> Report:
    demo, spec = _resolve_dispatch(args, kwargs)
    return simulate_credential_keep(None if demo else spec)


def wvc_popup_policy(*args: Any, **kwargs: Any) -> Report:
    demo, spec = _resolve_dispatch(args, kwargs)
    return simulate_popup_policy(None if demo else spec)


def load_wvcookie(*args: Any, **kwargs: Any) -> Report:
    """生命周期：加载/引导共享 Cookie 存储；支持 JSON 路径或 Cookie 文档 dict。"""
    demo, spec = _resolve_dispatch(args, kwargs)
    if demo:
        world = make_world({"seed": BASE_SEED})
        doc = world["store"].snapshot()
        world["cookie_document"] = doc
        return _report(ok=True, loaded=True, entry="load_wvcookie", schema=SCHEMA_VERSION,
                        world_id=world["id"], cookie_count=len(doc["cookies"]),
                        revision=doc["revision"], cookie_document=doc,
                        storage_backend="shared_json_document", world=world)
    source = spec.get("path") or spec.get("source")
    scenario = spec.get("scenario")
    if source is None and isinstance(scenario, str) and (
            scenario.endswith(".json") or Path(scenario).exists()):
        source = scenario
    if isinstance(source, (str, Path)):
        path = Path(source)
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "cookies" in doc:
            store = SharedSessionStore.from_snapshot(doc)
            return _report(ok=True, loaded=True, entry="load_wvcookie", source=str(path),
                            schema=doc.get("schema", SCHEMA_VERSION),
                            cookie_count=len(store.all_cookies()),
                            revision=store.revision, cookie_document=doc,
                            store_snapshot=store.snapshot())
        return _report(ok=True, loaded=True, entry="load_wvcookie", source=str(path), data=doc)
    if isinstance(spec, dict) and isinstance(spec.get("cookies"), list):
        store = SharedSessionStore.from_snapshot(spec)
        return _report(ok=True, loaded=True, entry="load_wvcookie",
                        cookie_count=len(store.all_cookies()), cookie_document=spec,
                        store_snapshot=store.snapshot())
    world = coerce_world(spec if spec else None)
    return _report(ok=True, loaded=True, entry="load_wvcookie", world_id=world["id"],
                    cookie_count=len(world["store"].all_cookies()),
                    cookie_document=world["store"].snapshot(), world=world)


def build_wvcookie(*args: Any, **kwargs: Any) -> Report:
    """生命周期：装配六大修复组件的确定性系统。"""
    demo, spec = _resolve_dispatch(args, kwargs)
    if demo:
        world = make_world({"seed": BASE_SEED})
        world["bridge"].root("HomeActivity", "myapp://home")
        world["bridge"].launch_browser("https://m.example.com/", title="商城首页")
        world["tickets"].issue("TKT-WV-BUILD-0001",
                                target="native://AuthCallbackPage",
                                payload={"next": "/home"}, ttl=600)
        components = _report(
            shared_session_store="ready", ticket_idempotency="ready",
            navigation_bridge="ready", instant_expiry_clock="ready",
            credential_whitelist_cleaner="ready", popup_container_policy="ready",
            popup_host="ready", audit_log="ready")
        return _report(ok=True, built=True, entry="build_wvcookie", schema=SCHEMA_VERSION,
                        world_id=world["id"], components=components,
                        counts=_report(cookies=len(world["store"].all_cookies()),
                                        tickets=len(world["tickets"].tickets),
                                        native_frames=len(world["bridge"].stack),
                                        vault_items=len(world["vault"]),
                                        whitelist_names=len(world["whitelist"].names),
                                        trusted_domains=len(world["popup_policy"].trusted_domains)),
                        world=world)
    world = coerce_world(spec.get("world") or spec)
    return _report(ok=True, built=True, entry="build_wvcookie", world_id=world["id"],
                    components=_report(shared_session_store="ready", ticket_idempotency="ready",
                                        navigation_bridge="ready", instant_expiry_clock="ready",
                                        credential_whitelist_cleaner="ready",
                                        popup_container_policy="ready", audit_log="ready"),
                    counts=_report(cookies=len(world["store"].all_cookies()),
                                    tickets=len(world["tickets"].tickets),
                                    vault_items=len(world["vault"])),
                    world=world)


def render_wvcookie(*args: Any, **kwargs: Any) -> Report:
    """生命周期：把 canonical 流水线渲染成可见的 Cookie 行 / 导航 / 弹窗 / 清理视图。"""
    demo, spec = _resolve_dispatch(args, kwargs)
    if demo:
        world = make_world({"seed": BASE_SEED})
        run = run_script(world, canonical_script())
    else:
        world = coerce_world(spec.get("world") or spec)
        if not world.get("steps"):
            run = run_script(world, canonical_script())
        else:
            run = _report(ok=True, replayed=len(world["steps"]), steps=world["steps"])
    fr = world["fix_reports"]
    e2e = world.get("e2e") or {}

    cookie_lines: list[str] = []
    for c in world["store"].all_cookies():
        attrs = [f"{c['name']}={c['value']}", f"Domain={c['domain']}",
                 f"Path={c.get('path', '/')}"]
        if c.get("expires_at") is not None:
            attrs.append(f"Expires={http_date(c['expires_at'])}")
        if c.get("max_age") is not None:
            attrs.append(f"Max-Age={c['max_age']}")
        if c.get("secure"):
            attrs.append("Secure")
        if c.get("httponly"):
            attrs.append("HttpOnly")
        if c.get("samesite"):
            attrs.append(f"SameSite={c['samesite']}")
        cookie_lines.append("Set-Cookie: " + "; ".join(attrs))
    api_auth = world["store"].authenticate("https://api.example.com/me", now=CANONICAL_NOW)
    cookie_lines.append(f"Cookie(https://api.example.com/me): "
                        f"{api_auth['cookie_header'] or '(empty)'}")

    back_actions = e2e.get("back_actions") or fr["wvc_back_bridge"]["fixed"]["actions"]
    popup_decisions = fr["wvc_popup_policy"]["fixed"]["trace"]
    lines = list(cookie_lines)
    lines.append("NAV back sequence: " + " -> ".join(back_actions))
    for row in popup_decisions:
        lines.append(f"POPUP {row['id']} => {row['decision']} ({row['reason']})")
    lines.append(f"TICKET second tap: {fr['wvc_ticket_once']['fixed']['taps'][1]['status']}")
    lines.append(f"CLEANUP removed={fr['wvc_credential_keep']['fixed']['removed_count']} "
                 f"kept={fr['wvc_credential_keep']['fixed']['kept_count']}")

    return _report(ok=bool(run.get("ok") and e2e.get("all_stages_ok", True)),
                    rendered=True, entry="render_wvcookie", line_count=len(lines),
                    lines=lines, cookie_lines=cookie_lines,
                    cookie_header_preview=api_auth["cookie_header"],
                    api_authenticated=api_auth["authenticated"],
                    navigation_actions=list(back_actions),
                    popup_counts=fr["wvc_popup_policy"]["fixed"]["counts"],
                    ticket_second_status=fr["wvc_ticket_once"]["fixed"]["taps"][1]["status"],
                    cleanup_summary=_report(
                        removed=fr["wvc_credential_keep"]["fixed"]["removed_count"],
                        kept=fr["wvc_credential_keep"]["fixed"]["kept_count"],
                        freed_bytes=fr["wvc_credential_keep"]["fixed"]["removed_bytes"]),
                    run_ok=run["ok"], world=world)


def validate_wvcookie(*args: Any, **kwargs: Any) -> Report:
    """生命周期：校验六项不变量，并自证坏配置被拒绝。"""
    demo, spec = _resolve_dispatch(args, kwargs)
    if demo:
        world, run = run_canonical_pipeline(seed=1)
        verdict = validate_world(world)
        bad = reject_bad_configs()
        ok = bool(verdict["ok"] and bad["bad_config_rejected"] and run["ok"])
        return _report(ok=ok, valid=verdict["valid"], valid_config=verdict["valid"],
                        bad_config_rejected=bad["bad_config_rejected"],
                        bad_config_detail=bad, checks=verdict["checks"],
                        check_list=verdict["check_list"], errors=verdict["errors"],
                        pipeline_ok=run["ok"], world=world)
    world = coerce_world(spec.get("world") or spec)
    verdict = validate_world(world)
    out = _report(ok=verdict["ok"], valid=verdict["valid"], valid_config=verdict["valid"],
                   checks=verdict["checks"], check_list=verdict["check_list"],
                   errors=verdict["errors"], world=world)
    if spec.get("self_check") or kwargs.get("self_check"):
        bad = reject_bad_configs()
        out["bad_config_rejected"] = bad["bad_config_rejected"]
        out["bad_config_detail"] = bad
    return out


def metrics_wvcookie(*args: Any, **kwargs: Any) -> Report:
    """生命周期：汇总六项修复的需求达成与量化指标。"""
    demo, spec = _resolve_dispatch(args, kwargs)
    if demo:
        world, run = run_canonical_pipeline(seed=1)
        checks = pipeline_requirement_checks(world, run)
        fr = world["fix_reports"]
        metrics = {
            "event_count": len(world["events"]),
            "script_steps": run["replayed"],
            "session_fixed_native_status": fr["wvc_session_share"]["fixed"]["native_request"]["status"],
            "session_naive_native_status": fr["wvc_session_share"]["naive"]["native_request"]["status"],
            "session_store_revision": fr["wvc_session_share"]["fixed"]["store_revision_after_rotation"],
            "ticket_consume_calls": fr["wvc_ticket_once"]["fixed"]["consume_calls"],
            "ticket_effective_redemptions": fr["wvc_ticket_once"]["fixed"]["effective_redemptions"],
            "ticket_idempotent_replays": fr["wvc_ticket_once"]["fixed"]["idempotent_replays"],
            "ticket_white_screens_fixed": fr["wvc_ticket_once"]["fixed"]["white_screen_count"],
            "ticket_white_screens_naive": fr["wvc_ticket_once"]["naive"]["white_screen_count"],
            "back_fixed_exit_press": fr["wvc_back_bridge"]["fixed"]["exit_press"],
            "back_naive_exit_press": fr["wvc_back_bridge"]["naive"]["exit_press"],
            "back_web_steps_preserved": fr["wvc_back_bridge"]["fixed"]["web_back_count"],
            "expiry_naive_premature_seconds": fr["wvc_expiry_instant"]["naive"]["premature_seconds"],
            "expiry_fixed_expired_at_check": fr["wvc_expiry_instant"]["fixed"]["expired_at_check"],
            "cleanup_removed_count": fr["wvc_credential_keep"]["fixed"]["removed_count"],
            "cleanup_protected_credentials": fr["wvc_credential_keep"]["fixed"]["protected_credential_count"],
            "cleanup_freed_bytes": fr["wvc_credential_keep"]["fixed"]["removed_bytes"],
            "cleanup_login_survived": fr["wvc_credential_keep"]["fixed"]["login_survived"],
            "popup_counts": fr["wvc_popup_policy"]["fixed"]["counts"],
            "popup_oauth_propagated": fr["wvc_popup_policy"]["fixed"]["oauth_session_propagated"],
        }
        return _report(ok=all(checks.values()), all_requirements_met=all(checks.values()),
                        checks=checks, metrics=metrics, event_count=len(world["events"]),
                        script_ok=run["ok"], world=world)
    world = coerce_world(spec.get("world") or spec)
    verdict = validate_world(world)
    return _report(ok=verdict["valid"], all_requirements_met=verdict["valid"],
                    checks=verdict["checks"],
                    metrics={"event_count": len(world["events"]),
                             "cookie_count": len(world["store"].all_cookies())},
                    world=world)


def audit_wvcookie(*args: Any, **kwargs: Any) -> Report:
    """生命周期：追加式审计日志，按六阶段统计覆盖与序号单调性。"""
    demo, spec = _resolve_dispatch(args, kwargs)
    if demo:
        world, run = run_canonical_pipeline(seed=1)
        by_type: dict[str, int] = defaultdict(int)
        for e in world["events"]:
            by_type[e["type"]] += 1
        stage_families = {
            "session_share": ("SESSION_SHARED_SYNC", "STORE_LOADED", "WORLD_CREATE"),
            "ticket_once": ("TICKET_IDEMPOTENT_CONSUME",),
            "back_bridge": ("BACK_BRIDGE_DISPATCH",),
            "expiry_instant": ("EXPIRY_INSTANT_COMPARED",),
            "credential_keep": ("CREDENTIAL_WHITELIST_CLEAN",),
            "popup_policy": ("POPUP_POLICY_DECISION",),
            "end_to_end": ("E2E_FLOW_COMPLETE",),
        }
        coverage = {stage: any(by_type.get(t, 0) > 0 for t in types)
                    for stage, types in stage_families.items()}
        seqs = [e["seq"] for e in world["events"]]
        monotonic = seqs == sorted(seqs) and len(seqs) == len(set(seqs))
        return _report(ok=run["ok"] and all(coverage.values()) and monotonic,
                        all_stages_ran=all(coverage.values()), stage_coverage=coverage,
                        event_count=len(world["events"]), seq_monotonic=monotonic,
                        by_type=dict(by_type), events=list(world["events"]),
                        script_steps=run["steps"], world=world)
    world = coerce_world(spec.get("world") or spec)
    by_type = defaultdict(int)
    for e in world["events"]:
        by_type[e["type"]] += 1
    return _report(ok=True, all_stages_ran=bool(world["events"]),
                    event_count=len(world["events"]), by_type=dict(by_type),
                    events=list(world["events"]), world=world)


def fallback_wvcookie(*args: Any, **kwargs: Any) -> Report:
    """生命周期：六类异常/降级矩阵，全部安全恢复且错误结构化。

    ``fallback_wvcookie(1)`` 跑完整矩阵；``fallback_wvcookie("TICKET_UNKNOWN")``
    或 ``fallback_wvcookie(scenario=...)`` 跑单个场景；未知场景抛
    :class:`WVCookieConfigError`。
    """
    demo, spec = _resolve_dispatch(args, kwargs)
    scenario = kwargs.get("scenario") or spec.get("scenario")
    if args and isinstance(args[0], str) and args[0] != "1":
        scenario = args[0]
    if not scenario:
        return run_all_fallback()
    detail = _fallback_by_name(str(scenario))
    return _report(ok=True, **detail)


def determinism_wvcookie(*args: Any, **kwargs: Any) -> Report:
    """生命周期：同一 canonical 流水线在两个独立世界各跑一遍，快照必须一致；
    六个核心仿真重复运行的稳定 JSON 也必须逐字节一致。"""
    seed = int(kwargs.get("seed", 1))
    if args and isinstance(args[0], int) and not isinstance(args[0], bool) and args[0] != 1:
        seed = int(args[0])
    w_a, run_a = run_canonical_pipeline(seed=seed, world_id=8101)
    w_b, run_b = run_canonical_pipeline(seed=seed, world_id=8101)
    diff = diff_snapshots(snapshot_world(w_a), snapshot_world(w_b))
    sim_fns = (simulate_session_share, simulate_ticket_once, simulate_back_bridge,
               simulate_expiry_instant, simulate_credential_keep, simulate_popup_policy)
    sim_equal = all(stable_json(fn()) == stable_json(fn()) for fn in sim_fns)
    deterministic = not diff and sim_equal
    return _report(ok=deterministic and run_a["ok"] and run_b["ok"],
                    deterministic=deterministic, diff=diff, seed=seed,
                    sim_rerun_identical=sim_equal,
                    event_count_a=len(w_a["events"]), event_count_b=len(w_b["events"]))


def replay_wvcookie(*args: Any, **kwargs: Any) -> Report:
    """生命周期：重放操作脚本；``replay_wvcookie(1)`` 重放内置 canonical 脚本，
    并与 canonical 流水线快照比对。也接受脚本 list / ``{"script": [...]}`` / 世界。"""
    demo, spec = _resolve_dispatch(args, kwargs)
    script = kwargs.get("script") or spec.get("script")
    world = kwargs.get("world") or spec.get("world")
    if demo:
        script = canonical_script()
        world = make_world({"seed": BASE_SEED, "world_id": 902})
    elif args:
        first = args[0]
        if isinstance(first, list):
            script = first
            if len(args) > 1 and _is_world_dict(args[1]):
                world = args[1]
        elif isinstance(first, dict) and isinstance(first.get("script"), list):
            script = first["script"]
            world = first.get("world")
        elif _is_world_dict(first):
            world = first
            if len(args) > 1 and isinstance(args[1], list):
                script = args[1]
    if script is None:
        script = canonical_script()
    if world is None:
        world = make_world({"seed": BASE_SEED, "world_id": 902})
    elif not _is_world_dict(world):
        world = coerce_world(world)
    run = run_script(world, list(script))
    verdict = validate_world(world)
    matches = None
    if script == canonical_script():
        canonical_world, _ = run_canonical_pipeline(seed=0, world_id=902)
        matches = stable_json(snapshot_world(world)) == stable_json(
            snapshot_world(canonical_world))
    return _report(ok=bool(run["ok"] and verdict["ok"]), replayed=len(script),
                    steps=run["steps"], run_ok=run["ok"],
                    validation_ok=verdict["ok"], validation=verdict,
                    replay_matches=matches, final_snapshot=snapshot_world(world),
                    world=world)


if __name__ == "__main__":  # pragma: no cover
    _ENTRIES = [
        wvc_session_share, wvc_ticket_once, wvc_back_bridge, wvc_expiry_instant,
        wvc_credential_keep, wvc_popup_policy, load_wvcookie, build_wvcookie,
        render_wvcookie, validate_wvcookie, metrics_wvcookie, audit_wvcookie,
        fallback_wvcookie, determinism_wvcookie, replay_wvcookie,
    ]
    for fn in _ENTRIES:
        r = fn(1)
        print(f"{fn.__name__}: ok={r.get('ok')} type={type(r).__name__}")


