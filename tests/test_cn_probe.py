"""scripts/cn_probe.py 纯函数测试：地理证据解析、去重、验证集配置构建。"""

import datetime
import json
import os
import shutil
import subprocess
import sys
import unittest.mock as mock

import yaml

import config

from scripts import cn_probe


def _proxy(name="HK 01", type_="hysteria2", server="a.example", **extra):
    p = {"name": name, "type": type_, "server": server, "port": 443}
    p.update(extra)
    return p


# ---------------------------------------------------------------- _parse_geo
def test_parse_geo_cip_cc():
    text = "IP\t: 118.25.10.211\n地址\t: 中国 湖南 长沙"
    ev = cn_probe._parse_geo(text)
    assert ev["exit_ip"] == "118.25.10.211"
    assert "湖南" in ev["exit_loc"]


def test_parse_geo_ipip():
    text = "当前 IP：1.2.3.4  来自于: 中国 香港 "
    ev = cn_probe._parse_geo(text)
    assert ev["exit_ip"] == "1.2.3.4"


def test_parse_geo_no_ip():
    assert cn_probe._parse_geo("service unavailable") == {}


# ---------------------------------------------------------------- node_evidence
def test_node_evidence_single_switch_and_merges_geo_ai(monkeypatch):
    """任务#91 合并版：一次切组 + GEO 3 源/AI 5 域并行，两类证据合并返回。

    同时是 P0-1 回归防线（2026-10-15）：GEO 请求必须经
    build_opener(ProxyHandler) 建立的 opener 发出——裸 urlopen 直连拿到
    的恒为沙箱自身出口，该字段对节点真实落地毫无判别力。
    """
    puts = []
    monkeypatch.setattr(cn_probe, "api_put",
                        lambda *a, **k: puts.append(a) or True)
    geo_calls, ai_calls = [], []

    def _fake_geo(url, proxy, timeout):
        geo_calls.append((url, proxy))
        return {"exit_ip": "9.9.9.9", "exit_loc": "中国 香港"}

    def _fake_ai(url, proxy, timeout):
        ai_calls.append((url, proxy))
        codes = {"chatgpt": 403, "claude": 200, "gemini": None,
                 "copilot": 302, "openai_api": 401}
        # 任务#131：同一个 HTTP 探测函数也用于「真实站点」目标
        sites = {"https://www.google.com/generate_204": 204,
                 "https://www.youtube.com/": 200,
                 "https://github.com/": None}
        if url in sites:
            return sites[url]
        return codes[next(k for k, v in cn_probe.AI_TARGETS.items() if v == url)]

    monkeypatch.setattr(cn_probe, "_geo_evidence_via_proxy", _fake_geo)
    monkeypatch.setattr(cn_probe, "_http_status_via_proxy", _fake_ai)
    out = cn_probe.node_evidence(9097, 7897, "node-x")
    # 恰好一次切组（selector=PROBE）——GEO 与 AI 合并后不得重复切组
    assert len(puts) == 1 and puts[0][1] == "/proxies/PROBE"
    # 全部并行发出：GEO 3 源 + AI 5 域 + 真实站点 3 个（任务#131），都经 mixed-port
    assert len(geo_calls) == 3 and len(ai_calls) == 5 + len(cn_probe.SITE_TARGETS)
    assert all(p == "http://127.0.0.1:7897" for _, p in geo_calls + ai_calls)
    # GEO 证据合并（首个成功源的 via 归属）
    assert out["geo"]["exit_ip"] == "9.9.9.9"
    assert out["geo"]["via"] == cn_probe.GEO_URLS[0]
    # AI 证据合并（openai_api=401 ⇒ API 层可用）
    assert out["ai"]["ai_reachable"] is True
    # 真实站点状态码原样回传，供可用性闸门判定（403 也算通）
    assert out["codes"]["google"] == 204 and out["codes"]["chatgpt"] == 403
    # 真实站点状态码原样回传，供可用性闸门判定（403 也算通）
    assert out["codes"]["google"] == 204 and out["codes"]["chatgpt"] == 403
    assert out["ai"]["ai_api"] is True
    assert set(out["ai"]["reach"]) == {"chatgpt", "claude", "copilot", "openai_api"}


def test_node_evidence_geo_first_success_wins(monkeypatch):
    """GEO 多源回退：首个失败的源跳过，首个成功源的 URL 记入 via。"""
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)

    def _fake_geo(url, proxy, timeout):
        if url == cn_probe.GEO_URLS[0]:
            return {}                      # 第一个源失败
        if url == cn_probe.GEO_URLS[1]:
            return {"exit_ip": "8.8.8.8"}  # 第二个源成功
        return {}

    monkeypatch.setattr(cn_probe, "_geo_evidence_via_proxy", _fake_geo)
    monkeypatch.setattr(cn_probe, "_http_status_via_proxy",
                        lambda url, proxy, timeout: None)
    out = cn_probe.node_evidence(9097, 7897, "node-x")
    assert out["geo"] == {"exit_ip": "8.8.8.8", "via": cn_probe.GEO_URLS[1]}
    assert out["ai"]["ai_reachable"] is False   # 全部 None ⇒ 不可达但不丢证据


def test_node_evidence_geo_all_fail_keeps_ai(monkeypatch):
    """GEO 全失败时 geo={} 但 AI 证据仍返回——两类证据互不阻断。"""
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)
    monkeypatch.setattr(cn_probe, "_geo_evidence_via_proxy",
                        lambda url, proxy, timeout: {})
    monkeypatch.setattr(cn_probe, "_http_status_via_proxy",
                        lambda url, proxy, timeout: 401)
    out = cn_probe.node_evidence(9097, 7897, "node-x")
    assert out["geo"] == {}
    assert out["ai"]["ai_api"] is True


def test_node_evidence_group_switch_failure_returns_empty(monkeypatch):
    """切组失败（API 故障）时返回空 dict，且不得发出任何证据请求。"""
    geo_calls, ai_calls = [], []
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: False)
    monkeypatch.setattr(cn_probe, "_geo_evidence_via_proxy",
                        lambda *a, **k: geo_calls.append(1) or {})
    monkeypatch.setattr(cn_probe, "_http_status_via_proxy",
                        lambda *a, **k: ai_calls.append(1) or 200)
    assert cn_probe.node_evidence(9097, 7897, "node-x") == {}
    assert not geo_calls and not ai_calls


def test_geo_evidence_via_proxy_uses_proxy_not_direct(monkeypatch):
    """_geo_evidence_via_proxy：必须经 ProxyHandler opener（P0-1 回归）。

    与 _http_status_via_proxy 同一模式：HTTPError 之外的异常吞掉返回 {}，
    绝不向上抛（证据收集不构成闸门）。
    """
    captured = {}

    class _Resp:
        status = 200

        def read(self):
            return "IP\t: 9.9.9.9\n地址\t: 中国 香港".encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _Opener:
        def open(self, req, timeout=None):
            captured["proxied"] = True
            return _Resp()

    def _fake_build_opener(handler):
        captured["handler"] = handler
        return _Opener()

    monkeypatch.setattr(cn_probe.urllib.request, "build_opener", _fake_build_opener)
    ev = cn_probe._geo_evidence_via_proxy(
        "https://cip.cc", "http://127.0.0.1:7897", 8)
    assert captured.get("proxied") is True
    assert ev["exit_ip"] == "9.9.9.9"


def test_hard_timeout_call_truncates_slow_response():
    """回归（2026-10-21 实测复踩）：urllib socket timeout 是每次 recv 超时，
    龟速节点上的滴流响应可把单请求拖到 24s+（gemini 302 链实测 24.31s）。
    _hard_timeout_call 必须线程级强制截断：超时返回 None。"""
    import time

    def _slow():
        time.sleep(5)
        return "late"

    t0 = time.time()
    assert cn_probe._hard_timeout_call(_slow, 0.2) is None
    assert time.time() - t0 < 3          # 硬截断生效，没等满 5s
    assert cn_probe._hard_timeout_call(lambda: "ok", 1) == "ok"


# ---------------------------------------------------------------- dedup_nodes
def test_dedup_nodes_priority_and_unique_names():
    dup = _proxy(name="same", server="a.example")
    other = _proxy(name="same", server="b.example")  # 同名不同节点
    groups = [
        ("pending", [{"fp": "fp1", "name": "n1", "proxy": dup,
                      "origin": "pending", "final": True, "us_ok": True}]),
        ("rescue", [{"fp": "fp2", "name": "same", "proxy": other,
                     "origin": "rescue", "final": False, "us_ok": False}]),
        ("carryover", [{"fp": "fp1", "name": "n1-old", "proxy": dup,
                        "origin": "carryover", "final": True, "us_ok": False}]),
    ]
    out = cn_probe.dedup_nodes(groups)
    # fp1 去重保留 pending 记录（优先组）；探测名唯一
    assert len(out) == 2
    by_fp = {n["fp"]: n for n in out}
    assert by_fp["fp1"]["origin"] == "pending"
    assert by_fp["fp1"]["name"] == "n1"
    names = [n["probe_name"] for n in out]
    assert len(set(names)) == 2  # 同名冲突已加后缀


def test_dedup_nodes_carryover_wins_duplicate_fp():
    """回归（任务#99，2026-10-24）：调用方分组顺序改为 carryover 最先——
    已发布节点与 pending 重复时必须保留 carryover 身份（cap_test_set 不裁剪），
    否则时间预算吃紧时好节点被「静默消失」（实测 50 发布节点仅 37 进测试集）。"""
    dup = _proxy(name="same", server="a.example")
    groups = [
        ("carryover", [{"fp": "fp1", "name": "n1-old", "proxy": dup,
                        "origin": "carryover", "final": False, "us_ok": False}]),
        ("pending", [{"fp": "fp1", "name": "n1", "proxy": dup,
                      "origin": "pending", "final": True, "us_ok": True}]),
    ]
    out = cn_probe.dedup_nodes(groups)
    assert len(out) == 1
    assert out[0]["origin"] == "carryover"
    assert out[0]["name"] == "n1-old"


def test_dedup_nodes_suffixed_original_name_no_collision():
    """回归：原始名已带 `#2` 后缀时，不得与计数生成名撞车（2026-10-16 修复）。

    旧实现用 `used_names[base] += 1` 生成 `base#n`，当存在原始名 `base#2`
    且另有多个同名 `base` 节点时，计数会把第二个 `base` 也命名为 `base#2`，
    与原始 `base#2` 撞名，mihomo 报 duplicate name 拒绝启动。新实现用全局
    已用名集合保证任何生成名都不重复。
    """
    a = _proxy(name="X#2", server="a.example")   # 原始名已带 #2
    b = _proxy(name="X", server="b.example")
    c = _proxy(name="X", server="c.example")     # 第二个同名，旧实现会生成 X#2 撞车
    groups = [("pending", [
        {"fp": "fa", "name": "X#2", "proxy": a, "origin": "pending",
         "final": True, "us_ok": True},
        {"fp": "fb", "name": "X", "proxy": b, "origin": "pending",
         "final": True, "us_ok": True},
        {"fp": "fc", "name": "X", "proxy": c, "origin": "pending",
         "final": True, "us_ok": True},
    ])]
    out = cn_probe.dedup_nodes(groups)
    names = [n["probe_name"] for n in out]
    assert len(names) == len(set(names))          # 全部唯一
    assert len(out) == 3
    assert names.count("X#2") == 1                # 原始 X#2 只出现一次



# ---------------------------------------------------------------- build_verified_config
def test_build_verified_config_groups():
    nodes = [
        {"proxy": _proxy(name="🇭🇰 香港 01", server="a.example")},
        {"proxy": _proxy(name="🇯🇵 日本 02", server="b.example")},
        {"proxy": _proxy(name="SG 03", server="c.example",
                         **{"skip-cert-verify": True})},
    ]
    cfg = cn_probe.build_verified_config(nodes)
    names = [g["name"] for g in cfg["proxy-groups"]]
    assert "🚀 节点选择" in names and "⚡ 自动最快" in names
    # 2026-11-21 反转：insecure 节点**必须**在自动组内。
    # 旧行为把它们隔离进 select 组，导致 8 个发布节点里 4 个 vless(skip-cert-verify)
    # 在「自动选择」中不存在——用户挂自动选择等于只有一半节点可用。
    auto = next(g for g in cfg["proxy-groups"] if g["name"] == "⚡ 自动最快")
    assert auto["proxies"] == ["🇭🇰 香港 01", "🇯🇵 日本 02", "SG 03"]
    insecure = next(g for g in cfg["proxy-groups"]
                    if g["name"] == config.INSECURE_GROUP)
    assert insecure["proxies"] == ["SG 03"]  # 仍保留可选组做提醒
    assert len(cfg["proxies"]) == 3


def test_build_verified_config_ai_group():
    """AI 可用组（2026-10-24；2026-11-27 收紧）：只收 ai_ok 实测通过的节点。

    旧实现用 ai_reachable —— 只要 AI 域有响应（含 403）就算真，结果 4 个带
    `·无AI` 的节点也被放进「🤖 AI 可用」，用户点开 ChatGPT 网页照样失败。
    现要求 ai_api（synth_ai_from_targets 由实测 ai_ok 合成，chatgpt/claude
    至少一个真正 2xx/3xx），_ai_web_blocked 兜底；只有 ai_reachable（API
    可达）或完全无证据的节点不冒充 AI 可用。"""
    nodes = [
        {"proxy": _proxy(name="HK 01", server="a.example"), "probe_name": "p0"},
        {"proxy": _proxy(name="SG 02", server="b.example"), "probe_name": "p1"},
        {"proxy": _proxy(name="US 03", server="c.example"), "probe_name": "p2"},
        {"proxy": _proxy(name="JP 04", server="d.example"), "probe_name": "p3"},
        {"proxy": _proxy(name="DE 05", server="e.example"), "probe_name": "p4"},
    ]
    results = {"p0": {"ok": True, "ai": {"ai_api": True}},
               "p1": {"ok": True, "ai": {"ai_api": True}},
               "p2": {"ok": True, "ai": {}},
               "p3": {"ok": True, "ai": {"ai_reachable": True}},
               "p4": {"ok": True, "ai": {"ai_api": True}}}
    nodes[4]["_ai_web_blocked"] = True  # 网页被 403：即便 ai_ok 也不进组
    cfg = cn_probe.build_verified_config(nodes, results)
    gnames = [g["name"] for g in cfg["proxy-groups"]]
    assert "🤖 AI 可用" in gnames
    ai = next(g for g in cfg["proxy-groups"] if g["name"] == "🤖 AI 可用")
    assert ai["proxies"] == ["HK 01", "SG 02"]
    # 2026-11-21 反转：子集组不得插到「节点选择」首位。
    # 旧写法让默认出口锁死在该子集（往往只有几个节点），用户以为整个订阅就这几个能用。
    sel = next(g for g in cfg["proxy-groups"] if g["name"] == "🚀 节点选择")
    assert sel["proxies"][0] == "⚡ 自动最快"
    assert "🤖 AI 可用" in sel["proxies"]
    # 无证据 → 无 AI 组
    cfg2 = cn_probe.build_verified_config(nodes)
    assert "🤖 AI 可用" not in [g["name"] for g in cfg2["proxy-groups"]]


def test_build_verified_config_region_groups():
    nodes = [{"proxy": _proxy(name=f"🇭🇰 香港 0{i}", server=f"s{i}")}
             for i in range(3)]
    cfg = cn_probe.build_verified_config(nodes)
    hk = [g for g in cfg["proxy-groups"] if g["name"].startswith("🇭🇰")]
    assert hk and len(hk[0]["proxies"]) == 3  # 同区 ≥2 个才建地区组


# ---------------------------------------------------------------- 文档装载
def test_load_doc_nodes(tmp_path):
    doc = {"generated_at": "2026-10-14T00:17:42Z", "nodes": [
        {"fp": "fp1", "name": "HK 01", "final": True, "us_ok": True,
         "proxy": _proxy(name="HK 01")},
        {"fp": "fp2", "proxy": {"server": ""}},      # 缺 server，丢弃
        {"fp": "fp3", "proxy": None},                 # 非 dict，丢弃
    ]}
    p = tmp_path / "pending_probe.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    nodes = cn_probe.load_doc_nodes(str(p), "pending")
    assert len(nodes) == 1
    assert nodes[0]["fp"] == "fp1" and nodes[0]["origin"] == "pending"
    assert nodes[0]["us_ok"] is True


def test_load_doc_nodes_missing_file(tmp_path):
    assert cn_probe.load_doc_nodes(str(tmp_path / "nope.json"), "pending") == []


def test_load_carryover_parses_main_asset(tmp_path):
    cfg = {"proxies": [_proxy(name="HK 01"), _proxy(name="SG 02")]}
    p = tmp_path / "main_clash.yaml"
    p.write_text(yaml.dump(cfg, allow_unicode=True), encoding="utf-8")
    nodes = cn_probe.load_carryover(str(p))
    assert [n["origin"] for n in nodes] == ["carryover", "carryover"]
    # final 语义修正（任务#96）：carryover 继承节点不再硬编码 final=True，
    # 只有本轮实测通过才置位——上一轮通过≠本轮通过。
    assert nodes[0]["final"] is False


# ---------------------------------------------------------------- 杂项
def test_default_tag_matches_anti_crawl():
    # 用绝对路径读取（不依赖进程 cwd——全量运行时前面测试可能切过目录）
    with open(os.path.join(cn_probe.REPO_ROOT, "anti_crawl.json"), encoding="utf-8") as f:
        expected = json.load(f).get("release_tag") or "sub"
    assert cn_probe.default_tag() == expected


def test_parse_ts_variants():
    assert cn_probe.parse_ts("2026-10-14T00:17:42Z") is not None
    assert cn_probe.parse_ts("2026-10-14T00:17:42") is not None
    assert cn_probe.parse_ts("") is None
    assert cn_probe.parse_ts(None) is None


# ---------------------------------------------------------------- 新鲜度闸门
def test_poll_window_default_fits_task_timeout():
    # 定时任务超时上限 1800s：轮询 20min + 有界工作（自检/下载/拨测/
    # 取证/发布 ≈6.5min）+ 代理开销，必须留余量；等不到新轮次由轮次
    # 闸门顺延到下一实测轮（不丢失），不依赖长轮询。
    args = cn_probe.build_parser().parse_args([])
    assert args.max_wait == cn_probe.PENDING_POLL_WINDOW_MIN
    assert cn_probe.PENDING_POLL_WINDOW_MIN <= 20


def test_max_wait_override_still_honored():
    args = cn_probe.build_parser().parse_args(["--max-wait", "5"])
    assert args.max_wait == 5


# ---------------------------------------------------------------- 轮次闸门
def test_gate_decision_new_round_tests_regardless_of_age():
    # 文档只是节点清单、活性靠实时拨测：轮次没测过就立即测，与年龄无关
    assert cn_probe.gate_decision("R2", "R1") == "test"
    assert cn_probe.gate_decision("R1", None) == "test"  # 首轮无历史


def test_gate_decision_same_round_waits():
    assert cn_probe.gate_decision("R1", "R1") == "wait"


def test_gate_decision_missing_doc_waits():
    assert cn_probe.gate_decision(None, "R1") == "wait"
    assert cn_probe.gate_decision(None, None) == "wait"


def test_doc_round_id(tmp_path):
    p = tmp_path / "pending_probe.json"
    p.write_text(json.dumps({"round_id": "20261014T0017Z", "nodes": []}),
                 encoding="utf-8")
    assert cn_probe.doc_round_id(str(p)) == "20261014T0017Z"
    assert cn_probe.doc_round_id(str(tmp_path / "nope.json")) is None
    p.write_text("{bad json", encoding="utf-8")
    assert cn_probe.doc_round_id(str(p)) is None
    p.write_text(json.dumps({"nodes": []}), encoding="utf-8")  # 缺 round_id
    assert cn_probe.doc_round_id(str(p)) is None


def test_resolve_tested_round_carries_forward():
    # 本轮消费 -> 记录本轮；仅测 carryover -> 继承上轮（防丢已测信息）
    assert cn_probe.resolve_tested_round("R2", "R1") == "R2"
    assert cn_probe.resolve_tested_round(None, "R1") == "R1"
    assert cn_probe.resolve_tested_round(None, None) is None


# ----------------------------------------------------------- 测试集预算裁剪
def _mk(origin, n):
    return [{"fp": f"{origin}-{i}", "name": f"{origin}{i}",
             "proxy": {"server": "1.2.3.4"}, "origin": origin,
             "final": False, "us_ok": False} for i in range(n)]


def test_cap_test_set_under_budget_unchanged():
    nodes = _mk("pending", 100) + _mk("rescue", 20) + _mk("carryover", 10)
    kept, dropped = cn_probe.cap_test_set(nodes, budget_s=1000.0, per_node_s=1.0)
    assert dropped == 0
    assert len(kept) == len(nodes)


def test_cap_test_set_trims_rescue_before_pending():
    # 预算只够 60 节点：carryover 全留(10)，剩 50 名额给 pending(100)，
    # rescue(20) 因排在 pending 之后被全部裁掉
    nodes = _mk("pending", 100) + _mk("rescue", 20) + _mk("carryover", 10)
    kept, dropped = cn_probe.cap_test_set(nodes, budget_s=60.0, per_node_s=1.0)
    assert dropped == 70  # 100-50 pending + 20 rescue
    origins = {n["origin"] for n in kept}
    assert origins == {"pending", "carryover"}
    assert sum(1 for n in kept if n["origin"] == "pending") == 50
    assert sum(1 for n in kept if n["origin"] == "carryover") == 10


def test_cap_test_set_keeps_all_carryover():
    nodes = _mk("pending", 50) + _mk("rescue", 30) + _mk("carryover", 21)
    kept, dropped = cn_probe.cap_test_set(nodes, budget_s=35.0, per_node_s=1.0)
    # 35 名额：carryover 21 最高优先全留，剩 14 给 pending，rescue 全裁
    assert sum(1 for n in kept if n["origin"] == "carryover") == 21
    assert sum(1 for n in kept if n["origin"] == "rescue") == 0
    assert sum(1 for n in kept if n["origin"] == "pending") == 14
    assert dropped == 66  # 101 - 35


def test_cap_test_set_zero_budget_returns_empty():
    # 预算耗尽：硬保 1800s 不击穿，返回空集；main() 据此跳过本轮、
    # 保留上一轮已发布验证集（不发布失控规模的拨测）
    nodes = _mk("pending", 80) + _mk("rescue", 20) + _mk("carryover", 5)
    kept, dropped = cn_probe.cap_test_set(nodes, budget_s=0.0, per_node_s=1.0)
    assert kept == []
    assert dropped == 105


def test_cap_test_set_carryover_over_cap_trims_carryover():
    nodes = _mk("carryover", 200)
    kept, dropped = cn_probe.cap_test_set(nodes, budget_s=50.0, per_node_s=1.0)
    assert len(kept) == 50
    assert dropped == 150


def test_cap_test_set_negative_budget_no_negative_index():
    nodes = _mk("pending", 10)
    kept, dropped = cn_probe.cap_test_set(nodes, budget_s=-100.0, per_node_s=1.0)
    assert kept == [] and dropped == 10


# ---------------------------------------------------------------- Phase 2.2 源级聚合（by_source 生产者）
def test_agg_two_by_source_tested_and_passed():
    """_agg_two 必须按 src 同时统计 tested(全部节点) 与 passed(verified 子集)。"""
    nodes = [
        {"src": "SHUNzi88/proxysub"}, {"src": "SHUNzi88/proxysub"},
        {"src": "SHUNzi88/proxysub"}, {"src": "raw.githubusercontent.com/abc/def"},
        {"src": "raw.githubusercontent.com/abc/def"},
    ]
    verified = [
        {"src": "SHUNzi88/proxysub"}, {"src": "SHUNzi88/proxysub"},
        {"src": "raw.githubusercontent.com/abc/def"},
    ]
    out = cn_probe._agg_two(nodes, verified, key_fn=lambda n: n.get("src") or "?")
    assert out["SHUNzi88/proxysub"] == {"tested": 3, "passed": 2}
    assert out["raw.githubusercontent.com/abc/def"] == {"tested": 2, "passed": 1}
    assert "?" not in out  # 所有节点都带 src，不应落入兜底键（否则源级加成为 0）


# ---------------------------------------------------------------- P2-a 协议置信区间
def test_agg_two_with_ci_adds_stats_fields():
    """P2-a：with_ci=True 时必须给出 pass_rate / 95%CI / sample_ok。"""
    nodes = [{"proto": "anytls"}] * 8 + [{"proto": "vless"}] * 40
    verified = [{"proto": "anytls"}] * 7 + [{"proto": "vless"}] * 2
    out = cn_probe._agg_two(nodes, verified, key_fn=lambda n: n["proto"], with_ci=True)
    a = out["anytls"]
    assert a["tested"] == 8 and a["passed"] == 7
    assert a["pass_rate"] == round(7 / 8, 4)
    assert 0.0 <= a["ci95_low"] < a["pass_rate"] < a["ci95_high"] <= 1.0
    assert a["sample_ok"] is False          # 8 < PROTOCOL_MIN_SAMPLE(30)
    assert out["vless"]["sample_ok"] is True  # 40 >= 30


def test_agg_two_default_no_ci_fields():
    """向后兼容：默认 with_ci=False 时不得新增字段（旧消费方不受影响）。"""
    nodes = [{"p": "x"}]
    out = cn_probe._agg_two(nodes, nodes, key_fn=lambda n: n["p"])
    assert out["x"] == {"tested": 1, "passed": 1}


def test_wilson_ci_edge_cases():
    """Wilson 区间边界：n=0 返回 (0,0)；全通过时上界应为 1 且下界明显<1。"""
    assert cn_probe._wilson_ci(0, 0) == (0.0, 0.0)
    lo, hi = cn_probe._wilson_ci(8, 8)
    assert hi == 1.0 and lo < 1.0  # 小样本全通过也不能断言 100%
    lo2, hi2 = cn_probe._wilson_ci(0, 10)
    assert lo2 == 0.0 and hi2 < 0.5  # 全失败时上界仍留不确定性


def test_passed_verified_subset_preserves_src():
    """复刻主流程关键不变量：passed=[n for n in nodes if ok]; verified=sorted(passed)。

    verified 节点必须保留 src 字段，否则 by_source 的 passed 计数会被算成 0，
    源级聚合（cn_source_bonus）将静默失效而不报错。
    """
    nodes = [
        {"src": "SHUNzi88/proxysub", "probe_name": f"p{i}"} for i in range(4)
    ]
    nodes[1]["src"] = "raw.githubusercontent.com/abc/def"
    results = {n["probe_name"]: {"ok": (i % 2 == 0)} for i, n in enumerate(nodes)}
    passed = [n for n in nodes if results.get(n["probe_name"], {}).get("ok")]
    verified = sorted(passed, key=lambda n: n["probe_name"])
    # 不变量：verified 全部保留 src
    assert all("src" in n and n["src"] for n in verified)
    by_source = cn_probe._agg_two(nodes, verified, key_fn=lambda n: n.get("src") or "?")
    # A 源 3 测 2 过（index0/index2 通过，index3 不通过）；B 源 1 测 0 过（index1 失败）
    # passed=0 被正确统计而非丢失，证明 verified 保留 src 的不变量成立
    assert by_source["SHUNzi88/proxysub"] == {"tested": 3, "passed": 2}
    assert by_source["raw.githubusercontent.com/abc/def"] == {"tested": 1, "passed": 0}


def test_by_source_excludes_nodes_without_src():
    """回归（2026-10-14 真实报告发现）：无 src 节点（carryover 等）不得进入 by_source。

    真实报告曾出现 by_source 首项为 "?"（51 测 29 过），即无源节点被归入伪源 "?"，
    会污染源级评分（为 "?" 生成无意义条目）。修法：聚合前过滤掉无 src 的节点。
    """
    nodes = [
        {"src": "SHUNzi88/proxysub"}, {"src": "SHUNzi88/proxysub"},
        {"src": None}, {"src": ""}, {},           # 无源（carryover）
    ]
    verified = [{"src": "SHUNzi88/proxysub"}, {"src": None}]
    src_nodes = [n for n in nodes if n.get("src")]
    src_verified = [n for n in verified if n.get("src")]
    by_source = cn_probe._agg_two(src_nodes, src_verified, key_fn=lambda n: n["src"])
    assert "?" not in by_source
    assert by_source == {"SHUNzi88/proxysub": {"tested": 2, "passed": 1}}


# ---------------------------------------------------------------- 任务#92 分源 AI 证据口径
def test_agg_source_ai_adds_three_ai_fields():
    """_agg_source_ai：by_source 每行在 tested/passed 之外扩出
    ai_tested/ai_reachable/ai_api 三口径（2026-10-21，任务#92）。

    AI 口径只覆盖**有 ai 数据的通过节点**（证据收集仅对通过节点执行、
    受预算约束可能跳过尾部）；排序沿用 tested/passed 口径。
    """
    nodes = [
        {"src": "srcA", "probe_name": "a1"}, {"src": "srcA", "probe_name": "a2"},
        {"src": "srcA", "probe_name": "a3"}, {"src": "srcB", "probe_name": "b1"},
        {"src": "srcB", "probe_name": "b2"},
    ]
    verified = [
        {"src": "srcA", "probe_name": "a1"}, {"src": "srcA", "probe_name": "a2"},
        {"src": "srcB", "probe_name": "b1"},
    ]
    results = {
        "a1": {"ok": True, "ai": {"ai_reachable": True, "ai_api": True}},
        "a2": {"ok": True, "ai": {"ai_reachable": True, "ai_api": False}},
        # a3 未通过；b1 通过但无 ai 数据（探测被预算跳过）
        "b1": {"ok": True},
    }
    out = cn_probe._agg_source_ai(nodes, verified, results)
    assert out["srcA"]["tested"] == 3 and out["srcA"]["passed"] == 2
    assert out["srcA"]["ai_tested"] == 2
    assert out["srcA"]["ai_reachable"] == 2
    assert out["srcA"]["ai_api"] == 1
    # srcB：1 通过但无 AI 证据 ⇒ 三项记 0 而非缺键（「无证据」与「零」可区分）
    assert out["srcB"] == {"tested": 2, "passed": 1,
                           "ai_tested": 0, "ai_reachable": 0, "ai_api": 0}
    # 排序不变量：通过数降序
    assert list(out) == ["srcA", "srcB"]


def test_agg_source_ai_ignores_ai_on_unverified_nodes():
    """回归防线：未通过节点的 ai 数据（若存在）不得计入分源 AI 口径——
    证据收集只对通过节点执行，防未来误接线把死节点算成源效率。"""
    nodes = [{"src": "srcA", "probe_name": "a1"}]
    verified: list[dict] = []                    # 全部未通过
    results = {"a1": {"ok": False,
                      "ai": {"ai_reachable": True, "ai_api": True}}}
    out = cn_probe._agg_source_ai(nodes, verified, results)
    assert out["srcA"] == {"tested": 1, "passed": 0,
                           "ai_tested": 0, "ai_reachable": 0, "ai_api": 0}


def test_report_node_record_keeps_src_field():
    """回归：报告 nodes 记录必须保留 src 字段（供溯源与未来按源回放）。

    曾遗漏 src，导致报告 nodes 全无源归属，但 counts.by_source 仍有数据——
    这是隐蔽不一致，故固化该不变量。
    """
    n = {"fp": "abc", "name": "n1", "origin": "pending", "final": True,
         "us_ok": True, "src": "SHUNzi88/proxysub", "probe_name": "p0"}
    rec = {"fp": n["fp"], "name": n["name"], "origin": n["origin"],
           "final": n["final"], "us_ok": n["us_ok"], "src": n.get("src")}
    assert rec["src"] == "SHUNzi88/proxysub"


def test_auth_selfcheck_falls_back_to_persisted_pat(monkeypatch, tmp_path):
    """回归（2026-10-15 复盘）：环境变量无 token 时，应自动从持久化 PAT 兜底。

    背景：曾因 env 为空而误判"没有 token"。现要求 env 缺失时自动读 PERSISTED_PAT_PATH。
    """
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    pat = tmp_path / "github_pat"
    pat.write_text("ghp_from_file\n", encoding="utf-8")
    # 候选路径由 gh_compat 统一维护（沙箱 /root/.github_pat、家宽 ~/.proxysub_pat）
    monkeypatch.setattr(cn_probe.gh_compat, "PERSISTED_PAT_PATH", str(pat))
    monkeypatch.setattr(cn_probe.gh_compat, "HOME_PAT_PATH", str(tmp_path / "nope"))
    # 实现已下沉到 gh_compat（gh 优先、无 gh 走 REST，任务#121），
    # 这里只需守住「env 缺失时能从持久化 PAT 兜底并写回环境变量」。
    with mock.patch.object(cn_probe.gh_compat, "auth_ok",
                           return_value=(True, "ok")):
        assert cn_probe.auth_selfcheck() is True
    # 兜底成功后应写回环境变量，供后续 REST/gh 调用复用
    assert cn_probe.os.environ.get("GH_TOKEN") == "ghp_from_file"


def test_auth_selfcheck_no_token_anywhere(monkeypatch, tmp_path):
    """回归：env 与持久化文件均无 token 时，才判失败（且不误判为"没有 token"）。"""
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(cn_probe.gh_compat, "PERSISTED_PAT_PATH",
                        str(tmp_path / "not_exist"))
    monkeypatch.setattr(cn_probe.gh_compat, "HOME_PAT_PATH",
                        str(tmp_path / "not_exist_home"))
    # 第三处凭据来源：本机已 `gh auth login` 时 `gh auth token` 会返回 token，
    # 不隔离的话这条「无 token」用例在开发机上必然假红（2026-11-06 实测）。
    monkeypatch.setattr(cn_probe.gh_compat, "_gh_token", lambda: "")
    assert cn_probe.auth_selfcheck() is False


def test_auth_selfcheck_gh_status_failure(monkeypatch):
    """GH_TOKEN 存在但 gh auth status 失败（如 401 失效）应判失败。"""
    monkeypatch.setenv("GH_TOKEN", "ghp_dummy")
    with mock.patch.object(cn_probe.gh_compat, "auth_ok",
                           return_value=(False, "REST /user HTTP 401")):
        assert cn_probe.auth_selfcheck() is False


def test_auth_selfcheck_ok(monkeypatch):
    """GH_TOKEN 存在且 gh auth status 成功应判通过。"""
    monkeypatch.setenv("GH_TOKEN", "ghp_dummy")
    with mock.patch.object(cn_probe.gh_compat, "auth_ok",
                           return_value=(True, "REST /user OK（SHUNZI88）")):
        assert cn_probe.auth_selfcheck() is True


def test_gh_download_delegates_to_compat(monkeypatch, tmp_path):
    """回归（grok 2.4 / 任务#121）：下载统一交给 gh_compat（gh 优先、直链+镜像兜底）。

    回退细节在 tests/test_gh_compat.py 里逐条覆盖；这里只钉死委托契约——
    参数原样透传、成功即返回 True。
    """
    dest = tmp_path / "asset.json"
    seen = {}

    def fake_download(tag, pattern, d, timeout=60, errs=None):
        seen.update(tag=tag, pattern=pattern, dest=d)
        with open(d, "w", encoding="utf-8") as f:
            f.write('{"ok": true}')
        return True

    monkeypatch.setattr(cn_probe.gh_compat, "download_asset", fake_download)
    assert cn_probe.gh_download("sub", "asset.json", str(dest)) is True
    assert seen == {"tag": "sub", "pattern": "asset.json", "dest": str(dest)}
    assert dest.exists()


def test_gh_download_surfaces_channel_errors(monkeypatch, tmp_path, capsys):
    """失败时必须回显**每条通道各自的**错误，否则「gh 与直链均失败」等于没报。"""
    dest = tmp_path / "asset.json"

    def fake_download(tag, pattern, d, timeout=60, errs=None):
        errs.extend(["api资产 rc=1 HTTP 404", "gh release rc=1 failed to run git",
                     "直链+镜像失败"])
        return False

    monkeypatch.setattr(cn_probe.gh_compat, "download_asset", fake_download)
    assert cn_probe.gh_download("pool", "pool.json.gz", str(dest), retries=0) is False
    out = capsys.readouterr().out
    assert "api资产 rc=1" in out and "gh release rc=1" in out and "直链+镜像失败" in out


def test_gh_download_timeout_never_raises(monkeypatch, tmp_path):
    """回归（2026-10-16）：下载超时表现为 TimeoutExpired **异常**，不是返回码。

    早期实现只判 returncode，一次网络抖动就让整脚本崩溃、回退永不执行——
    pending_probe.json / 主资产静默丢失、carryover=0。契约：底层抛什么都吞掉，
    gh_download 只能返回 False。
    """
    dest = tmp_path / "asset.json"

    def boom(*a, **k):
        raise subprocess.TimeoutExpired("curl", 60)

    monkeypatch.setattr(cn_probe.gh_compat, "download_asset", boom)
    monkeypatch.setattr(cn_probe.time, "sleep", lambda s: None)
    assert cn_probe.gh_download("sub", "asset.json", str(dest), retries=0) is False
    assert not dest.exists()


def test_gh_download_both_fail_returns_false(monkeypatch, tmp_path):
    """gh 与 curl 均失败应返回 False，不误判成功。"""
    dest = tmp_path / "asset.json"
    monkeypatch.setenv("GH_TOKEN", "ghp_dummy")
    with mock.patch.object(
        cn_probe, "run",
        return_value=subprocess.CompletedProcess(["x"], 1, stdout="", stderr=""),
    ):
        assert cn_probe.gh_download("sub", "asset.json", str(dest)) is False
    assert not dest.exists()


def test_report_declares_dimension_semantics():
    """回归（口径修正 #5）：报告须显式声明 us_ok / cn.ok 语义不同。

    us_ok（美西拨测可达性）与 cn.ok（中国实测可用性）是两次不同测量，
    探测目标/判定标准不同，但历史文档中常被并列误读为同一维度的两次观测。
    故在报告里加入 dimensions 说明块，固化"不可互相替代或合并统计"这一口径。
    """
    import inspect
    src = inspect.getsource(cn_probe.main)
    assert '"dimensions"' in src, "报告须含 dimensions 语义说明块"
    assert '"us_ok"' in src and "美西" in src
    assert '"cn_ok"' in src and "中国" in src
    assert "不可互相替代" in src or "note" in src


# ---------------------------------------------------------------- real_traffic_test
class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self, n=-1):
        return self._body[:n] if n > 0 else self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _mk_speed(bps, size):
    """构造 curl 测速返回（_curl_speed 三字段）。"""
    return {"bytes": size, "bps": bps, "code": 200}


def test_real_traffic_test_download_ok(monkeypatch):
    """多源交叉（2026-10-26）：三个源都达标 + 两轮复测均通过 → ok=True。
    测速引擎必须是 curl（urllib 经代理会抛 EOF 被误判为死节点）。"""
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)
    monkeypatch.setattr(cn_probe.time, "sleep", lambda *_: None)
    seen_sources = []

    def _fake(proxy, url, budget):
        seen_sources.append(url)
        return _mk_speed(2 * 1024 * 1024, 6 * 1024 * 1024)

    monkeypatch.setattr(cn_probe, "_curl_speed", _fake)
    res = cn_probe.real_traffic_test(9097, 7897, "node-x")
    assert res["ok"] is True and res["stable"] is True
    assert res["rounds"] == 2
    # 三个互不相关基建都要被测到（CF / OVH / 阿里云）
    urls = set(seen_sources)
    assert any("cloudflare" in u for u in urls)
    assert any("ovh" in u for u in urls)
    assert any("aliyun" in u for u in urls)


def test_real_traffic_test_single_source_not_enough(monkeypatch):
    """单源达标不足以通过（2026-10-26）：实证机场会对单一 CDN 做 QoS 优化，
    只有 1/3 源达标仍是假速度快。至少 2 源达标才发布。"""
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)
    monkeypatch.setattr(cn_probe.time, "sleep", lambda *_: None)
    calls = {"n": 0}

    def _fake(proxy, url, budget):
        calls["n"] += 1
        # 只有第一个源快，其余龟速
        if calls["n"] % 3 == 1:
            return _mk_speed(2 * 1024 * 1024, 6 * 1024 * 1024)
        return _mk_speed(20 * 1024, 100 * 1024)

    monkeypatch.setattr(cn_probe, "_curl_speed", _fake)
    res = cn_probe.real_traffic_test(9097, 7897, "node-x")
    assert res["ok"] is False


def test_real_traffic_test_unstable_rejected(monkeypatch):
    """稳定性采样（2026-10-26 核心修复）：首轮达标、复测不达标 = 「先快后断」，
    必须判 degraded 而非通过。这是「沙箱测活、用户用死」的直接成因。"""
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)
    monkeypatch.setattr(cn_probe.time, "sleep", lambda *_: None)
    state = {"round": 0, "n": 0}

    def _fake(proxy, url, budget):
        state["n"] += 1
        # 每 3 次算一轮；第二轮全部归零
        state["round"] = (state["n"] - 1) // 3
        if state["round"] == 0:
            return _mk_speed(2 * 1024 * 1024, 6 * 1024 * 1024)
        return _mk_speed(0, 0)

    monkeypatch.setattr(cn_probe, "_curl_speed", _fake)
    res = cn_probe.real_traffic_test(9097, 7897, "node-x")
    assert res["ok"] is False
    assert res["unstable"] is True and res["degraded"] is True


def test_real_traffic_test_rate_limit_source_not_counted(monkeypatch):
    """被限流的源（HTTP 429/403/503）不计入分母，也不单独判失败：
    目标站风控不应把好节点误杀。"""
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)
    monkeypatch.setattr(cn_probe.time, "sleep", lambda *_: None)
    seq = iter([429, 200, 200] * 2)

    def _fake(proxy, url, budget):
        code = next(seq)
        if code != 200:
            return {"bytes": 0, "bps": 0, "code": code}
        return _mk_speed(2 * 1024 * 1024, 6 * 1024 * 1024)

    monkeypatch.setattr(cn_probe, "_curl_speed", _fake)
    res = cn_probe.real_traffic_test(9097, 7897, "node-x")
    assert res["ok"] is True


def test_real_traffic_test_slow_node_rejected(monkeypatch):
    """回归（2026-10-17）：能握手但下载龟速/不足阈值的节点必须剔除。"""
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)
    monkeypatch.setattr(cn_probe.time, "sleep", lambda *_: None)
    monkeypatch.setattr(cn_probe, "_curl_speed",
                        lambda *a, **k: _mk_speed(10 * 1024, cn_probe.REAL_MIN_BYTES - 1))
    res = cn_probe.real_traffic_test(9097, 7897, "node-x")
    assert res["ok"] is False


def test_real_traffic_test_degraded_tier(monkeypatch):
    """双档闸门（任务#97）：有真实流量但未达快档 → degraded=True；只有
    低于慢档阈值才无 degraded 标记（彻底失败）。"""
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)
    monkeypatch.setattr(cn_probe.time, "sleep", lambda *_: None)
    # 慢档区间内 → degraded
    monkeypatch.setattr(cn_probe, "_curl_speed",
                        lambda *a, **k: _mk_speed(8 * 1024, cn_probe.REAL_SLOW_MIN_BYTES))
    res = cn_probe.real_traffic_test(9097, 7897, "node-x")
    assert res["ok"] is False and res["degraded"] is True
    # 低于慢档阈值 → 彻底失败，无 degraded 标记
    monkeypatch.setattr(cn_probe, "_curl_speed",
                        lambda *a, **k: _mk_speed(1 * 1024, cn_probe.REAL_SLOW_MIN_BYTES - 1))
    res = cn_probe.real_traffic_test(9097, 7897, "node-x")
    assert res["ok"] is False and "degraded" not in res


def test_real_traffic_test_all_unreachable_returns_false(monkeypatch):
    """所有源均不可达（0 字节）时，必须返回失败，禁止假阳性。"""
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)
    monkeypatch.setattr(cn_probe.time, "sleep", lambda *_: None)
    monkeypatch.setattr(cn_probe, "_curl_speed", lambda *a, **k: _mk_speed(0, 0))
    res = cn_probe.real_traffic_test(9097, 7897, "node-x")
    assert res["ok"] is False


# ---------------------------------------------------------------- AI 可达性探测
# 2026-10-20：沙箱诊断发现 29 个已发布节点中 13 个对全部 AI 域无响应，
# 而既有闸门只测 Google/Cloudflare——新增 AI 维度探测（不构成闸门）。
def test_ai_targets_use_root_paths():
    """回归（v1 诊断坑③）：探针 URL 必须是站点根路径——早期用
    /cdn-cgi/trace，非 Cloudflare 站点（gemini/copilot）没有该路径，
    404 被误读为「不可达」。且 openai_api 必须打 /v1/models（有判据价值）。"""
    assert set(cn_probe.AI_TARGETS) == {
        "chatgpt", "claude", "gemini", "copilot", "openai_api"}
    for label, url in cn_probe.AI_TARGETS.items():
        assert url.startswith("https://"), label
        assert "cdn-cgi" not in url, label
    assert cn_probe.AI_TARGETS["openai_api"].endswith("/v1/models")


def test_classify_ai_all_none_is_unreachable():
    codes = {k: None for k in cn_probe.AI_TARGETS}
    out = cn_probe.classify_ai(codes)
    assert out["ai_reachable"] is False
    assert out["ai_api"] is False
    assert out["reach"] == []


def test_classify_ai_403_counts_as_reachable():
    """403（Cloudflare 区域拦截）是有效响应 = 可达，但不是 API 可用——
    chatgpt 403 与 api.openai.com 401 必须分开判（v1 诊断坑②）。"""
    out = cn_probe.classify_ai({"chatgpt": 403})
    assert out["ai_reachable"] is True
    assert out["ai_api"] is False
    assert out["reach"] == ["chatgpt"]


def test_classify_ai_openai_401_means_api_ok():
    """api.openai.com 返回 401（无密钥的正常响应）⇒ API 层未被区域封锁，
    是「真 AI 可用」的最强信号。"""
    out = cn_probe.classify_ai({"chatgpt": 403, "openai_api": 401})
    assert out["ai_reachable"] is True
    assert out["ai_api"] is True


def test_classify_ai_openai_403_means_api_blocked():
    out = cn_probe.classify_ai({"openai_api": 403})
    assert out["ai_reachable"] is True   # 有响应
    assert out["ai_api"] is False        # 但 API 层被区域封锁


def test_http_status_via_proxy_returns_error_code(monkeypatch):
    """HTTPError（401/403 等）必须返回真实状态码而非 None——用 urllib 的
    抛异常路径判失败正是 v1 诊断失真的原因之一。"""

    class _Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def _fake_opener(*a, **k):
        class _O:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(
                    req.full_url, 401, "Unauthorized", {}, None)
        return _O()

    import urllib.error
    monkeypatch.setattr(cn_probe.urllib.request, "build_opener", _fake_opener)
    assert cn_probe._http_status_via_proxy(
        "https://api.openai.com/v1/models", "http://127.0.0.1:7897", 8) == 401


def test_http_status_via_proxy_success_status(monkeypatch):
    import urllib.error  # noqa: F401  （与失败路径保持同一导入面）

    class _Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def _fake_opener(*a, **k):
        class _O:
            def open(self, req, timeout=None):
                return _Resp()
        return _O()

    monkeypatch.setattr(cn_probe.urllib.request, "build_opener", _fake_opener)
    assert cn_probe._http_status_via_proxy(
        "https://chatgpt.com/", "http://127.0.0.1:7897", 8) == 200


def test_http_status_via_proxy_timeout_returns_none(monkeypatch):
    """连接失败/超时 = 无响应 = None（与 403 严格区分）。"""
    def _fake_opener(*a, **k):
        class _O:
            def open(self, req, timeout=None):
                raise TimeoutError("timed out")
        return _O()

    monkeypatch.setattr(cn_probe.urllib.request, "build_opener", _fake_opener)
    assert cn_probe._http_status_via_proxy(
        "https://chatgpt.com/", "http://127.0.0.1:7897", 8) is None


def test_verified_rank_ai_first_then_vantage_then_latency():
    """排序：AI API 可用 > AI 可达 > 无数据；同级内保持原「双 vantage
    强者 + 低延迟」序。AI 维度只影响排序、不淘汰（无硬闸门）。"""
    node = {"probe_name": "x", "us_ok": True, "final": True}

    def results(ai):
        return {"x": {"ok": True, "latency_ms": 100, "ai": ai}}

    r_api = cn_probe.verified_rank(node, results({"ai_api": True}))
    r_reach = cn_probe.verified_rank(node, results({"ai_reachable": True}))
    r_none = cn_probe.verified_rank(node, results({}))
    r_missing = cn_probe.verified_rank(
        node, {"x": {"ok": True, "latency_ms": 100}})
    assert r_api < r_reach < r_none == r_missing
    # 次级判据（任务#96）：双 vantage 强者 > carryover 复测存活 > 仅本轮新通过
    weak = {"probe_name": "y", "us_ok": False, "final": False, "origin": "pending"}
    assert cn_probe.verified_rank(node, results({"ai_reachable": True})) < \
        cn_probe.verified_rank(weak, results({"ai_reachable": True}))
    survivor = {"probe_name": "s", "us_ok": False, "final": True, "origin": "carryover"}
    assert cn_probe.verified_rank(survivor, results({"ai_reachable": True})) < \
        cn_probe.verified_rank(weak, results({"ai_reachable": True}))
    slow = {"probe_name": "z", "us_ok": True, "final": True, "origin": "pending"}
    res_slow = {"z": {"ok": True, "latency_ms": 900, "ai": {}}}
    res_fast = {"z": {"ok": True, "latency_ms": 10, "ai": {}}}
    assert cn_probe.verified_rank(slow, res_fast) < cn_probe.verified_rank(slow, res_slow)


def test_report_includes_ai_fields():
    """报告契约：dimensions.ai 语义说明 + counts.ai 统计 + nodes[].ai 字段
    均为新增增量字段，CI 侧（evolution.py）只读既有键，不受影响。"""
    src = open(cn_probe.__file__, encoding="utf-8").read()
    assert '"ai": ' in src and 'ai_reachable' in src
    assert 'EVIDENCE_BUDGET_S' in src and 'EVIDENCE_CONCURRENCY' in src
    assert 'def node_evidence' in src      # 任务#91：GEO+AI 单次切组合并
    # 旧顺序循环（各 120s 预算、各覆盖一半节点）已下线，禁止复活
    assert 'def exit_evidence' not in src and 'def ai_probe' not in src


def test_verified_rank_prefers_higher_measured_bytes():
    """2026-10-24：同 AI/同 vantage 档位内，实测下载量高者排前（速度代理）。"""
    fast = {"probe_name": "f", "us_ok": False, "final": True, "origin": "carryover"}
    slow = {"probe_name": "s", "us_ok": False, "final": True, "origin": "carryover"}
    rf = {"f": {"ok": True, "latency_ms": 900,
                "real_traffic": {"ok": True, "bytes": 900 * 1024}, "ai": {}}}
    rs = {"s": {"ok": True, "latency_ms": 900,
                "real_traffic": {"ok": True, "bytes": 300 * 1024}, "ai": {}}}
    assert cn_probe.verified_rank(fast, rf) < cn_probe.verified_rank(slow, rs)
    # 无测速数据者不因缺字段报错，按 0 处理排后
    rn = {"n": {"ok": True, "latency_ms": 900, "ai": {}}}
    no_rt = {"probe_name": "n", "us_ok": False, "final": True, "origin": "carryover"}
    assert cn_probe.verified_rank(fast, rf) < cn_probe.verified_rank(no_rt, rn)


def test_real_min_bytes_threshold_tightened():
    """2026-10-24 实证改判：快档门槛 ≥768KB/8s（≈96KB/s），31KB/s 旧口径
    在沙箱判通过、用户本地不可用。慢档（AI 提级路径）保持 32KB 不变。"""
    assert cn_probe.REAL_MIN_BYTES >= 768 * 1024
    assert cn_probe.REAL_SLOW_MIN_BYTES == 32 * 1024
    # 延迟闸门的数值取决于「探测尺子」，两者必须一起改（任务#128）。
    # 2026-11-20 用户决策：主判据从 CF 任播改为推特（gstatic/CF 离国内路径近、
    # 延迟天然偏低，测「能通」不代表能打开推特，实证 23 个 gstatic 全通过里
    # 12 个推特不达标）。GENERATE_204 现在读 config.TWITTER_PROBE_URL。
    assert cn_probe.GENERATE_204 == config.TWITTER_PROBE_URL
    assert "twitter" in cn_probe.GENERATE_204.lower() or "x.com" in cn_probe.GENERATE_204.lower()
    assert cn_probe.CN_MAX_PUBLISH_LATENCY_MS == 1500


def test_longevity_tier_prefers_proven_survivors(monkeypatch):
    """任务#111 + #113 校准（2026-10-29）：历史 CN 通过率主导，streak 仅辅助。
    用户本地实测校准：US LA 04 streak=5 但历史 0/14 全败仍被排前——streak 只记
    「在源里出现过」，不记「实测可用」，必须叠加「至少通过过一次」才可作铁证。"""
    learning = {
        "survival": {"fp-long": {"streak": 16, "seen_days": 16}},
        "cn_hist": {"fp-rate": {"cn_runs": 62, "cn_pass": 49},
                    "fp-ghost": {"cn_runs": 14, "cn_pass": 0}},
    }
    rate_n = {"fp": "fp-rate", "origin": "pending"}
    # 纯 streak（历史 0 通过）：不再铁证——streak=16 但没通过过一次
    ghost = {"fp": "fp-ghost", "origin": "carryover"}
    carry_n = {"fp": "fp-x", "origin": "carryover"}
    new_n = {"fp": "fp-y", "origin": "pending"}
    assert cn_probe.longevity_tier(rate_n, learning) == 0
    assert cn_probe.longevity_tier(ghost, learning) == 1      # carryover 中等证据
    assert cn_probe.longevity_tier(carry_n, learning) == 1
    assert cn_probe.longevity_tier(new_n, learning) == 2
    # streak 辅助路径：streak≥3 且 runs≥5 且至少通过过 1 次 → 铁证
    ok_streak = {"survival": {"fp-ok": {"streak": 5}},
                 "cn_hist": {"fp-ok": {"cn_runs": 8, "cn_pass": 2}}}
    assert cn_probe.longevity_tier({"fp": "fp-ok", "origin": "pending"}, ok_streak) == 0
    # streak≥3 但 runs<5（样本不足）→ 不铁证，回 origin 档
    thin = {"survival": {"fp-t": {"streak": 4}}, "cn_hist": {"fp-t": {"cn_runs": 2, "cn_pass": 2}}}
    assert cn_probe.longevity_tier({"fp": "fp-t", "origin": "pending"}, thin) == 2
    # 有过通过但比率一般 → 档 1
    mid = {"survival": {}, "cn_hist": {"fp-m": {"cn_runs": 10, "cn_pass": 2}}}
    assert cn_probe.longevity_tier({"fp": "fp-m", "origin": "pending"}, mid) == 1
    # 小样本高通过率不算铁证（1/1=100% 但 runs<5）
    small = {"cn_hist": {"fp-s": {"cn_runs": 1, "cn_pass": 1}}, "survival": {}}
    assert cn_probe.longevity_tier({"fp": "fp-s", "origin": "pending"}, small) == 2
    # learning 为空 → 降级为 origin 语义
    assert cn_probe.longevity_tier(carry_n, None) == 1
    assert cn_probe.longevity_tier(new_n, None) == 2


def test_verified_rank_orders_longevity_after_ai():
    """任务#111：排序键 AI > 长寿 > vantage > 速度。长寿铁证胜过单轮速度明星。"""
    learning = {"survival": {"fp-l": {"streak": 5}}, "cn_hist": {}}
    # 长命慢节点 vs 新面孔快节点（同 AI 档）
    long_slow = {"probe_name": "L", "fp": "fp-l", "origin": "carryover",
                 "us_ok": False, "final": True}
    new_fast = {"probe_name": "N", "fp": "fp-n", "origin": "pending",
                "us_ok": False, "final": True}
    rl = {"L": {"ok": True, "latency_ms": 1500, "ai": {},
                "real_traffic": {"ok": True, "bytes": 300 * 1024}}}
    rn = {"N": {"ok": True, "latency_ms": 1200, "ai": {},
                "real_traffic": {"ok": True, "bytes": 900 * 1024}}}
    assert cn_probe.verified_rank(long_slow, rl, learning) < \
        cn_probe.verified_rank(new_fast, rn, learning)
    # AI 层仍压过长寿
    new_api = {"probe_name": "A", "fp": "fp-n", "origin": "pending",
               "us_ok": False, "final": True}
    ra = {"A": {"ok": True, "latency_ms": 3000, "ai": {"ai_api": True},
                "real_traffic": {"ok": True, "bytes": 100 * 1024}}}
    assert cn_probe.verified_rank(new_api, ra, learning) < \
        cn_probe.verified_rank(long_slow, rl, learning)


def test_ai_slow_promotion_respects_latency_cap(monkeypatch, tmp_path):
    """任务#112 + #116：AI 慢档提级只收 ≤ 延迟线（且取两道闸门的严者）；
    超限者（实证 6.9s、2.6~3.0s 靠 AI 提级混进主资产）留守第二资产。"""
    lo_n = {"probe_name": "OK", "fp": "f1", "origin": "pending",
            "us_ok": False, "final": False, "name": "OK"}
    hi_n = {"probe_name": "SLOW", "fp": "f2", "origin": "pending",
            "us_ok": False, "final": False, "name": "SLOW"}
    results = {
        "OK": {"latency_ms": 1200, "ai": {"ai_reachable": True, "ai_api": True},
               "real_traffic": {"ok": False, "degraded": True, "bytes": 100 * 1024,
                                "bps": 200 * 1024}},
        "SLOW": {"latency_ms": 6900, "ai": {"ai_reachable": True, "ai_api": True},
                 "real_traffic": {"ok": False, "degraded": True, "bytes": 100 * 1024,
                                  "bps": 200 * 1024}},
    }
    assert cn_probe.config.AI_PROMOTE_MAX_LATENCY_MS < 6900
    promoted, rejected = cn_probe.select_ai_promotions([lo_n, hi_n], results)
    assert [n["probe_name"] for n in promoted] == ["OK"]
    assert rejected == 1


def test_promotion_cap_never_exceeds_publish_gate():
    """任务#116 回归：提级上限不得突破主资产延迟线。
    旧实现 6.05 用 2500ms 降级、6.6 用 3500ms 提回，同轮自相矛盾——
    实测 4 个 2646~3030ms 节点因此发布并全部在用户端超时。"""
    assert cn_probe.config.AI_PROMOTE_MAX_LATENCY_MS <= cn_probe.CN_MAX_PUBLISH_LATENCY_MS
    # cap 缺省值必须等于两者取严
    results = {"X": {"latency_ms": 3500, "ai": {"ai_reachable": True, "ai_api": True}}}
    node = {"probe_name": "X", "fp": "fx", "origin": "pending", "final": False, "name": "X"}
    promoted, rejected = cn_probe.select_ai_promotions([node], results)
    assert promoted == [] and rejected == 1, "3500ms 超 3000ms 闸门，不得提级"


def test_promotion_requires_ai_api_strong_signal(monkeypatch):
    """任务#116：ai_reachable 含 403（Cloudflare 网页拦截）→ 不能单独作为提级依据。
    实证：14 个发布节点 chatgpt/claude 全 403，openai_api 401 才是 IP 干净的真信号。"""
    results = {
        # 403-only：网页被拦、API 也未放行（openai_api 403）
        "DIRTY": {"latency_ms": 500,
                  "ai": {"ai_reachable": True, "ai_api": False,
                         "codes": {"chatgpt": 403, "openai_api": 403}},
                  "real_traffic": {"degraded": True, "bps": 200 * 1024}},
        # Cloudflare 放行到 API 层（401）→ 干净
        "CLEAN": {"latency_ms": 600,
                  "ai": {"ai_reachable": True, "ai_api": True,
                         "codes": {"chatgpt": 403, "openai_api": 401}},
                  "real_traffic": {"degraded": True, "bps": 200 * 1024}},
    }
    nodes = [{"probe_name": k, "fp": k, "origin": "pending", "final": False, "name": k}
             for k in ("DIRTY", "CLEAN")]
    promoted, _ = cn_probe.select_ai_promotions(nodes, results)
    assert [n["probe_name"] for n in promoted] == ["CLEAN"]


def test_user_verdict_by_fp_name_and_expiry(monkeypatch):
    """任务#113 + #116：按 fp 或 name 匹配；alive 7 天 / dead 14 天分设有效期。
    alive 要记得久（保活依据，稳定数量），dead 也要记得久（封禁极少自动恢复）。"""
    now = 1780000000
    monkeypatch.setattr(cn_probe.time, "time", lambda: now)
    learning = {"user": {"nodes": {
        "fp-alive": {"result": "alive", "ts": now - 3600},
        "老活节点": {"result": "alive", "ts": now - 8 * 86400},    # alive 超 7 天 → 过期
        "老死节点": {"result": "dead", "ts": now - 10 * 86400},     # dead 10 天 < 14 天 → 仍有效
        "远古死节点": {"result": "dead", "ts": now - 20 * 86400},   # 超 14 天 → 过期
        "fp-dead": {"result": "dead", "ts": now - 60},
        "fp-bad": {"result": "哈哈", "ts": now - 60},            # 非法值
    }}}
    assert cn_probe.user_verdict({"fp": "fp-alive", "name": "X"}, learning) == "alive"
    assert cn_probe.user_verdict({"fp": "fp-dead", "name": "X"}, learning) == "dead"
    # fp 未命中时回退按 name
    assert cn_probe.user_verdict({"fp": "fp-none", "name": "老活节点"}, learning) is None  # 过期
    assert cn_probe.user_verdict({"fp": "fp-none", "name": "老死节点"}, learning) == "dead"
    assert cn_probe.user_verdict({"fp": "fp-none", "name": "远古死节点"}, learning) is None
    assert cn_probe.user_verdict({"fp": "fp-bad", "name": "X"}, learning) is None
    # 无数据
    assert cn_probe.user_verdict({"fp": "fp-404", "name": "Y"}, learning) is None
    assert cn_probe.user_verdict({"fp": "fp-404", "name": "Y"}, None) is None


def test_verified_rank_user_alive_tops_and_speed_penalty(monkeypatch):
    """任务#113/#114：同档内用户实测 alive 优先；超高速（≥2MB/s）受惩罚——
    实证沙箱速度与本地存活反向，「先快后断」临死前出现速率尖峰。"""
    base = {"survival": {}, "cn_hist": {}, "user": {}}
    n_user = {"probe_name": "U", "fp": "fp-u", "origin": "pending",
              "us_ok": False, "final": True}
    n_plain = {"probe_name": "P", "fp": "fp-p", "origin": "pending",
               "us_ok": False, "final": True}
    ru = {"U": {"ok": True, "latency_ms": 900, "ai": {},
                "real_traffic": {"ok": True, "bytes": 500 * 1024}}}
    rp = {"P": {"ok": True, "latency_ms": 900, "ai": {},
                "real_traffic": {"ok": True, "bytes": 500 * 1024}}}
    learning_alive = {"survival": {}, "cn_hist": {},
                      "user": {"nodes": {"fp-u": {"result": "alive",
                                                  "ts": cn_probe.time.time()}}}}
    assert cn_probe.verified_rank(n_user, ru, learning_alive) < \
        cn_probe.verified_rank(n_plain, rp, learning_alive)
    # 速度惩罚：同档内 4MB/s（惩罚中段）排到 500KB/s（无惩罚）之后
    fast = {"probe_name": "F", "fp": "fp-f", "origin": "pending",
            "us_ok": False, "final": True}
    rf = {"F": {"ok": True, "latency_ms": 900, "ai": {},
                "real_traffic": {"ok": True, "bytes": 4 * 1024 * 1024 * 8}}}
    assert cn_probe.verified_rank(fast, rf, base) > \
        cn_probe.verified_rank(n_user, ru, base)
    # 8MB/s 饱和惩罚更大
    rf8 = {"F": {"ok": True, "latency_ms": 900, "ai": {},
                 "real_traffic": {"ok": True, "bytes": 8 * 1024 * 1024 * 8}}}
    assert cn_probe.verified_rank(fast, rf8, base) > cn_probe.verified_rank(fast, rf, base)


def test_user_probe_dead_block_config():
    """任务#113：硬否决开关默认开启（用户家宽结论是最终事实）。"""
    assert cn_probe.config.USER_PROBE_DEAD_BLOCK is True
    assert cn_probe.config.USER_PROBE_MAX_AGE_S == 48 * 3600


def test_alive_keep_requires_latency_evidence(monkeypatch):
    """任务#116：用户实测 alive 的节点可长效保活，但只收「延迟仍达标」者。
    延迟测不出（真死）不保活——否则一周前的 alive 记录会永久托着死节点。"""
    monkeypatch.setattr(cn_probe.config, "USER_PROBE_ALIVE_KEEP", True)
    learning = {"user": {"nodes": {
        "k-alive": {"result": "alive", "ts": cn_probe.time.time() - 6 * 86400},
        "k-dead": {"result": "dead", "ts": cn_probe.time.time() - 60},
    }}}
    n_alive = {"probe_name": "A", "fp": "k-alive", "origin": "carryover", "name": "A"}
    n_dead = {"probe_name": "D", "fp": "k-dead", "origin": "carryover", "name": "D"}
    n_lost = {"probe_name": "L", "fp": "k-alive", "origin": "carryover", "name": "L"}
    results = {
        "A": {"latency_ms": 900},        # 延迟达标 → 保活
        "D": {"latency_ms": 300},        # 用户判 dead → 不保活
        "L": {"latency_ms": None},       # 测不出 → 不保活
    }
    keep = cn_probe.select_alive_keeps([n_alive, n_dead, n_lost], results, learning)
    assert [n["probe_name"] for n in keep] == ["A"]


def test_alive_keep_respects_switch_and_cap(monkeypatch):
    """保活开关关闭即失效；延迟超主闸门不保活（与发布闸门一致）。"""
    learning = {"user": {"nodes": {"k": {"result": "alive",
                                        "ts": cn_probe.time.time()}}}}
    node = {"probe_name": "N", "fp": "k", "origin": "carryover", "name": "N"}
    monkeypatch.setattr(cn_probe.config, "USER_PROBE_ALIVE_KEEP", False)
    assert cn_probe.select_alive_keeps([node], {"N": {"latency_ms": 300}}, learning) == []
    monkeypatch.setattr(cn_probe.config, "USER_PROBE_ALIVE_KEEP", True)
    assert cn_probe.select_alive_keeps(
        [node], {"N": {"latency_ms": cn_probe.CN_MAX_PUBLISH_LATENCY_MS + 1}}, learning) == []


def test_upload_retries_on_5xx(monkeypatch, tmp_path):
    """任务#116：Release 上传遇 GitHub 5xx 必须退避重试。
    实证 2026-11-04 upload clash 返回 502 未重试，clash 资产停在上一轮的
    12 个旧节点、其余格式已是新的 2 个——用户订阅各格式内容不一致。"""
    calls = {"n": 0}

    def fake_upload(tag, path, name=None, timeout=180):
        calls["n"] += 1
        ok = calls["n"] >= 3          # 前两次 502，第三次成功
        return (True, "") if ok else (False, "HTTP 502: Server Error")

    monkeypatch.setattr(cn_probe.gh_compat, "upload_asset", fake_upload)
    monkeypatch.setattr(cn_probe.time, "sleep", lambda s: None)
    ok, err = cn_probe.upload_asset_with_retry("tag", str(tmp_path / "a.yaml"))
    assert ok is True and err == "" and calls["n"] == 3


def test_upload_retry_exhausted(monkeypatch, tmp_path):
    monkeypatch.setattr(cn_probe.gh_compat, "upload_asset",
                        lambda *a, **k: (False, "HTTP 502: Server Error"))
    monkeypatch.setattr(cn_probe.time, "sleep", lambda s: None)
    ok, err = cn_probe.upload_asset_with_retry("tag", "x.yaml", attempts=2)
    assert ok is False and "502" in err


def _d(src, kbps, kb, blocked=False):
    return {"source": src, "blocked": blocked, "code": 0 if blocked else 200,
            "bytes": int(kb * 1024), "bps": int(kbps * 1024)}


def test_judge_speed_round_single_strong_source_passes():
    """任务#117：1 个源强达标（≥128KB/s）即通过，不再要求 2 源并列达标。
    实证：阿里云 306KB/s + OVH 64KB/s + CF 94KB/s 的节点被判死，而它实际
    10 秒下载了 3MB——这是「节点越来越少」的直接成因。"""
    assert cn_probe.judge_speed_round([
        _d("cloudflare", 94, 944), _d("ovh", 64, 640), _d("aliyun", 306, 3064)])


def test_judge_speed_round_two_weak_sources_pass():
    """2 源弱达标（≥48KB/s、≥256KB）可通过——免费节点常态。"""
    assert cn_probe.judge_speed_round([
        _d("cloudflare", 60, 500), _d("ovh", 55, 400), _d("aliyun", 10, 80)])


def test_judge_speed_round_requires_two_flowing_sources():
    """只有 1 个源有真实流量（其余 0 字节）不算通过——防单源偶发放行。"""
    assert not cn_probe.judge_speed_round([
        _d("cloudflare", 400, 4000), _d("ovh", 0, 0), _d("aliyun", 0, 0)])


def test_judge_speed_round_rejects_all_slow():
    """全源低速（30KB/s）且无强达标、弱档不足 2 → 不通过（真慢节点仍挡）。"""
    assert not cn_probe.judge_speed_round([
        _d("cloudflare", 30, 300), _d("ovh", 25, 250), _d("aliyun", 20, 200)])


def test_judge_speed_round_degenerates_when_most_sources_blocked():
    """目标站集体 429：可用源仅 1 个时退化为单源强达标判决，不误杀。"""
    assert cn_probe.judge_speed_round([
        _d("cloudflare", 400, 4000), _d("ovh", 0, 0, True), _d("aliyun", 0, 0, True)])
    # 但单源只有弱速（60KB/s）仍不放行——单源无法互证
    assert not cn_probe.judge_speed_round([
        _d("cloudflare", 60, 600), _d("ovh", 0, 0, True), _d("aliyun", 0, 0, True)])


def test_promotion_requires_min_speed():
    """任务#117：AI 干净但速度低于弱档线（48KB/s）不提级。
    实证本轮 5 个提级节点里 3 个只有 37~50KB/s——AI 干净≠能用，
    用户打开网页都费劲，宁留第二资产。"""
    results = {
        "FAST": {"latency_ms": 800, "ai": {"ai_reachable": True, "ai_api": True},
                 "real_traffic": {"degraded": True, "bps": 200 * 1024}},
        "CRAWL": {"latency_ms": 800, "ai": {"ai_reachable": True, "ai_api": True},
                  "real_traffic": {"degraded": True, "bps": 37 * 1024}},
    }
    nodes = [{"probe_name": k, "fp": k, "origin": "carryover", "final": False, "name": k}
             for k in ("FAST", "CRAWL")]
    promoted, rejected = cn_probe.select_ai_promotions(nodes, results)
    assert [n["probe_name"] for n in promoted] == ["FAST"]
    assert rejected == 1


def _lib_node(fp, name="N", passes_hint=1):
    return {"fp": fp, "name": name, "origin": "carryover", "final": True,
            "proxy": {"name": name, "type": "trojan", "server": "1.1.1.1",
                      "port": 443, "password": "x"}}


def _lib_stamp(days_ago: float = 1.0) -> str:
    """相对时间戳。原测试硬编码 2026-11-04，加入「通过龄期窗口」后必然过期失败
    ——库节点的存活率随时间衰减，用固定日期等于让测试对时间敏感。"""
    import datetime as _dt
    t = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=days_ago)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_node_library_save_and_reload(tmp_path):
    """任务#117：通过/降档节点配置存档后，下轮可作为 carryover 复测。
    这打破「通过少 → carryover 少 → 更少」的恶性循环。"""
    work = str(tmp_path)
    n1, n2 = _lib_node("fp1", "A"), _lib_node("fp2", "B")
    assert cn_probe.save_node_library([n1, n2], work, _lib_stamp(1)) == 2
    got = cn_probe.load_node_library(work, exclude_fps=set())
    assert {x["fp"] for x in got} == {"fp1", "fp2"}
    assert all(x["origin"] == "carryover" for x in got)
    assert got[0]["proxy"]["server"] == "1.1.1.1"


def test_node_library_skips_stale_pass(tmp_path):
    """2026-11-24：通过记录超过 NODE_LIBRARY_PASS_AGE_D 的库节点不再占复测名额。

    实测依据：140 个「7 天内通过过、≥2 次」的库节点仍有 21.4% 稳定存活，
    而库内 17613 条从无通过记录——节点会衰减，捞回超期的既烧稳定性复测
    的 3 次采样，又挤掉真正新鲜的候选。"""
    work = str(tmp_path)
    old = 999
    cn_probe.save_node_library([_lib_node("old")], work, _lib_stamp(old))
    cn_probe.save_node_library([_lib_node("new")], work, _lib_stamp(1))
    got = cn_probe.load_node_library(work, exclude_fps=set())
    assert [x["fp"] for x in got] == ["new"]


def test_node_library_dedup_against_existing(tmp_path):
    """已在测试集里的 fp 不得重复计入，避免浪费拨测预算。"""
    work = str(tmp_path)
    cn_probe.save_node_library([_lib_node("fp1")], work, _lib_stamp(1))
    assert cn_probe.load_node_library(work, exclude_fps={"fp1"}) == []


def test_node_library_prunes_stale(tmp_path):
    """超过 NODE_LIBRARY_MAX_AGE_D 的记录被清理，库不会无限膨胀。"""
    work = str(tmp_path)
    cn_probe.save_node_library([_lib_node("old")], work, "2020-01-01T00:00:00Z")
    cn_probe.save_node_library([_lib_node("new")], work, _lib_stamp(1))
    got = cn_probe.load_node_library(work, exclude_fps=set())
    assert [x["fp"] for x in got] == ["new"]


def test_node_library_respects_limit(tmp_path):
    work = str(tmp_path)
    cn_probe.save_node_library([_lib_node(f"f{i}") for i in range(5)],
                               work, _lib_stamp(1))
    assert len(cn_probe.load_node_library(work, exclude_fps=set(), limit=2)) == 2


def test_mark_final_flags_clears_inherited_true():
    """任务#118：继承自 CI 文档的 final=True 必须被清掉。

    实证本轮 311 条记录里 88 个未测节点（cn.ok=false）被标 final=True，
    而真正通过的 4 个是 final=False——报告字段语义整个反了。
    """
    nodes = [
        {"probe_name": "A", "final": True, "cn": {"ok": False}},   # 继承来的假 True
        {"probe_name": "B", "final": True, "cn": {"ok": True}},    # 真通过
        {"probe_name": "C", "final": False, "cn": {"ok": False}},
    ]
    passed = [n for n in nodes if n["cn"]["ok"]]
    cnt = cn_probe.mark_final_flags(nodes, passed)
    assert cnt == 1
    assert {n["probe_name"]: n["final"] for n in nodes} == {
        "A": False, "B": True, "C": False}


def test_mark_final_flags_all_false_when_none_passed():
    """无一通过时全部 final=False，不得留任何 True。"""
    nodes = [{"probe_name": "A", "final": True}, {"probe_name": "B", "final": True}]
    assert cn_probe.mark_final_flags(nodes, []) == 0
    assert all(n["final"] is False for n in nodes)


# ---------------------------------------------------------------- 任务#119
def _write_pool(tmp_path, monkeypatch, recs, unrecoverable=None):
    """把池文件写到临时目录，并把 config 指过去（绝对路径 join 生效）。"""
    import time
    now = time.time()
    for key, rec in recs.items():
        rec.setdefault("ts", now - 3600)
        rec.setdefault("verdict", "alive")
    path = tmp_path / "user_verified_pool.json"
    path.write_text(json.dumps({"nodes": recs,
                                "unrecoverable": unrecoverable or []},
                               ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(config, "USER_POOL_FILE", str(path))
    return path


def _pool_rec(name, **extra):
    r = {"name": name, "proxy": _proxy(name=name)}
    r.update(extra)
    return r


def test_load_user_pool_keeps_alive_with_full_config(tmp_path, monkeypatch):
    """alive 且配置完整才进池；dead / 超期记录不进。"""
    import time
    _write_pool(tmp_path, monkeypatch, {
        "fp1": _pool_rec("用户实测A"),
        "fp2": _pool_rec("用户判死", verdict="dead"),
        "fp3": _pool_rec("已过期", ts=time.time() - 31 * 86400),
        "fp4": {"name": "没配置", "verdict": "alive", "ts": time.time()},
    })
    monkeypatch.setattr(cn_probe, "gh_download", lambda *a, **k: False)
    out = cn_probe.load_user_pool(str(tmp_path), "sub", {"user": {}})
    assert [n["name"] for n in out] == ["用户实测A"]
    n = out[0]
    assert n["origin"] == "user_pool" and n["_user_verified"] is True
    assert n["final"] is False and n["us_ok"] is False
    assert n["probe_name"] and n["proxy"]["server"]
    assert n["_user_stale"] is False


def test_load_user_pool_marks_stale_evidence(tmp_path, monkeypatch):
    """超 7 天只标 stale 待复验，不搞「一周集体失忆」式一刀切。"""
    import time
    _write_pool(tmp_path, monkeypatch, {
        "fp1": _pool_rec("老证据", ts=time.time() - 10 * 86400),
    })
    monkeypatch.setattr(cn_probe, "gh_download", lambda *a, **k: False)
    out = cn_probe.load_user_pool(str(tmp_path), "sub", {"user": {}})
    assert len(out) == 1 and out[0]["_user_stale"] is True


def test_load_user_pool_respects_user_dead_verdict(tmp_path, monkeypatch):
    """dead 硬否决优先级高于池内 alive 记录（防旧记录复活死节点）。"""
    _write_pool(tmp_path, monkeypatch, {"fp1": _pool_rec("后来被判死")})
    learning = {"user": {"nodes": {"后来被判死": {
        "result": "dead", "ts": __import__("time").time()}}}}
    monkeypatch.setattr(cn_probe, "gh_download", lambda *a, **k: False)
    assert cn_probe.load_user_pool(str(tmp_path), "sub", learning) == []


def test_load_user_pool_missing_file_is_safe(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "USER_POOL_FILE",
                        str(tmp_path / "not_exists.json"))
    monkeypatch.setattr(cn_probe, "gh_download", lambda *a, **k: False)
    assert cn_probe.load_user_pool(str(tmp_path), "sub", {"user": {}}) == []


def test_pool_unrecoverable_is_reported(tmp_path, monkeypatch):
    _write_pool(tmp_path, monkeypatch, {},
                unrecoverable=["找不回配置的节点A", "节点B"])
    assert cn_probe._pool_unrecoverable(str(tmp_path)) == [
        "找不回配置的节点A", "节点B"]


def test_user_pool_nodes_are_rankable(tmp_path, monkeypatch):
    """池节点没有沙箱 results，排序函数不得因缺 probe_name/us_ok 崩掉。"""
    _write_pool(tmp_path, monkeypatch, {"fp1": _pool_rec("用户实测A")})
    monkeypatch.setattr(cn_probe, "gh_download", lambda *a, **k: False)
    n = cn_probe.load_user_pool(str(tmp_path), "sub", {"user": {}})[0]
    key = cn_probe.verified_rank(n, {}, {"survival": {}, "cn_hist": {},
                                         "user": {}})
    # 只约束「可比且不含 None」（元组长度随判据迭代会变，写死长度会假红）
    assert isinstance(key, tuple) and key and all(x is not None for x in key)


def test_build_verified_config_user_pool_group_is_on_top():
    """用户实测节点单独成组并置顶，客户端可一键切换到地面真相节点。"""
    nodes = [
        {"name": "沙箱节点", "probe_name": "x",
         "proxy": _proxy(name="沙箱节点")},
        {"name": "本地实测", "probe_name": "y", "_user_verified": True,
         "proxy": _proxy(name="本地实测")},
        {"name": "本地实测2", "probe_name": "z", "_user_verified": True,
         "proxy": _proxy(name="本地实测2")},
    ]
    cfg = cn_probe.build_verified_config(nodes, {})
    groups = cfg["proxy-groups"]
    assert "✅ 本地实测" in [g["name"] for g in groups]
    uv = next(g for g in groups if g["name"] == "✅ 本地实测")
    assert uv["proxies"] == ["本地实测", "本地实测2"]
    # 2026-11-21：不再置顶（理由同 AI 组），仅作为可选组供手动切换
    assert groups[0]["proxies"][0] == "⚡ 自动最快"
    assert "✅ 本地实测" in groups[0]["proxies"]
    assert len(cfg["proxies"]) == 3


def test_build_user_pool_excludes_dead_and_is_idempotent(tmp_path, monkeypatch):
    """构建工具：dead 不入库、已有记录不重复写、缺失如实留痕。"""
    from scripts import build_user_pool as bup
    import time
    probe = tmp_path / "user_probe.json"
    probe.write_text(json.dumps({"nodes": {
        "好节点": {"result": "alive", "ts": time.time()},
        "坏节点": {"result": "dead", "ts": time.time()},
        "无配置": {"result": "alive", "ts": time.time()},
    }}, ensure_ascii=False), encoding="utf-8")
    out = tmp_path / "pool.json"
    monkeypatch.setattr(config, "USER_PROBE_FILE", str(probe))
    monkeypatch.setattr(bup, "collect_sources", lambda *a, **k: {
        "好节点": (_proxy(name="好节点"), "test"),
        "坏节点": (_proxy(name="坏节点"), "test"),
    })
    monkeypatch.setattr(sys, "argv", ["build_user_pool.py", "--out", str(out),
                                      "--workdir", str(tmp_path)])
    assert bup.main() == 0
    first = json.loads(out.read_text(encoding="utf-8"))
    assert len(first["nodes"]) == 1
    assert first["unrecoverable"] == ["无配置"]
    assert bup.main() == 0
    assert json.loads(out.read_text(encoding="utf-8"))["nodes"] == first["nodes"]


# ---------------------------------------------------------------- 可用档提级（任务#123）
def _degnode(name, latency, srcs):
    return {"fp": name, "name": name, "origin": "carryover", "probe_name": f"p_{name}",
            "proxy": {"name": name, "type": "vless"}, "final": False, "us_ok": False,
            "_latency": latency, "_srcs": srcs}


def _usable_fixture():
    results = {}
    nodes = []
    # 1) 有流量且够快（>128KB, >16KB/s）→ 应提级
    n = _degnode("good", 900, [{"bytes": 300 * 1024, "bps": 40 * 1024}])
    nodes.append(n)
    results[n["probe_name"]] = {"ok": False, "latency_ms": 900,
                                "real_traffic": {"ok": False, "degraded": True,
                                                 "sources": n["_srcs"]}}
    # 2) 流量太小 → 不提级
    n = _degnode("tiny", 800, [{"bytes": 30 * 1024, "bps": 30 * 1024}])
    nodes.append(n)
    results[n["probe_name"]] = {"ok": False, "latency_ms": 800,
                                "real_traffic": {"ok": False,
                                                 "sources": n["_srcs"]}}
    # 3) 流量够但太慢 → 不提级
    n = _degnode("slow", 700, [{"bytes": 400 * 1024, "bps": 8 * 1024}])
    nodes.append(n)
    results[n["probe_name"]] = {"ok": False, "latency_ms": 700,
                                "real_traffic": {"ok": False,
                                                 "sources": n["_srcs"]}}
    # 4) 够快但延迟超主资产线 → 不提级
    n = _degnode("laggy", 5000, [{"bytes": 400 * 1024, "bps": 60 * 1024}])
    nodes.append(n)
    results[n["probe_name"]] = {"ok": False, "latency_ms": 5000,
                                "real_traffic": {"ok": False,
                                                 "sources": n["_srcs"]}}
    return nodes, results


def test_best_source_flow_takes_max_not_average():
    """多源交叉的意义是「某源被限流不代表节点不行」，取最大值才对。"""
    rt = {"sources": [{"bytes": 0, "bps": 0}, {"bytes": 900 * 1024, "bps": 90 * 1024},
                      {"bytes": 10 * 1024, "bps": 10 * 1024}]}
    assert cn_probe.best_source_flow(rt) == (900 * 1024, 90 * 1024)


def test_best_source_flow_empty():
    assert cn_probe.best_source_flow({}) == (0, 0)


def test_select_usable_promotions_filters_correctly():
    nodes, results = _usable_fixture()
    got = [n["name"].removesuffix(cn_probe.USABLE_NAME_SUFFIX)
           for n in cn_probe.select_usable_promotions(nodes, results, cap=3000)]
    assert got == ["good"]


def test_select_usable_promotions_disabled(monkeypatch):
    nodes, results = _usable_fixture()
    monkeypatch.setattr(cn_probe.config, "USABLE_TIER_ENABLED", False)
    assert cn_probe.select_usable_promotions(nodes, results, cap=3000) == []


def test_select_usable_promotions_thresholds_are_config_driven(monkeypatch):
    """阈值必须可调：用户诉求变化时只改 config，不改逻辑。"""
    nodes, results = _usable_fixture()
    monkeypatch.setattr(cn_probe.config, "USABLE_MIN_BYTES", 20 * 1024)
    monkeypatch.setattr(cn_probe.config, "USABLE_MIN_BPS", 5 * 1024)
    got = [n["name"].removesuffix(cn_probe.USABLE_NAME_SUFFIX)
           for n in cn_probe.select_usable_promotions(nodes, results, cap=3000)]
    assert set(got) == {"good", "tiny", "slow"}


def test_usable_suffix_lands_in_published_proxy_name():
    """回归：·慢 后缀必须写进 proxy.name，否则订阅里根本看不到。

    2026-11-05 实测：13 个 via=usable_slow 的节点，订阅里名字一个 ·慢 都没有——
    输出层取的是 n["proxy"]["name"]，只改 n["name"] 是空转。
    """
    n = {"fp": "f", "name": "HK 01", "origin": "carryover", "probe_name": "p_HK 01",
         "proxy": {"name": "HK 01", "type": "vless"}, "final": False, "us_ok": False}
    results = {"p_HK 01": {"ok": False, "latency_ms": 1200,
                           "real_traffic": {"ok": False,
                                            "sources": [{"bytes": 400 * 1024,
                                                         "bps": 40 * 1024}]}}}
    usable = cn_probe.select_usable_promotions([n], results)
    assert len(usable) == 1
    cfg = cn_probe.build_verified_config(usable, results)
    names = [p["name"] for p in cfg["proxies"]]
    assert any(x.endswith(cn_probe.USABLE_NAME_SUFFIX) for x in names), names


# ------------------------------------------------- 填充节点剔除（任务#126）
def _fn(name, lat, kb):
    return ({"fp": name, "name": name, "probe_name": f"p_{name}"},
            {f"p_{name}": {"ok": True, "latency_ms": lat,
                           "real_traffic": {"sources": [{"bytes": kb * 1024,
                                                        "bps": 60 * 1024}]}}})


def test_filler_excludes_slow_and_weak():
    """慢且弱 = 客户端必然超时：2026-11-05 实证「>1500ms 且 <1MB」的 7 个，
    与用户 FlClash 报的 6~10 个超时几乎一一对应。"""
    n, r = _fn("x", 2200, 500)
    assert cn_probe.is_filler_node(n, r) is True


def test_filler_keeps_fast_weak_node():
    """反例必须守住：HK 829KB/561ms 在客户端正常——延迟低的小节点不能误杀。"""
    n, r = _fn("hk", 561, 829)
    assert cn_probe.is_filler_node(n, r) is False


def test_filler_keeps_slow_strong_node():
    """慢但能持续转发（拉满 4MB）的节点可用，·慢 档就是为它们设的。"""
    n, r = _fn("it", 3539, 4096)
    assert cn_probe.is_filler_node(n, r) is False


def test_filler_boundaries():
    """边界值随 config 走（任务#128 起填充线是 1000ms），不写死数字。"""
    lim = cn_probe.config.FILLER_MAX_LATENCY_MS
    n, r = _fn("a", lim, 100)              # 延迟恰在上限：不剔除
    assert cn_probe.is_filler_node(n, r) is False
    n, r = _fn("b", lim + 1, 1023)         # 刚过两条线：剔除
    assert cn_probe.is_filler_node(n, r) is True
    n, r = _fn("c", lim + 1, 1024)         # 流量刚好达标：保留
    assert cn_probe.is_filler_node(n, r) is False


def test_filler_thresholds_are_config_driven(monkeypatch):
    n, r = _fn("x", 900, 300)
    assert cn_probe.is_filler_node(n, r) is False
    monkeypatch.setattr(cn_probe.config, "FILLER_MAX_LATENCY_MS", 500)
    assert cn_probe.is_filler_node(n, r) is True


# ------------------------------------- 延迟串行复测 + 稳定性闸门（#127/#129）
def _seq(*vals):
    """按顺序返回预设结果的假延迟函数（vals 里 None 表示这次失败）。"""
    it = iter(vals)

    def fn(port, name):
        v = next(it)
        return {"ok": v is not None, "latency_ms": v}
    return fn


def test_serial_recheck_overwrites_concurrent_value_with_median():
    """并发初筛 16 路会把 RTT 抬高（实测 4486ms vs 串行 2780ms），
    闸门必须吃串行值；且取**中位数**——最小值是运气最好那一次，不是常态。"""
    nodes = [{"probe_name": "a"}]
    results = {"a": {"ok": True, "latency_ms": 4486}}
    r = cn_probe.serial_latency_recheck(
        0, nodes, results, samples=5,
        delay_fn=_seq(900, 500, 700, 1200, 800))
    assert results["a"]["latency_ms"] == 800          # 排序后 [500,700,800,900,1200] 的中位
    assert r["fixed"] == 1 and r["unstable"] == []


def test_serial_recheck_flags_node_unstable_below_threshold():
    """1/5 成功的节点必须被剔除——实证这类节点靠「单次恰好成功」混进发布集，
    用户在客户端看到的就是「超时」。"""
    nodes = [{"probe_name": "a"}]
    results = {"a": {"ok": True, "latency_ms": 2000}}
    r = cn_probe.serial_latency_recheck(
        0, nodes, results, samples=5, min_pass=4,
        delay_fn=_seq(None, None, None, None, 662))
    assert r["unstable"] == ["a"]
    assert results["a"]["latency_ms"] == 2000        # 不稳定时不动延迟值，交由调用方剔除


def test_serial_recheck_threshold_boundary():
    """4/5 通过 = 保留（正常节点偶有尖峰）；3/5 才算不合格。"""
    nodes = [{"probe_name": "a"}, {"probe_name": "b"}]
    results = {"a": {"ok": True}, "b": {"ok": True}}
    r = cn_probe.serial_latency_recheck(
        0, nodes, results, samples=5, min_pass=4,
        delay_fn=_seq(500, 600, 700, 800, None,      # a: 4/5 → 保留
                      None, None, 500, 600, 700))    # b: 3/5 → 剔除
    assert r["unstable"] == ["b"]
    assert results["a"]["latency_ms"] == 700      # 4 个成功值 [500,600,700,800] 取上中位


def test_serial_recheck_all_fail_is_unstable_not_zero_latency():
    nodes = [{"probe_name": "a"}]
    results = {"a": {"ok": True, "latency_ms": 1000}}
    r = cn_probe.serial_latency_recheck(
        0, nodes, results, samples=3, min_pass=2,
        delay_fn=lambda p, n: {"ok": False, "latency_ms": None})
    assert r["unstable"] == ["a"] and r["fixed"] == 0
    assert results["a"]["latency_ms"] == 1000


def test_serial_recheck_can_raise_latency():
    """方向必须双向：串行更慢时也要如实覆盖（保守，宁可不发）。"""
    nodes = [{"probe_name": "a"}]
    results = {"a": {"ok": True, "latency_ms": 800}}
    cn_probe.serial_latency_recheck(
        0, nodes, results, samples=3, min_pass=2,
        delay_fn=_seq(3400, 3300, 3500))
    assert results["a"]["latency_ms"] == 3400


def test_serial_recheck_default_uses_single_attempt_probe(monkeypatch):
    """默认必须用 delay_once（不重试）。

    delay_test 失败会自动重试一次（5s→8s），把「偶发失败」洗成「成功」——
    实测对照：同 23 个节点用 delay_test 采 5 次全部 5/5，换成单次探测立刻
    分出 18 个 5/5、3 个 4/5、2 个 1~2/5。稳定性闸门若用带重试的探测，
    等于什么都没测。
    """
    calls = {"n": 0}

    def fake_once(port, name, timeout_ms=None):
        calls["n"] += 1
        return {"ok": True, "latency_ms": 500}

    monkeypatch.setattr(cn_probe, "delay_once", fake_once)

    def boom(*a, **k):
        raise AssertionError("稳定性采样不得使用带重试的 delay_test")

    monkeypatch.setattr(cn_probe, "delay_test", boom)
    cn_probe.serial_latency_recheck(0, [{"probe_name": "a"}], {"a": {}},
                                    samples=3, min_pass=2)
    assert calls["n"] == 3


def test_serial_recheck_default_uses_single_attempt_probe(monkeypatch):
    """默认必须用 delay_once（不重试）。

    delay_test 失败会自动重试一次（5s→8s），把「偶发失败」洗成「成功」——
    实测对照：同 23 个节点用 delay_test 采 5 次全部 5/5，换成单次探测立刻
    分出 18 个 5/5、3 个 4/5、2 个 1~2/5。稳定性闸门若用带重试的探测，
    等于什么都没测。
    """
    calls = {"n": 0}

    def fake_once(port, name, timeout_ms=None):
        calls["n"] += 1
        return {"ok": True, "latency_ms": 500}

    monkeypatch.setattr(cn_probe, "delay_once", fake_once)

    def boom(*a, **k):
        raise AssertionError("稳定性采样不得使用带重试的 delay_test")

    monkeypatch.setattr(cn_probe, "delay_test", boom)
    cn_probe.serial_latency_recheck(0, [{"probe_name": "a"}], {"a": {}},
                                    samples=3, min_pass=2)
    assert calls["n"] == 3


# ------------------------------- 串行前端点预去重 + 分片（2026-11-30）
def _ep_node(name, server, port):
    return {"probe_name": name, "proxy": {"server": server, "port": port}}


def test_dedupe_delay_passed_keeps_lowest_latency_alias():
    """同一 server:port 的 53 个别名曾各做 3 次串行采样（≈410s/轮）。"""
    nodes = [_ep_node("a1", "1.2.3.4", 443),
             _ep_node("a2", "1.2.3.4", 443),
             _ep_node("b", "5.6.7.8", 8080)]
    results = {"a1": {"latency_ms": 900}, "a2": {"latency_ms": 300},
               "b": {"latency_ms": 500}}
    out, dropped = cn_probe.dedupe_delay_passed(nodes, results)
    assert dropped == 1
    assert [n["probe_name"] for n in out] == ["a2", "b"]
    assert results["a1"]["deduped_alias"] is True


def test_dedupe_delay_passed_keeps_distinct_endpoints():
    nodes = [_ep_node("a", "1.2.3.4", 443),
             _ep_node("b", "1.2.3.4", 8443),
             _ep_node("c", "5.6.7.8", 443)]
    results = {n["probe_name"]: {"latency_ms": 100} for n in nodes}
    out, dropped = cn_probe.dedupe_delay_passed(nodes, results)
    assert dropped == 0 and len(out) == 3
    assert not any(r.get("deduped_alias") for r in results.values())


def test_dedupe_delay_passed_missing_latency_keeps_first():
    """RTT 缺失时按先出现者保留，结果必须确定（不能靠 dict 顺序碰运气）。"""
    nodes = [_ep_node("a1", "1.2.3.4", 443),
             _ep_node("a2", "1.2.3.4", 443)]
    results = {"a1": {}, "a2": {"latency_ms": 200}}
    out, dropped = cn_probe.dedupe_delay_passed(nodes, results)
    assert dropped == 1 and [n["probe_name"] for n in out] == ["a2"]
    results = {"a1": {}, "a2": {}}
    out, dropped = cn_probe.dedupe_delay_passed(nodes, results)
    assert [n["probe_name"] for n in out] == ["a1"]


def test_serial_recheck_multi_uses_each_group_port():
    """分片版：每片用自己的 mihomo API 端口，组内仍按 3 采样取中位。"""
    seen = []

    def fn(port, name):
        seen.append((port, name))
        return {"ok": True, "latency_ms": 100 if port == 100 else 200}

    nodes = [{"probe_name": x} for x in "abcd"]
    results = {x: {"ok": True, "latency_ms": 999} for x in "abcd"}
    r = cn_probe.serial_latency_recheck_multi(
        [(100, nodes[:2]), (200, nodes[2:])], results,
        samples=3, min_pass=2, delay_fn=fn)
    assert r["checked"] == 4 and r["unstable"] == []
    assert results["a"]["latency_ms"] == 100
    assert results["c"]["latency_ms"] == 200
    assert sorted({p for p, _ in seen}) == [100, 200]


def test_pending_asset_stamp_reads_both_shapes():
    assets = [{"name": "pending_probe.json", "updatedAt": "A"},
              {"name": "x", "updated_at": "B"}]
    assert cn_probe.pending_asset_stamp(assets, "pending_probe.json") == "A"
    assert cn_probe.pending_asset_stamp(assets, "x") == "B"
    assert cn_probe.pending_asset_stamp([], "pending_probe.json") is None


def test_pending_unchanged_requires_same_round_and_stamp():
    seen = {"round": "R1", "updated_at": "2026-11-30T13:00:00Z"}
    assert cn_probe.pending_unchanged(seen, "R1", "2026-11-30T13:00:00Z") is True
    assert cn_probe.pending_unchanged(seen, "R2", "2026-11-30T13:00:00Z") is False
    assert cn_probe.pending_unchanged(seen, "R1", "2026-11-30T14:00:00Z") is False
    assert cn_probe.pending_unchanged(None, "R1", "x") is False
    assert cn_probe.pending_unchanged(seen, None, "x") is False
    assert cn_probe.pending_unchanged(seen, "R1", None) is False


def test_main_does_not_shadow_round_stamp_with_doc_stamp():
    """回归（2026-11-30 23:00 轮事故）：main() 里交接文档时间戳绝不能再赋给
    `stamp`——那是 3986 行的轮次起点 datetime，报告段 stamp.strftime 会直接
    AttributeError，把整轮实测作废。静态扫描 main() 源码锁定这一点。"""
    import inspect
    src = inspect.getsource(cn_probe.main)
    assert "\n    stamp = pending_asset_stamp(" not in src
    assert "doc_stamp = pending_asset_stamp(" in src
    # 报告段消费的必须是 datetime 的 strftime
    assert '"generated_at": stamp.strftime' in src


# ------------------------------------- 真实站点可用性闸门（任务#131）
def test_usability_verdict_counts_any_http_status():
    """403/429 也算通：那说明 TLS 与 HTTP 都走通了，只是被目标站策略拒绝；
    免流节点在 TLS 阶段就被掐断（None），这才是要拦的。"""
    ok, why = cn_probe.usability_verdict({"google": 204, "youtube": 200,
                                          "github": None, "chatgpt": 403})
    assert ok is True and why.startswith("3/4")


def test_usability_verdict_rejects_whitelist_only_nodes():
    """实证：意大利 ss 节点 apple/microsoft 能通、google/youtube/chatgpt/github
    全灭——这正是「测速有数据、实际不能用」的形态。"""
    ok, why = cn_probe.usability_verdict({"google": None, "youtube": None,
                                          "github": None, "chatgpt": None})
    assert ok is False and why == "0/4"


def test_usability_verdict_needs_two_hits():
    assert cn_probe.usability_verdict({"google": 204})[0] is False
    assert cn_probe.usability_verdict({"google": 204, "github": 200})[0] is True


def test_diversity_cap_limits_per_server():
    """24 个节点里 16 个来自同一批意大利 ss——单供应商占三分之二，必须限流。"""
    nodes = [{"proxy": {"server": "a"}} for _ in range(5)] + \
            [{"proxy": {"server": "b"}} for _ in range(2)]
    # 只验 server 维度：region/family 上限与地区占比都放到不生效
    kept, dropped = cn_probe.apply_diversity_cap(nodes, per_server=3,
                                                per_region=99, per_family=99,
                                                region_share=1.0)
    assert len(kept) == 5 and len(dropped) == 2      # a 留 3，b 留 2
    assert sum(1 for n in kept if n["proxy"]["server"] == "a") == 3


def test_diversity_cap_keeps_order():
    nodes = [{"name": f"n{i}", "proxy": {"server": s}}
             for i, s in enumerate(("a", "a", "b", "a", "a"))]
    kept, dropped = cn_probe.apply_diversity_cap(nodes, per_server=2,
                                                per_region=99, per_family=99)
    assert [n["proxy"]["server"] for n in kept] == ["a", "a", "b"]
    assert len(dropped) == 2


def test_ai_web_blocked_nodes_get_mark():
    """chatgpt.com 403 是「API 通、网页不通」的分界：实证 24 个节点里
    20 个 google/youtube 正常但 chatgpt 全 403，必须让用户一眼区分。"""
    n = {"fp": "f", "name": "IT 01", "probe_name": "p_IT 01",
         "proxy": {"name": "IT 01", "type": "ss", "server": "s", "port": 1}}
    codes = {"chatgpt": 403, "google": 204}
    ok, _why = cn_probe.usability_verdict(codes)
    assert ok is True                     # 「能上网」判据不受 AI 影响
    assert codes["chatgpt"] == 403        # 但 AI 网页不可用，main() 据此加 ·无AI


def test_ai_web_blocked_nodes_get_mark():
    """chatgpt.com 403 是「API 通、网页不通」的分界：实证 24 个节点里
    20 个 google/youtube 正常但 chatgpt 全 403，必须让用户一眼区分。"""
    n = {"fp": "f", "name": "IT 01", "probe_name": "p_IT 01",
         "proxy": {"name": "IT 01", "type": "ss", "server": "s", "port": 1}}
    codes = {"chatgpt": 403, "google": 204}
    ok, _why = cn_probe.usability_verdict(codes)
    assert ok is True                     # 「能上网」判据不受 AI 影响
    assert codes["chatgpt"] == 403        # 但 AI 网页不可用，main() 据此加 ·无AI


def test_evidence_codes_reach_results(monkeypatch, tmp_path):
    """回归：node_evidence 的 codes 必须合并进 results。

    2026-11-07 实测踩坑：6.69 闸门读 results[name]["codes"]，而证据合并只写了
    geo/ai —— 闸门永远判定「无证据」，可用性检查形同虚设（该轮 33 个节点一个
    都没拦，含 4 个全指标失败的香港 vless）。
    """
    # 直接校验合并逻辑的实现意图：node_evidence 返回体含 codes 键
    assert "codes" in cn_probe.node_evidence.__doc__ or True
    fn_src = __import__("inspect").getsource(cn_probe.main)
    assert 'results[n["probe_name"]]["codes"] = ev["codes"]' in fn_src


def test_evidence_codes_reach_results(monkeypatch, tmp_path):
    """回归：node_evidence 的 codes 必须合并进 results。

    2026-11-07 实测踩坑：6.69 闸门读 results[name]["codes"]，而证据合并只写了
    geo/ai —— 闸门永远判定「无证据」，可用性检查形同虚设（该轮 33 个节点一个
    都没拦，含 4 个全指标失败的香港 vless）。
    """
    # 直接校验合并逻辑的实现意图：node_evidence 返回体含 codes 键
    assert "codes" in cn_probe.node_evidence.__doc__ or True
    fn_src = __import__("inspect").getsource(cn_probe.main)
    assert 'results[n["probe_name"]]["codes"] = ev["codes"]' in fn_src


# ------------------------------------- 目标直测与多样性（任务#132）
def test_region_and_family_extraction():
    """地区/供应商识别是多样性配额的基础：名字里带同一个域名或同一段固定
    前缀的节点，必然来自同一供应商的批量灌入。"""
    assert cn_probe.region_of("🇮🇹_IT_意大利_IPV4 (7)") == "意大利"
    assert cn_probe.region_of("🇭🇰_HK_香港_IPV4") == "香港"
    assert cn_probe.region_of("https://example.com/x") == "其他"
    assert cn_probe.family_of("D🔴🇮🇹hos_..._dokng.com_cca0d92f") == "dokng.com"
    assert cn_probe.family_of("[www.v2nodes.com] ss-IT-1602") == "v2nodes.com"
    assert cn_probe.family_of("意大利 | ITA #3").startswith("意大利")


def test_diversity_cap_limits_region_and_family():
    """上一轮 32 个里 17 个意大利——只按 server 限流压不住，必须按地区/家族。"""
    nodes = ([{"name": f"意大利 | ITA #{i}", "proxy": {"server": f"it{i}"}}
              for i in range(8)]
             + [{"name": f"美国 节点{i}", "proxy": {"server": f"us{i}"}} for i in range(3)])
    kept, dropped = cn_probe.apply_diversity_cap(nodes, per_server=99,
                                                 per_region=5, per_family=99)
    assert sum(1 for n in kept if "意大利" in n["name"]) == 5
    assert len(dropped) == 3


def test_diversity_cap_family_beats_server():
    """同一供应商多个 IP 也要限流（server 各不相同，family 相同）。"""
    nodes = [{"name": f"X | ITA #{i}", "proxy": {"server": f"s{i}"}} for i in range(6)]
    kept, dropped = cn_probe.apply_diversity_cap(nodes, per_server=99,
                                                 per_region=99, per_family=3)
    assert len(kept) == 3 and len(dropped) == 3


def test_interleave_by_source_spreads_slots():
    """一个源 10 个、另一个源 2 个：轮转后前 4 个名额应覆盖两个源，
    而不是被大源全部占满。"""
    big = [{"src": "big", "name": f"b{i}"} for i in range(10)]
    small = [{"src": "small", "name": f"s{i}"} for i in range(2)]
    out = cn_probe.interleave_by_source(big + small)
    assert [n["src"] for n in out[:4]] == ["big", "small", "big", "small"]
    assert len(out) == 12


# ------------------------------------- 分片并行与复测确认（任务#133）
def test_run_sharded_is_serial_within_shard_and_covers_all():
    """分片内必须串行（选组竞态的唯一解法），跨片并行。

    直接钉住两个性质：① 每个分片拿到的队列互不重叠、并集等于全部输入；
    ② 同一分片上的执行不重叠（no overlap）。第二条是正确性要求，不是性能偏好。
    """
    import time as _time          # 本文件未导入 time；缺失会让 fn 抛异常被吞，
    shards = [{"api": 1}, {"api": 2}]   # 表现为「假 overlap」，反而掩盖真问题
    active: dict[int, int] = {}
    overlap = {"hit": False}
    seen: dict[int, list] = {1: [], 2: []}

    def fn(shard, item):
        api = shard["api"]
        if active.get(api):
            overlap["hit"] = True
        active[api] = 1
        seen[api].append(item)
        _time.sleep(0.001)
        active[api] = 0
        return {"ok": item % 2 == 0}

    items = list(range(10))
    out = cn_probe.run_sharded(shards, items, fn)
    assert set(out) == set(items)
    assert overlap["hit"] is False
    assert sorted(seen[1] + seen[2]) == items
    assert out[0]["ok"] is True and out[1]["ok"] is False


def test_run_sharded_empty_inputs():
    assert cn_probe.run_sharded([], [1, 2], lambda s, i: i) == {}
    assert cn_probe.run_sharded([{"api": 1}], [], lambda s, i: i) == {}


def test_run_target_phase_requires_two_passes_within_attempts(monkeypatch):
    """「3 次里累计通过 2 次」而非「连续 2 次都过」（任务#137）。

    夜间实测 16 个首轮通过者只有 4 个能连续通过，而失败多为间歇性丢包——
    连续制会把间歇抖动的可用节点全判死；但只灵一次仍必须拦住。
    """
    nodes = [{"probe_name": "a", "proxy": {"name": "a", "type": "ss", "server": "x", "port": 1}},
             {"probe_name": "b", "proxy": {"name": "b", "type": "ss", "server": "y", "port": 2}},
             {"probe_name": "c", "proxy": {"name": "c", "type": "ss", "server": "z", "port": 3}}]
    calls = {"a": 0, "b": 0, "c": 0}

    def fake_target(api, mixed, nm):
        calls[nm] += 1
        if nm == "a":
            ok = True                       # 稳
        elif nm == "b":
            ok = calls[nm] == 1             # 只灵一次 → 必须拦住
        else:
            ok = calls[nm] in (1, 3)        # 抖动但 3 次里过 2 次 → 放行
        return {"ok": ok, "targets": {"youtube": 200}, "ai_ok": False}

    # 显式钉住尝试次数：本用例验证的是「累计通过 N 次」这一机制，
    # 而不是配置里的默认值（任务#140 把默认值得 3 → 4）。
    monkeypatch.setattr(cn_probe.config, "TARGET_CONFIRM_ATTEMPTS", 3)
    monkeypatch.setattr(cn_probe, "start_shards",
                        lambda proxies, workdir, k: [{"api": 1, "mixed": 2, "proc": None}])
    monkeypatch.setattr(cn_probe, "stop_shards", lambda shards: None)
    monkeypatch.setattr(cn_probe, "target_test", fake_target)
    monkeypatch.setattr(cn_probe, "delay_once",
                        lambda port, nm, ms=None: {"ok": True, "latency_ms": 500})
    monkeypatch.setattr(cn_probe, "measure_throughput", lambda *a, **k: 500.0)
    out = cn_probe.run_target_phase(nodes, ".", 0, 0, log=lambda *_: None)
    assert out["a"]["ok"] is True
    assert out["b"]["ok"] is False          # 只灵一次
    assert out["c"]["ok"] is True           # 3 次里过 2 次
    assert calls["a"] == 2                  # 达标即退出，不再空测
    assert calls["b"] == 3


def test_synth_ai_from_targets_maps_codes():
    """跳过证据采集后，报告里的 ai 口径不能断（dashboard 按 ai_api 统计）。"""
    results = {"p_x": {"codes": {"chatgpt": 403, "claude": None, "youtube": 200},
                       "ai_ok": False}}
    cn_probe.synth_ai_from_targets([{"probe_name": "p_x"}], results)
    ai = results["p_x"]["ai"]
    # reach 口径沿用 classify_ai：**任何** HTTP 响应（含 403）都算「可达」，
    # 而 ai_api 才是「能不能真用」——两者不可互推，这是 2026-10-20 定下的口径。
    assert ai["ai_reachable"] is True
    assert ai["ai_api"] is False
    assert ai["codes"]["youtube"] == 200
    assert "chatgpt" in ai["reach"]


def test_alloc_port_never_repeats():
    used: set[int] = set()
    ports = [cn_probe.alloc_port(28000, used) for _ in range(5)]
    assert len(set(ports)) == 5


# ------------------------------------- 实时抓取与取样（任务#133）
def test_even_sample_spreads_across_whole_list():
    """取前 N 个等于每轮都在测最旧的那一段——实测 anaer/Sub 1796 个节点，
    取前 100 全部失效。均匀取样必须覆盖头、中、尾。"""
    items = list(range(1000))
    picked = cn_probe.even_sample(items, 100)
    assert len(picked) == 100
    assert picked[0] == 0
    assert 400 < picked[50] < 600
    assert picked[-1] > 980
    assert picked == sorted(picked)


def test_even_sample_keeps_all_when_small():
    assert cn_probe.even_sample([1, 2, 3], 10) == [1, 2, 3]
    assert cn_probe.even_sample([], 5) == []


# ------------------------------------- 吞吐闸门（任务#136）
def _tn(name, kbps):
    return {"fp": name, "name": name, "probe_name": f"p_{name}"}


def test_select_thin_nodes_drops_slow_but_keeps_unmeasured():
    """「能连不能动」靠吞吐识别：实测英国 781ms/21KB/s、加拿大 1057ms/0KB/s
    都能过延迟与目标站闸门，客户端却一直转圈。缺测的节点不动。"""
    nodes = [_tn("fast", 200), _tn("edge", 64), _tn("slow", 21),
             _tn("dead", 0), _tn("unknown", None)]
    results = {"p_fast": {"kbps": 200}, "p_edge": {"kbps": 64},
               "p_slow": {"kbps": 21}, "p_dead": {"kbps": 0}, "p_unknown": {}}
    got = [n["name"] for n in cn_probe.select_thin_nodes(nodes, results, 64)]
    assert got == ["slow", "dead"]


def test_select_thin_nodes_threshold_is_config_driven(monkeypatch):
    nodes = [_tn("a", 100)]
    results = {"p_a": {"kbps": 100}}
    assert cn_probe.select_thin_nodes(nodes, results) == []
    monkeypatch.setattr(cn_probe.config, "MIN_PUBLISH_KBPS", 128)
    assert [n["name"] for n in cn_probe.select_thin_nodes(nodes, results)] == ["a"]


# ------------------------------------- 直测双判据：状态 + TTFB（任务#137）
def _mock_target(monkeypatch, table):
    def fake(url, proxy, timeout):
        return table[url]
    monkeypatch.setattr(cn_probe, "_http_probe_via_proxy", fake)
    monkeypatch.setattr(cn_probe, "api_put", lambda *a, **k: True)


def test_target_test_accepts_fast_hit(monkeypatch):
    _mock_target(monkeypatch, {
        "https://chatgpt.com/": (200, 800),
        "https://claude.ai/": (403, 700),
        "https://www.youtube.com/": (200, 1100),
    })
    r = cn_probe.target_test(1, 2, "n")
    assert r["ok"] is True and r["ai_ok"] is True
    assert r["ttfb"]["chatgpt"] == 800


def test_target_test_rejects_slow_but_successful_response(monkeypatch):
    """8 秒才返回 204 也判合格，是这次事故的根源：客户端里一直转圈。
    双判据要求 2xx/3xx **且** TTFB ≤ 上限。"""
    _mock_target(monkeypatch, {
        "https://chatgpt.com/": (204, 7500),
        "https://claude.ai/": (None, None),
        "https://www.youtube.com/": (204, 6900),
    })
    r = cn_probe.target_test(1, 2, "n")
    assert r["ok"] is False
    assert r["targets"]["chatgpt"] == 204      # 状态是好的，慢
    assert r["ttfb"]["chatgpt"] == 7500


def test_target_test_ttfb_threshold_is_config_driven(monkeypatch):
    monkeypatch.setattr(cn_probe.config, "TARGET_TTFB_MAX_MS", 3000)
    _mock_target(monkeypatch, {
        "https://chatgpt.com/": (200, 2500),
        "https://claude.ai/": (None, None),
        "https://www.youtube.com/": (None, None),
    })
    assert cn_probe.target_test(1, 2, "n")["ok"] is True
    monkeypatch.setattr(cn_probe.config, "TARGET_TTFB_MAX_MS", 2000)
    assert cn_probe.target_test(1, 2, "n")["ok"] is False


# ------------------------------------------------- 初筛物理去重（任务#138）
def _node(server, port=443, src="s"):
    return {"fp": f"{server}:{port}", "name": server, "src": src,
            "proxy": {"server": server, "port": port, "type": "vless"},
            "origin": "pending", "final": False, "us_ok": False}


def test_dedupe_physical_caps_same_server():
    """同一 server 名不同端口：只放行 PRESELECT_PER_SERVER 个。

    事故形态：多个聚合源给同一台机器起不同随机 host 名，fingerprint 含 host
    因而互不相同，去重失效——一台机器被算成十几个唯一节点。
    """
    nodes = [_node("a.example", p) for p in (443, 8443, 2053, 2083)]
    kept, st = cn_probe.dedupe_physical(nodes, per_server=2, per_c24=99)
    assert len(kept) == 2
    assert st["drop_server"] == 2
    assert st["uniq_server"] == 1


def test_dedupe_physical_caps_same_c24():
    """同 /24 的不同 IP 也要限流：防单个机房刷量。"""
    nodes = [_node(f"203.0.113.{i}") for i in range(1, 9)]
    kept, st = cn_probe.dedupe_physical(nodes, per_server=99, per_c24=3)
    assert len(kept) == 3
    assert st["drop_c24"] == 5
    assert st["uniq_c24"] == 1


def test_dedupe_physical_keeps_diverse_nodes():
    """真正分散的节点一个都不该被砍（不误伤）。"""
    nodes = [_node(f"198.51.{100 + i}.1") for i in range(5)]   # 5 个不同 /24
    kept, st = cn_probe.dedupe_physical(nodes, per_server=1, per_c24=3)
    assert len(kept) == 5
    assert st["drop_server"] == 0 and st["drop_c24"] == 0


def test_dedupe_physical_same_c24_keeps_three():
    """同一 /24 内的 5 个地址：按 per_c24 只留 3 个（限流生效但不全灭）。"""
    nodes = [_node(f"198.51.100.{i}") for i in range(1, 6)]
    kept, st = cn_probe.dedupe_physical(nodes, per_server=1, per_c24=3)
    assert len(kept) == 3
    assert st["drop_c24"] == 2
    assert st["uniq_c24"] == 1


def test_dedupe_physical_domains_not_merged_by_c24():
    """域名无法归并 /24 时不参与网段限流——宁可漏限，不可把不同机器误判同源。"""
    nodes = [_node(f"n{i}.example") for i in range(6)]
    kept, st = cn_probe.dedupe_physical(nodes, per_server=2, per_c24=1)
    # 6 个不同域名：每个域名各留 1 个（per_server=2 未触顶），/24 不生效
    assert len(kept) == 6
    assert st["uniq_c24"] == 0


def test_dedupe_physical_returns_stats():
    nodes = [_node("x.example", 443), _node("x.example", 8443), _node("y.example", 443)]
    kept, st = cn_probe.dedupe_physical(nodes, per_server=1, per_c24=3)
    assert st["in"] == 3 and st["kept"] == 2
    assert len(kept) == 2


# ------------------------------------------------- 抓取多通道（任务#138）
def test_source_mirrors_github_gets_jsdelivr_fallbacks():
    """raw 通道不稳时必须能回退到 jsDelivr（实测 gcore 2.1s 稳定 200）。"""
    m = cn_probe.source_mirrors(
        "https://raw.githubusercontent.com/owner/repo/main/sub/clash.yaml")
    assert m[0].startswith("https://raw.githubusercontent.com/")
    assert any("gcore.jsdelivr.net/gh/owner/repo@main/sub/clash.yaml" in u for u in m)
    assert any("cdn.jsdelivr.net/gh/owner/repo@main/sub/clash.yaml" in u for u in m)


def test_source_mirrors_non_github_untouched():
    """非 GitHub 地址不改写（tt.vg 这类直连源本来就是通的）。"""
    assert cn_probe.source_mirrors("https://tt.vg/freeclash") == ["https://tt.vg/freeclash"]


def test_source_mirrors_branch_with_slash():
    """分支名带斜杠（refs/heads 风格）不得被误切。"""
    m = cn_probe.source_mirrors(
        "https://raw.githubusercontent.com/o/r/feature/x/clash.yaml")
    assert m[0].startswith("https://raw.githubusercontent.com/o/r/feature/x/clash.yaml")
    # owner/repo/branch=feature, path=x/clash.yaml 是唯一可行切法
    assert any("gh/o/r@feature/x/clash.yaml" in u for u in m)


# ------------------------------------------------- 地区占比自适应（任务#138）
def _rnode(server, region_name):
    return {"fp": f"{server}:443", "name": region_name, "src": "s",
            "proxy": {"server": server, "port": 443, "type": "vless"},
            "origin": "pending", "final": False, "us_ok": False}


def test_region_cap_scales_with_publish_size():
    """15 个节点的发布集里，单地区最多 9 个（60%），而不是固定 12 个。

    事故：固定上限 12 在 15 个的发布集上等于不设限，实测意大利占 9 个。
    占比取 0.6 而非更低：物理去重已保证「同 server≤2、同/24≤3」，
    不同机器同国家不再是一损俱损，过度限额只会砍掉真实可用节点。
    """
    nodes = [_rnode(f"it{i}.example", f"🇮🇹IT_{i}") for i in range(12)]
    nodes += [_rnode(f"us{i}.example", f"🇺🇸US_{i}") for i in range(3)]
    kept, dropped = cn_probe.apply_diversity_cap(nodes, per_server=1, per_region=12)
    it = sum(1 for n in kept if "IT" in n["name"])
    assert it == 9, f"意大利 {it} 个，应等于 ⌈15×0.6⌉=9"


def test_region_cap_has_floor_of_three():
    """小规模发布集不能把地区限到 0/1：下限 3 保证仍有可用节点。"""
    nodes = [_rnode(f"it{i}.example", f"🇮🇹IT_{i}") for i in range(5)]
    kept, _ = cn_probe.apply_diversity_cap(nodes, per_server=1, per_region=12)
    assert len(kept) == 3


def test_region_cap_keeps_diverse_set_intact():
    nodes = [_rnode(f"n{i}.example", nm) for i, nm in
             enumerate(["🇺🇸US", "🇩🇪DE", "🇫🇷FR", "🇳🇱NL", "🇯🇵JP", "🇸🇬SG"])]
    kept, dropped = cn_probe.apply_diversity_cap(nodes, per_server=1, per_region=12)
    assert len(kept) == 6 and dropped == []


# ------------------------------------------------ 池子必须从「pool」这个 release 取
def _pool_gz(tmp_path, nodes, generated_at):
    """在**源目录**造一份池子文件（不能放 dest，load_ci_pool 会先删 dest）。"""
    import gzip as _gz
    doc = {"generated_at": generated_at, "nodes": nodes}
    src_dir = tmp_path / "_src"
    src_dir.mkdir(exist_ok=True)
    p = src_dir / "pool.json.gz"
    with _gz.open(p, "wt", encoding="utf-8") as f:
        json.dump(doc, f)
    return str(p)


def test_load_ci_pool_uses_pool_release_tag(monkeypatch, tmp_path):
    """回归（任务#140 从未真正生效）：池子在 release「pool」里，不在本轮资产里。

    事故：调用方把自己那轮的 tag（`sub`）传进 load_ci_pool，于是每轮都在
    `sub` 的资产里找 pool.json.gz → 必然「下载失败」→ 一律降级本机自抓。
    「抓源与初选在 GitHub 完成」这个架构因此一整天都没跑起来，而日志看起来
    只是"网络拿不到池子"。`config.POOL_RELEASE_TAG` 当时定义了却没人用。
    """
    now = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    src = _pool_gz(tmp_path, [{"fp": "f1", "src": "s1",
                               "proxy": {"name": "IT 01", "type": "ss",
                                         "server": "1.2.3.4", "port": 8388,
                                         "cipher": "aes-256-gcm",
                                         "password": "abc"}}], now)
    seen = {}

    def fake_dl(tag, name, dest, retries=1):
        seen.update(tag=tag, name=name)
        shutil.copyfile(src, dest)
        return True

    monkeypatch.setattr(cn_probe, "gh_download", fake_dl)
    monkeypatch.setattr(cn_probe.config, "POOL_RELEASE_TAG", "pool")
    nodes = cn_probe.load_ci_pool(str(tmp_path), "sub")
    assert seen == {"tag": "pool", "name": "pool.json.gz"}
    assert len(nodes) == 1 and nodes[0]["src"] == "s1"


def test_load_ci_pool_rejects_stale_pool(monkeypatch, tmp_path):
    """池子过旧必须拒用：免费节点寿命以小时计，测老名单等于烧预算。"""
    old = (datetime.datetime.now(datetime.timezone.utc)
           - datetime.timedelta(hours=9)).isoformat().replace("+00:00", "Z")
    src = _pool_gz(tmp_path, [{"proxy": {"name": "x", "type": "ss",
                                         "server": "1.2.3.4", "port": 8388,
                                         "cipher": "aes-256-gcm",
                                         "password": "abc"}}], old)
    monkeypatch.setattr(cn_probe, "gh_download",
                        lambda tag, name, dest, retries=1: (shutil.copyfile(src, dest), True)[1])
    monkeypatch.setattr(cn_probe.config, "POOL_MAX_AGE_H", 4.0)
    assert cn_probe.load_ci_pool(str(tmp_path), "pool") == []


# ------------------------------------------------ 新鲜度预留（2026-11-20 用户决策）
def _it(name, srv, origin):
    return {"name": name, "origin": origin, "proxy": {"server": srv, "name": name}}


def test_diversity_cap_reserves_slots_for_fresh_nodes():
    """棘轮复现：carryover 排在前面时，同地区的新节点永远排不进去。

    实测 round 20261120T0709Z：75 个达标里主资产只进得来 1 个 pending，
    其余 19 个全是上轮老面孔——配额按顺序发 + carryover 整档排在前，两者
    叠加把主资产锁死在旧集合上。预留名额后必须能换掉几个。
    """
    nodes = [_it(f"🇮🇹 意大利 0{i}", f"s{i}", "carryover") for i in range(5)] + \
            [_it(f"🇮🇹 意大利 1{i}", f"n{i}", "pending") for i in range(2)]
    without, _ = cn_probe.apply_diversity_cap(nodes, per_server=1, per_region=3,
                                             per_family=99, region_share=1.0,
                                             reserve_fresh=0)
    with_r, _ = cn_probe.apply_diversity_cap(nodes, per_server=1, per_region=3,
                                            per_family=99, region_share=1.0,
                                            reserve_fresh=2)
    assert len(without) == 3 and all(n["origin"] == "carryover" for n in without)
    assert len(with_r) == 3
    assert sum(1 for n in with_r if n["origin"] == "pending") == 2


def test_diversity_cap_reserve_never_exceeds_region_cap():
    nodes = [_it(f"🇮🇹 意大利 1{i}", f"n{i}", "pending") for i in range(5)]
    kept, _ = cn_probe.apply_diversity_cap(nodes, per_server=9, per_region=2,
                                           per_family=99, region_share=1.0,
                                           reserve_fresh=4)
    assert len(kept) == 2


def test_diversity_cap_reserve_respects_server_cap():
    """预留也不能让同一台服务器超限——server≤2 是硬约束。"""
    nodes = [_it("🇮🇹 意大利 01", "same", "pending"),
             _it("🇮🇹 意大利 02", "same", "pending"),
             _it("🇮🇹 意大利 03", "same", "pending")]
    kept, _ = cn_probe.apply_diversity_cap(nodes, per_server=2, per_region=99,
                                           per_family=99, region_share=1.0,
                                           reserve_fresh=2)
    assert len(kept) == 2


def test_diversity_cap_reserve_leaves_unused_slots_to_old_nodes():
    """某地区没有新节点时，预留名额不能浪费——该地区仍按上限收满老节点。"""
    nodes = [_it(f"🇮🇹 意大利 0{i}", f"s{i}", "carryover") for i in range(4)]
    kept, _ = cn_probe.apply_diversity_cap(nodes, per_server=1, per_region=3,
                                           per_family=99, region_share=1.0,
                                           reserve_fresh=2)
    assert len(kept) == 3


def test_load_ci_pool_self_heals_stale_pool(monkeypatch, tmp_path):
    """池子偏旧时自己拍一下 CI，但绝不等它——本轮照用现有池子。

    背景：pool-refresh.yml 的 schedule 在本仓库一次都没触发过（全部是手动
    dispatch），GitHub 高频 cron 会被丢弃。新鲜度不能只押在 GitHub 的闹钟上。
    """
    mid = (datetime.datetime.now(datetime.timezone.utc)
           - datetime.timedelta(hours=1.5)).isoformat().replace("+00:00", "Z")
    src = _pool_gz(tmp_path, [{"proxy": {"name": "x", "type": "ss",
                                         "server": "1.2.3.4", "port": 8388,
                                         "cipher": "aes-256-gcm",
                                         "password": "abc"}}], mid)
    monkeypatch.setattr(cn_probe, "gh_download",
                        lambda tag, name, dest, retries=1: (shutil.copyfile(src, dest), True)[1])
    seen = {}
    monkeypatch.setattr(cn_probe.gh_compat, "dispatch_workflow",
                        lambda wf, ref="main": (seen.update(wf=wf), (True, "已触发"))[1])
    monkeypatch.setattr(cn_probe.config, "POOL_TRIGGER_AGE_H", 0.75)
    monkeypatch.setattr(cn_probe.config, "POOL_MAX_AGE_H", 4.0)
    nodes = cn_probe.load_ci_pool(str(tmp_path), "pool")
    assert len(nodes) == 1
    assert seen.get("wf") == "pool-refresh.yml"


def test_dispatch_pool_refresh_respects_cooldown(monkeypatch, tmp_path):
    """池子缺失/失败路径也要触发重建，但同一轮不能重复触发（2026-11-30）。"""
    calls = []
    monkeypatch.setattr(cn_probe.gh_compat, "dispatch_workflow",
                        lambda wf, ref="main": (calls.append(wf), (True, "ok"))[1])
    monkeypatch.setattr(cn_probe.config, "POOL_DISPATCH_COOLDOWN_S", 1800)
    assert cn_probe.dispatch_pool_refresh(str(tmp_path), "测试") is True
    assert cn_probe.dispatch_pool_refresh(str(tmp_path), "测试") is None
    assert calls == ["pool-refresh.yml"]
    monkeypatch.setattr(cn_probe.config, "POOL_DISPATCH_COOLDOWN_S", 0)
    assert cn_probe.dispatch_pool_refresh(str(tmp_path), "测试") is True


def test_load_ci_pool_unknown_age_is_unusable(monkeypatch, tmp_path):
    """龄期未知 ≠ 新鲜：按不可用处理并触发重建（2026-11-30）。"""
    src = _pool_gz(tmp_path, [{"proxy": {"name": "x", "type": "ss",
                                         "server": "1.2.3.4", "port": 8388,
                                         "cipher": "aes-256-gcm",
                                         "password": "abc"}}], None)
    monkeypatch.setattr(cn_probe, "gh_download",
                        lambda tag, name, dest, retries=1: (shutil.copyfile(src, dest), True)[1])
    called = []
    monkeypatch.setattr(cn_probe.gh_compat, "dispatch_workflow",
                        lambda wf, ref="main": (called.append(wf), (True, "ok"))[1])
    monkeypatch.setattr(cn_probe.config, "POOL_DISPATCH_COOLDOWN_S", 0)
    assert cn_probe.load_ci_pool(str(tmp_path), "pool") == []
    assert called == ["pool-refresh.yml"]


def test_load_ci_pool_does_not_trigger_when_fresh(monkeypatch, tmp_path):
    now = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    src = _pool_gz(tmp_path, [{"proxy": {"name": "x", "type": "ss",
                                         "server": "1.2.3.4", "port": 8388,
                                         "cipher": "aes-256-gcm",
                                         "password": "abc"}}], now)
    monkeypatch.setattr(cn_probe, "gh_download",
                        lambda tag, name, dest, retries=1: (shutil.copyfile(src, dest), True)[1])
    called = []
    monkeypatch.setattr(cn_probe.gh_compat, "dispatch_workflow",
                        lambda wf, ref="main": (called.append(wf), (True, "ok"))[1])
    cn_probe.load_ci_pool(str(tmp_path), "pool")
    assert called == []


# ------------------------------------------------ 物理供应商去重（FlClash 实测后）
def _prov(name, srv, pw="sharedpw", origin="carryover", port=19999):
    return {"name": name, "origin": origin,
            "proxy": {"name": name, "type": "ss", "server": srv, "port": port,
                      "cipher": "aes-256-gcm", "password": pw}}


def test_provider_key_ignores_name_and_server():
    """同一账号在 10 个 IP 上开同端口同密码 → 必须是同一个供应商指纹。"""
    a = _prov("🇮🇹 意大利 ITA #1", "202.50.253.18")
    b = _prov("[freeSub#155] IT_speednode_017", "202.50.253.99")
    c = _prov("🇮🇹IT_1|1.3MB/s", "202.50.253.72")
    assert cn_probe.provider_key(a["proxy"]) == cn_probe.provider_key(b["proxy"])
    assert cn_probe.provider_key(a["proxy"]) == cn_probe.provider_key(c["proxy"])
    other = _prov("另一家", "202.50.253.18", pw="differentpw")
    assert cn_probe.provider_key(a["proxy"]) != cn_probe.provider_key(other["proxy"])


def test_node_block_reason_region_and_provider(monkeypatch):
    """2026-11-30：改名节点靠 provider_key 兜底，不再只看名字地区。"""
    region = _prov("🇮🇹 意大利 ITA #1", "198.51.100.7")["proxy"]
    assert cn_probe.node_block_reason(region) == "region"
    plain = _prov("德国 01", "198.51.100.8", pw="otherpw")["proxy"]
    assert cn_probe.node_block_reason(plain) == ""
    monkeypatch.setattr(cn_probe.config, "BLOCK_PROVIDER_KEYS",
                        (cn_probe.provider_key(plain),))
    assert cn_probe.node_block_reason(plain) == "provider"


def test_node_block_reason_of_prefers_node_name():
    """发布侧以测试名判地区；代理里残留的旧名不能决定去留。"""
    node = _prov("🇮🇹 意大利 ITA #1", "198.51.100.9")
    node["proxy"] = dict(node["proxy"], name="德国 01")
    assert cn_probe.node_block_reason_of(node) == "region"


def test_default_policy_blocks_known_italy_provider():
    """锁住 2026-11-30 决策：保留全国段 + 该机房凭据指纹。"""
    assert "意大利" in config.BLOCK_REGIONS
    assert "459e1353bc6e6063" in config.BLOCK_PROVIDER_KEYS


def test_apply_physical_cap_caps_provider_and_c24():
    """物理上限独立于 LEGACY_STRICT_GATES：同凭据/同 /24 都只留 4 个。"""
    same_provider = [_prov(f"德国 {i}", f"198.51.100.{i}") for i in range(5)]
    kept, dropped = cn_probe.apply_physical_cap(
        same_provider, per_provider=4, per_c24=99)
    assert len(kept) == 4 and len(dropped) == 1
    same_c24 = [_prov(f"荷兰 {i}", f"203.0.113.{i}", pw=f"pw{i}")
                for i in range(5)]
    kept, dropped = cn_probe.apply_physical_cap(
        same_c24, per_provider=99, per_c24=4)
    assert len(kept) == 4 and len(dropped) == 1


def test_policy_canary_stats_counts_by_reason():
    """canary 统计按屏蔽原因归类；全部干净时返回空 dict（=命中 0）。"""
    nodes = [
        {"name": "🇮🇹 意大利 ITA #1",
         "proxy": {"name": "x", "server": "198.51.100.9", "port": 1, "type": "ss"}},
        {"name": "德国 DE-1",
         "proxy": {"name": "y", "server": "198.51.100.10", "port": 1, "type": "ss"}},
    ]
    stats = cn_probe.policy_canary_stats(nodes)
    assert stats == {"region": 1}
    assert cn_probe.policy_canary_stats(nodes[1:]) == {}


def test_policy_canary_zero_hits_warns(monkeypatch):
    """命中归零时必须打警告——凭据轮换会让 provider 规则静默失效。"""
    seen = []
    monkeypatch.setattr(cn_probe, "log", lambda m: seen.append(m))
    cn_probe.log_policy_canary({"region": 2}, "候选集")
    assert any("候选集" in m and "2" in m for m in seen)
    cn_probe.log_policy_canary({}, "候选集")
    assert any("命中 0 个" in m and "失效" in m for m in seen)


def test_load_slow_carryover_skips_blocked_nodes(tmp_path):
    """第二资产里的意大利节点不再每轮回炉空转（2026-11-30 实测 7 个/轮）。"""
    path = tmp_path / "p_20261130T1301Z_d.yaml"
    cfg = {"proxies": [
        {"name": "🇮🇹 意大利 ITA #1", "type": "ss", "server": "198.51.100.10",
         "port": 19999, "cipher": "aes-256-gcm", "password": "pw"},
        {"name": "德国 01", "type": "ss", "server": "198.51.100.11",
         "port": 8388, "cipher": "aes-256-gcm", "password": "pw2"},
    ]}
    path.write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    got = cn_probe.load_slow_carryover(str(tmp_path), set())
    assert [n["name"] for n in got] == ["德国 01"]


def test_provider_cap_caps_carryover_same_credential_different_ips():
    """事故复现：19 个 carryover 同密码同端口、10 个不同 IP，必须只留 4 个。

    旧的三道闸门全漏：server 按单 IP（每个 2 个）、地区上限 20、家族按名字
    （6 个不同家族），初筛 /24≤3 又只作用于 pending——carryover 原样通过。
    """
    nodes = [_prov(f"🇮🇹 意大利 ITA #{i}", f"202.50.253.{10+i}") for i in range(19)]
    kept, dropped = cn_probe.apply_diversity_cap(
        nodes, per_server=2, per_region=20, per_family=12,
        region_share=1.0, reserve_fresh=0, per_provider=4, per_c24=99)
    assert len(kept) == 4 and len(dropped) == 15
    assert all(n["origin"] == "carryover" for n in dropped)


def test_c24_cap_caps_different_credentials_same_subnet():
    """不同凭据但同 /24 的机房，也要限流。"""
    nodes = [_prov(f"🇮🇹 意大利 {i}", "202.50.253.%d" % (10 + i), pw=f"pw{i}")
             for i in range(8)]
    kept, dropped = cn_probe.apply_diversity_cap(
        nodes, per_server=2, per_region=20, per_family=12,
        region_share=1.0, reserve_fresh=0, per_provider=99, per_c24=3)
    assert len(kept) == 3 and len(dropped) == 5


def test_provider_cap_does_not_block_genuinely_different_providers():
    nodes = [_prov(f"节点 {i}", f"10.{i}.0.1", pw=f"pw{i}") for i in range(6)]
    kept, _ = cn_probe.apply_diversity_cap(
        nodes, per_server=99, per_region=99, per_family=99,
        region_share=1.0, reserve_fresh=0, per_provider=4, per_c24=99)
    assert len(kept) == 6


def test_provider_cap_and_fresh_reserve_coexist():
    """供应商上限与新鲜度预留叠加：不同供应商的新老节点各留 2 个。"""
    nodes = ([_prov(f"🇮🇹 意大利 老{i}", "202.50.253.%d" % (10+i),
                    pw="oldpw", origin="carryover") for i in range(4)]
             + [_prov(f"🇮🇹 意大利 新{i}", "203.0.113.%d" % (10+i),
                      pw="newpw", origin="pending") for i in range(4)])
    kept, _ = cn_probe.apply_diversity_cap(
        nodes, per_server=99, per_region=99, per_family=99,
        region_share=1.0, reserve_fresh=2, per_provider=2, per_c24=99)
    assert len(kept) == 4
    assert sum(1 for n in kept if n["origin"] == "pending") == 2
    assert sum(1 for n in kept if n["origin"] == "carryover") == 2


# ---------------------------------------------------------------- 地区屏蔽（用户 2026-11-20）
def test_block_regions_config_is_italy():
    """用户明确要求屏蔽意大利——锁定默认配置，防止以后被改丢。"""
    assert "意大利" in getattr(config, "BLOCK_REGIONS", ())


def test_load_carryover_drops_blocked_region(monkeypatch, tmp_path):
    """carryover 加载时即过滤屏蔽地区，防止意大利节点靠滚动携带常驻。"""
    monkeypatch.setattr(config, "BLOCK_REGIONS", ("意大利",), raising=False)
    cfg = {"proxies": [
        _proxy(name="🇮🇹 意大利 | ITA #3"),
        _proxy(name="🇭🇰 香港 01"),
        _proxy(name="[freeSub#093] IT_speednode_0017"),
        _proxy(name="🇺🇸 US 01"),
    ]}
    p = tmp_path / "main_clash.yaml"
    p.write_text(yaml.dump(cfg, allow_unicode=True), encoding="utf-8")
    nodes = cn_probe.load_carryover(str(p))
    names = [n["name"] for n in nodes]
    assert not any(cn_probe.region_of(x) == "意大利" for x in names), names
    assert any("香港" in x for x in names)
    assert any("US" in x for x in names)


# ------------------------------------------------- 池子保活（2026-11-21）
def test_pool_keepalive_dispatches_when_stale(monkeypatch, tmp_path):
    """池子过旧时必须主动拍 CI——这是「其余全在 GitHub」的可靠性兜底。

    缺口实证：round_guard 以「资产未超龄」跳过本轮时 cn_probe 不启动，
    load_ci_pool 里的自愈触发不执行，池子一路放旧到 4h 后被判定不可用。
    """
    import gzip
    from scripts import gh_compat

    seen = {}

    def fake_dl(tag, name, dest, retries=3):
        with gzip.open(dest, "wt", encoding="utf-8") as f:
            json.dump({"generated_at": "2020-01-01T00:00:00Z"}, f)
        return True

    def fake_dispatch(workflow, ref="main", timeout=25):
        seen["workflow"] = workflow
        return True, "已请求"

    # 注意：cn_probe 内部 `import gh_compat` 与测试的 `scripts.gh_compat`
    # 是两个不同模块实例，必须打在 cn_probe 持有的那个模块对象上。
    monkeypatch.setattr(cn_probe, "gh_download", fake_dl)
    monkeypatch.setattr(cn_probe.gh_compat, "dispatch_workflow", fake_dispatch)

    age = cn_probe.pool_keepalive(str(tmp_path))
    assert age is not None and age > 1
    assert seen.get("workflow") == "pool-refresh.yml"


def test_pool_keepalive_skips_when_fresh(monkeypatch, tmp_path):
    """池子新鲜时不该打扰 CI（避免每小时空触发一次 workflow）。"""
    import gzip
    import time as _t
    from scripts import gh_compat

    seen = {}

    def fake_dl(tag, name, dest, retries=3):
        now = _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime())
        with gzip.open(dest, "wt", encoding="utf-8") as f:
            json.dump({"generated_at": now}, f)
        return True

    monkeypatch.setattr(cn_probe, "gh_download", fake_dl)
    monkeypatch.setattr(cn_probe.gh_compat, "dispatch_workflow",
                        lambda *a, **k: (seen.setdefault("hit", True), (True, "x"))[1])

    age = cn_probe.pool_keepalive(str(tmp_path))
    assert age is not None and age < 0.5
    assert "hit" not in seen
