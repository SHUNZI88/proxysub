"""多渠道搜集（Telegram / 网页 / 静态源）与 vless 解析的回归测试。

通过 monkeypatch ``channels.requests.get`` 模拟外部抓取，避免真实网络请求。
另 mock ``net_safety.socket.getaddrinfo`` 返回公网 IP，使 SSRF 落点校验
（安全评估 F1）在测试中放行这些示例主机——校验逻辑本身由
``tests/test_net_safety.py`` 专项覆盖。
"""

import os

import pytest
import yaml

import channels
import common
import net_safety
from safe_io import save_json


def _write_channels(tmp_path, payload):
    save_json(str(tmp_path / channels.CHANNELS_FILE), payload)


class FakeResp:
    def __init__(self, text, status=200):
        self.status_code = status
        self.text = text
        self.content = text.encode("utf-8")
        self.encoding = "utf-8"
        self.apparent_encoding = "utf-8"


def _proxies_yaml(n=25):
    proxies = [
        {"name": f"n{i}", "type": "trojan", "server": f"1.2.{i}.4", "port": 443,
         "password": "pw", "sni": "example.com"}
        for i in range(n)
    ]
    return yaml.safe_dump({"proxies": proxies}, allow_unicode=True)


TG_HTML = """
<div class="tgme_widget_message_text">
免费节点订阅：https://raw.githubusercontent.com/foo/bar/main/clash.yaml
备用：https://example.com/sub/abc123
vless://uuid-1@1.1.1.1:443?encryption=none&security=reality&pbk=PUBKEY123&sid=01#HK节点
vmess://eyJhZGQiOiIyLjIuMi4yIn0=
</div>
"""

WEB_HTML = """
<html><body>
推荐订阅：https://raw.githubusercontent.com/baz/qux/master/mihomo.yaml
还有这个 https://proxy-site.net/api/v2ray
trojan://pass@3.3.3.3:443?sni=host.com#TJ
</body></html>
"""


@pytest.fixture
def fake_get(monkeypatch):
    # SSRF 落点校验的 DNS 解析：测试主机一律返回公网 IP（真实校验见
    # tests/test_net_safety.py）
    monkeypatch.setattr(
        net_safety.socket, "getaddrinfo",
        lambda host, *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 0))])

    def _get(url, timeout=None, headers=None, **kw):
        # **kw 吸收 safe_http_get 传入的 allow_redirects=False
        if "/s/" in url:
            return FakeResp(TG_HTML)
        if "blog.example.com" in url:
            return FakeResp(WEB_HTML)
        if "example.com/sub" in url:
            return FakeResp("not a sub", status=200)  # 节点不足，应被拒
        if "proxy-site.net" in url:
            return FakeResp("nope", status=200)  # 节点不足，应被拒
        if "raw.githubusercontent" in url or url.endswith(".yaml"):
            return FakeResp(_proxies_yaml(25))
        return FakeResp("nf", status=404)
    monkeypatch.setattr(channels.requests, "get", _get)


# ---------------- URL 归一化 / 判定 ----------------

def test_norm_url_github_blob_to_raw():
    u = channels._norm_url("https://github.com/owner/repo/blob/main/clash.yaml")
    assert u == "https://raw.githubusercontent.com/owner/repo/main/clash.yaml"
    # 去尾部标点
    assert channels._norm_url("https://x.com/a.yaml。") == "https://x.com/a.yaml"
    # 非 http 返回 None
    assert channels._norm_url("ftp://x") is None


def test_looks_like_sub_heuristics():
    assert channels._looks_like_sub("https://raw.githubusercontent.com/a/b/main/clash.yaml")
    assert channels._looks_like_sub("https://sub.x.com/api/v2ray")
    assert channels._looks_like_sub("https://x.com/clash/config.yaml")
    assert not channels._looks_like_sub("https://example.com/about")
    assert not channels._looks_like_sub("https://x.com/photo.jpg")


def test_sub_signature_high_confidence():
    """订阅签名：带随机 token 的固定路径形态，应直接判为订阅端点。"""
    sig_urls = (
        "https://panel.example.com/api/v1/client/subscribe?token=abc123def4567890abcd",
        "https://a.b.com/index.php/api/v1/client/subscribe?token=0123456789abcdef0123",
        "https://x.com/link/AbC123?clash=1",
        "https://x.com/s/0123456789abcdef0123456789abcdef",
        "https://x.com/sub/0123456789abcdef0123456789abcdef",
    )
    for url in sig_urls:
        # 直接断言签名正则本身，避免被 SUB_PATH_RE 的关键词兜底掩盖失配
        assert channels.SUB_SIGNATURE_RE.search(url), url
        assert channels._looks_like_sub(url), url
    # 反例：token 形态不成立、参数不是订阅形态、普通页面
    for url in (
        "https://panel.example.com/p/get/page",
        "https://x.com/link/abc?other=1",
        "https://e.com/s/nothex",
        "https://e.com/about",
    ):
        assert not channels._looks_like_sub(url), url


def test_extract_sub_and_nodes():
    subs, nodes = channels._extract_sub_and_nodes(TG_HTML)
    assert "https://raw.githubusercontent.com/foo/bar/main/clash.yaml" in subs
    assert "https://example.com/sub/abc123" in subs
    assert any(n.startswith("vless://") for n in nodes)
    assert any(n.startswith("vmess://") for n in nodes)


# ---------------- vless 解析 ----------------

def test_parse_vless_uri_reality():
    uri = "vless://uuid-1@1.1.1.1:443?encryption=none&security=reality&pbk=PUBKEY123&sid=01&sni=host.com&fp=chrome#HK节点"
    p = common._parse_vless_uri(uri)
    assert p is not None
    assert p["type"] == "vless"
    assert p["server"] == "1.1.1.1" and p["port"] == 443
    assert p["uuid"] == "uuid-1"
    assert p["tls"] is True
    assert p["sni"] == "host.com"
    assert p["reality-opts"]["public-key"] == "PUBKEY123"
    assert p["reality-opts"]["short-id"] == "01"
    assert p["name"] == "HK节点"


def test_parse_subscription_text_parses_vless_line():
    uri = "vless://uuid-2@2.2.2.2:8443?security=reality&pbk=KEY#test"
    out = common.parse_subscription_text(uri)
    assert len(out) == 1 and out[0]["type"] == "vless"


# ---------------- 渠道发现（mock） ----------------

def test_discover_telegram_adds_candidate_and_nodes(tmp_path, fake_get, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _write_channels(tmp_path, {"enabled": True, "telegram": ["FreeNodes"], "web": [], "static_sources": []})
    sources = {"official": [], "removed": [], "deny_repos": []}
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert "https://raw.githubusercontent.com/foo/bar/main/clash.yaml" in cands["candidates"]
    assert rep["telegram"]["added"]
    assert rep["nodes_collected"] >= 1
    # 原始节点链接应写入 collected_nodes.txt
    assert os.path.exists(channels.COLLECTED_NODES_FILE)
    with open(channels.COLLECTED_NODES_FILE, encoding="utf-8") as f:
        txt = f.read()
    assert "vless://" in txt and "vmess://" in txt
    # 节点不足的候选（example.com/sub）应被拒
    assert "https://example.com/sub/abc123" in rep["telegram"]["rejected"]


def test_discover_web_adds_candidate(tmp_path, fake_get, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _write_channels(tmp_path, {"enabled": True, "telegram": [], "web": ["https://blog.example.com/nodes"], "static_sources": []})
    sources = {"official": [], "removed": [], "deny_repos": []}
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert "https://raw.githubusercontent.com/baz/qux/master/mihomo.yaml" in cands["candidates"]
    assert rep["web"]["added"]


def test_discover_channels_discovery_off(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PROXYSUB_DISCOVERY", "0")
    _write_channels(tmp_path, {"enabled": True, "telegram": ["X"], "web": [], "static_sources": []})
    sources = {"official": [], "removed": [], "deny_repos": []}
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert rep["telegram"] == {}
    assert "X" not in cands["candidates"]


def test_static_sources_promoted_to_official(tmp_path, fake_get, monkeypatch):
    monkeypatch.chdir(tmp_path)
    static_url = "https://raw.githubusercontent.com/static/feed/main/clash.yaml"
    _write_channels(tmp_path, {"enabled": True, "telegram": [], "web": [], "static_sources": [static_url]})
    sources = {"official": [], "removed": [], "deny_repos": []}
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert static_url in rep["static_added"]
    assert any(s.get("url") == static_url and s.get("origin") == "static_channel" for s in sources["official"])


def test_discover_web_prefers_probable_subs_under_junk_flood(tmp_path, fake_get, monkeypatch):
    """页面含大量误判链接时：高优先链接仍在送检名额内，且送检总数有界（并发防长尾）。"""
    monkeypatch.chdir(tmp_path)
    junk = "\n".join(f"https://junk{i:02d}.example.com/api/v2ray" for i in range(20))
    page = ("<html><body>" + junk
            + "\nhttps://raw.githubusercontent.com/baz/qux/master/mihomo.yaml"
            + "</body></html>")
    _write_channels(tmp_path, {"enabled": True, "telegram": [],
                               "web": ["https://seed.example.com/nodes"],
                               "static_sources": []})
    calls = {"junk": 0}
    orig_get = channels.requests.get

    def _get(url, *a, **kw):
        if "seed.example.com" in url:
            return FakeResp(page)
        if "junk" in url:
            calls["junk"] += 1
            return FakeResp("nope", status=200)
        return orig_get(url, *a, **kw)

    monkeypatch.setattr(channels.requests, "get", _get)
    sources = {"official": [], "removed": [], "deny_repos": []}
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert "https://raw.githubusercontent.com/baz/qux/master/mihomo.yaml" in cands["candidates"]
    assert rep["web"]["added"]
    assert calls["junk"] <= channels.CHANNEL_WEB_VALIDATE_MAX


def test_candidate_priority_orders_signature_then_ext_then_other():
    sig = channels._candidate_priority(
        "https://panel.example.com/api/v1/client/subscribe?token=abc123def4567890abcd")
    ym = channels._candidate_priority("https://raw.githubusercontent.com/a/b/main/clash.yaml")
    other = channels._candidate_priority("https://fonts.googleapis.com/css2")
    assert sig < ym < other


def test_recently_removed_and_deny_respected(tmp_path, fake_get, monkeypatch):
    monkeypatch.chdir(tmp_path)
    removed_url = "https://raw.githubusercontent.com/foo/bar/main/clash.yaml"
    _write_channels(tmp_path, {"enabled": True, "telegram": ["FreeNodes"], "web": [], "static_sources": []})
    sources = {
        "official": [],
        "removed": [{"url": removed_url, "reason": "x", "date": "2099-01-01"}],
        "deny_repos": [],
    }
    cands = {"candidates": {}, "rejected": {}}
    channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    # 该 URL 在 removed 冷却期内，不应被重新收录
    assert removed_url not in cands["candidates"]


# ---------------- 同仓变体去重 ----------------

def test_repo_of_any_forms():
    assert channels._repo_of_any(
        "https://raw.githubusercontent.com/Foo/Bar/main/x.yaml") == "foo/bar"
    assert channels._repo_of_any(
        "https://github.com/Foo/Bar/blob/main/x.yaml") == "foo/bar"
    assert channels._repo_of_any("https://github.com/foo/bar.git") == "foo/bar"
    # 独立站 / 非 GitHub 页不参与同仓判定
    assert channels._repo_of_any("https://clashnodefree.com/sub/clash.yml") is None
    assert channels._repo_of_any("https://gist.github.com/a/b") is None


def test_same_repo_variant_rejected_in_web(tmp_path, fake_get, monkeypatch):
    """同 owner/repo 的路径变体（/HEAD/、list.yml）不得占用候选名额。"""
    monkeypatch.chdir(tmp_path)
    official_url = "https://raw.githubusercontent.com/baz/qux/main/mihomo.yaml"
    page = (
        "<html><body>"
        "https://raw.githubusercontent.com/baz/qux/HEAD/mihomo.yaml\n"
        "https://raw.githubusercontent.com/baz/qux/master/list.yml\n"
        "https://raw.githubusercontent.com/brandnew/repo/main/clash.yaml\n"
        "</body></html>"
    )
    _write_channels(tmp_path, {"enabled": True, "telegram": [],
                               "web": ["https://seed2.example.com/nodes"],
                               "static_sources": []})
    orig_get = channels.requests.get

    def _get(url, *a, **kw):
        if "seed2.example.com" in url:
            return FakeResp(page)
        return orig_get(url, *a, **kw)

    monkeypatch.setattr(channels.requests, "get", _get)
    sources = {"official": [{"url": official_url, "origin": "manual"}],
               "removed": [], "deny_repos": []}
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)

    head = "https://raw.githubusercontent.com/baz/qux/HEAD/mihomo.yaml"
    lyml = "https://raw.githubusercontent.com/baz/qux/master/list.yml"
    rej = rep["web"]["rejected"]
    assert rej[head].startswith("same_repo:")
    assert rej[lyml].startswith("same_repo:")
    assert head not in cands["candidates"] and lyml not in cands["candidates"]
    # 真正的新仓仍应被收录
    assert "https://raw.githubusercontent.com/brandnew/repo/main/clash.yaml" in cands["candidates"]


def test_static_same_repo_variant_rejected(tmp_path, fake_get, monkeypatch):
    monkeypatch.chdir(tmp_path)
    base = "https://raw.githubusercontent.com/static/feed/main/clash.yaml"
    dup = "https://raw.githubusercontent.com/static/feed/HEAD/clash.yaml"
    _write_channels(tmp_path, {"enabled": True, "telegram": [], "web": [],
                               "static_sources": [base, dup]})
    sources = {"official": [], "removed": [], "deny_repos": []}
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert base in rep["static_added"]
    assert rep["static_rejected"][dup].startswith("same_repo:")


def test_same_repo_check_can_be_disabled(tmp_path, fake_get, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(channels, "CHANNEL_SKIP_SAME_REPO", False)
    base = "https://raw.githubusercontent.com/x/y/main/clash.yaml"
    dup = "https://raw.githubusercontent.com/x/y/HEAD/clash.yaml"
    _write_channels(tmp_path, {"enabled": True, "telegram": [], "web": [],
                               "static_sources": [base, dup]})
    sources = {"official": [], "removed": [], "deny_repos": []}
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert dup in rep["static_added"]


def test_repo_of_any_mirror_wrapped_and_false_positives():
    """镜像/代理前缀包装的 GitHub URL 也要识别出 owner/repo；相似域名不算。"""
    assert channels._repo_of_any(
        "https://ghfast.top/https://raw.githubusercontent.com/free18/v2ray/refs/heads/main/v.txt"
    ) == "free18/v2ray"
    assert channels._repo_of_any(
        "https://ghproxy.net/https://github.com/Foo/Bar/blob/main/x.yaml"
    ) == "foo/bar"
    assert channels._repo_of_any("https://gist.github.com/a/b") is None
    assert channels._repo_of_any("https://notgithub.com/a/b") is None


def test_same_repo_mirror_and_pending_candidate_variants_rejected(tmp_path, fake_get, monkeypatch):
    """镜像包装 URL 与在试候选的同仓变体都不得再占候选名额；同页同仓只留一条。"""
    monkeypatch.chdir(tmp_path)
    official_url = "https://raw.githubusercontent.com/baz/qux/main/mihomo.yaml"
    pending_url = "https://raw.githubusercontent.com/brandnew/repo/main/clash.yaml"
    mirror = "https://ghfast.top/https://raw.githubusercontent.com/baz/qux/refs/heads/main/mihomo.yaml"
    variant = "https://raw.githubusercontent.com/brandnew/repo/HEAD/variant.txt"
    fresh_a = "https://raw.githubusercontent.com/fresh/one/main/a.yaml"
    fresh_b = "https://raw.githubusercontent.com/fresh/one/HEAD/b.yaml"
    page = "<html><body>" + "\n".join([mirror, variant, fresh_a, fresh_b]) + "</body></html>"
    _write_channels(tmp_path, {"enabled": True, "telegram": [],
                               "web": ["https://seed3.example.com/nodes"],
                               "static_sources": []})
    orig_get = channels.requests.get

    def _get(url, *a, **kw):
        if "seed3.example.com" in url:
            return FakeResp(page)
        return orig_get(url, *a, **kw)

    monkeypatch.setattr(channels.requests, "get", _get)
    sources = {"official": [{"url": official_url, "origin": "manual"}],
               "removed": [], "deny_repos": []}
    cands = {"candidates": {pending_url: {"origin": "channel_web", "runs": 1}}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)

    rej = rep["web"]["rejected"]
    assert rej[mirror].startswith("same_repo:")
    assert rej[variant].startswith("same_repo:")
    assert mirror not in cands["candidates"] and variant not in cands["candidates"]
    # 同页两条同仓 URL 只收录一条，另一条记 same_repo
    assert (fresh_a in cands["candidates"]) != (fresh_b in cands["candidates"])
    loser = fresh_b if fresh_a in cands["candidates"] else fresh_a
    assert rej[loser].startswith("same_repo:")


def test_denied_matches_mirror_and_page_forms():
    assert channels._denied(
        {"foo/bar"}, "https://ghfast.top/https://raw.githubusercontent.com/Foo/Bar/main/x.yaml")
    assert channels._denied({"foo/bar"}, "https://github.com/foo/bar")
    assert not channels._denied({"foo/bar"}, "https://gist.github.com/foo/bar")


def test_static_source_overrides_removed_cooldown(tmp_path, fake_get, monkeypatch):
    """显式写入 static_sources 的可信源不受 30 天淘汰冷却限制；转正后清掉 removed 记录。"""
    monkeypatch.chdir(tmp_path)
    url = "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml"
    _write_channels(tmp_path, {"enabled": True, "telegram": [], "web": [], "static_sources": [url]})
    sources = {
        "official": [],
        "removed": [{"url": url, "reason": "zero_real_ok:4runs", "date": "2099-01-01", "mv": 3}],
        "deny_repos": [],
    }
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert url in rep["static_added"]
    assert any(s.get("url") == url and s.get("origin") == "static_channel"
               for s in sources["official"])
    assert all(r.get("url") != url for r in sources["removed"])


def test_static_source_cooldown_override_still_validates(tmp_path, fake_get, monkeypatch):
    """覆盖冷却后仍要过节点数校验；失败记原因并保留 removed 记录。"""
    monkeypatch.chdir(tmp_path)
    url = "https://example.com/sub/abc123"  # fake_get 返回节点不足的内容
    _write_channels(tmp_path, {"enabled": True, "telegram": [], "web": [], "static_sources": [url]})
    sources = {
        "official": [],
        "removed": [{"url": url, "reason": "zero_real_ok:4runs", "date": "2099-01-01", "mv": 3}],
        "deny_repos": [],
    }
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert url not in rep["static_added"]
    assert rep["static_rejected"][url].startswith("nodes=")
    assert sources["official"] == []
    assert any(r.get("url") == url for r in sources["removed"])


def test_static_source_skip_reasons_recorded(tmp_path, fake_get, monkeypatch):
    """已在正式源 / deny_repos 命中的静态源也要留下原因，不再静默跳过。"""
    monkeypatch.chdir(tmp_path)
    official_url = "https://raw.githubusercontent.com/baz/qux/master/mihomo.yaml"
    denied_url = "https://raw.githubusercontent.com/evil/feed/main/clash.yaml"
    _write_channels(tmp_path, {"enabled": True, "telegram": [], "web": [],
                               "static_sources": [official_url, denied_url]})
    sources = {"official": [{"url": official_url, "origin": "manual"}],
               "removed": [], "deny_repos": ["evil/feed"]}
    cands = {"candidates": {}, "rejected": {}}
    rep = channels.discover_channels(sources, cands, common.parse_subscription_text, print)
    assert rep["static_rejected"][official_url] == "already_official"
    assert rep["static_rejected"][denied_url] == "denied"
    assert rep["static_added"] == []
