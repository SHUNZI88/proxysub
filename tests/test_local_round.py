"""scripts/local_round.py 纯函数测试（2026-11-30）。

只测「池子过旧时是否等待 CI 重建」这一新增决策，不启动 cn_probe：
2026-11-30 实证 01:00 计划关机、07:30 开机，07:37 首轮池龄 5.28h，
cn_probe 立即判旧并降级本机自抓。
"""

import hashlib
import json

from scripts import local_round


def _write_report(tmp_path, **fields):
    (tmp_path / "verification_report.json").write_text(
        json.dumps(fields, ensure_ascii=False), encoding="utf-8")


def test_online_main_asset_problem_missing_and_empty(monkeypatch, tmp_path):
    _write_report(tmp_path, main_assets=["p_ab_c.yaml"])
    monkeypatch.setattr(local_round.cn_probe.gh_compat, "release_assets",
                        lambda tag: [])
    assert "为空" in local_round.online_main_asset_problem(str(tmp_path))
    monkeypatch.setattr(local_round.cn_probe.gh_compat, "release_assets",
                        lambda tag: [{"name": "other.yaml", "size": 7}])
    assert "缺失" in local_round.online_main_asset_problem(str(tmp_path))


def test_online_main_asset_problem_size_and_digest(monkeypatch, tmp_path):
    local = tmp_path / "verified_clash.yaml"
    local.write_text("payload", encoding="utf-8")
    _write_report(tmp_path, main_assets=["p_ab_c.yaml"])
    good = {"name": "p_ab_c.yaml", "size": 7,
            "digest": "sha256:" + hashlib.sha256(b"payload").hexdigest()}
    monkeypatch.setattr(local_round.cn_probe.gh_compat, "release_assets",
                        lambda tag: [good])
    assert local_round.online_main_asset_problem(str(tmp_path)) == ""
    bad = dict(good, digest="sha256:" + "0" * 64)
    monkeypatch.setattr(local_round.cn_probe.gh_compat, "release_assets",
                        lambda tag: [bad])
    assert "摘要" in local_round.online_main_asset_problem(str(tmp_path))


def test_online_main_asset_problem_reports_missing_list(monkeypatch, tmp_path):
    _write_report(tmp_path, main_assets=[], main_assets_missing=["p_ab_c.yaml"])
    assert "缺失" in local_round.online_main_asset_problem(str(tmp_path))


def test_stale_pool_wait_only_when_older_than_max():
    assert local_round.stale_pool_wait_s(None, max_age_h=4.0, wait_s=90) == 0
    assert local_round.stale_pool_wait_s(3.99, max_age_h=4.0, wait_s=90) == 0
    assert local_round.stale_pool_wait_s(4.0, max_age_h=4.0, wait_s=90) == 0
    assert local_round.stale_pool_wait_s(5.28, max_age_h=4.0, wait_s=90) == 90


def test_stale_pool_wait_disabled_by_zero_wait():
    assert local_round.stale_pool_wait_s(5.28, max_age_h=4.0, wait_s=0) == 0
    assert local_round.stale_pool_wait_s(5.28, max_age_h=0, wait_s=90) == 0


# ---- CI 心跳（2026-11-30）--------------------------------------------------
# 背景：pending_probe.json 停更 15.8h 无人发现（当天两个定时槽都没响），
# 池子保活正常触发掩盖了主链已死。阈值/冷却见 config.CI_HANDOFF_STALE_H /
# CI_HANDOFF_COOLDOWN_H。

def test_ci_handoff_triggers_when_stale(monkeypatch, tmp_path):
    monkeypatch.setattr(local_round, "ci_handoff_age_h", lambda: 15.81)
    calls = []

    def fake_dispatch(name):
        calls.append(name)
        return True, "OK"

    monkeypatch.setattr(local_round.cn_probe.gh_compat, "dispatch_workflow",
                        fake_dispatch)
    out = local_round.ci_handoff_keepalive(str(tmp_path), now_h=1000.0)
    assert calls == ["daily-update.yml"]
    assert "补触发" in out and "成功" in out


def test_ci_handoff_skips_fresh_and_respects_cooldown(monkeypatch, tmp_path):
    monkeypatch.setattr(local_round, "ci_handoff_age_h", lambda: 2.0)
    calls = []
    monkeypatch.setattr(local_round.cn_probe.gh_compat, "dispatch_workflow",
                        lambda name: calls.append(name) or (True, "OK"))
    assert "正常" in local_round.ci_handoff_keepalive(str(tmp_path), now_h=1.0)
    assert calls == []
    # 过旧但 0.5h 前刚触发过（冷却 3h）→ 不再触发
    monkeypatch.setattr(local_round, "ci_handoff_age_h", lambda: 15.0)
    (tmp_path / "ci_handoff_dispatch.json").write_text(
        json.dumps({"ts_epoch_h": 1000.5}), encoding="utf-8")
    out = local_round.ci_handoff_keepalive(str(tmp_path), now_h=1001.0)
    assert "冷却中" in out and calls == []


def test_ci_handoff_disabled_and_publish_off(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(local_round.cn_probe.gh_compat, "dispatch_workflow",
                        lambda name: calls.append(name) or (True, "OK"))
    monkeypatch.setattr(local_round.cn_probe.config, "CI_HANDOFF_STALE_H", 0.0)
    assert "关闭" in local_round.ci_handoff_keepalive(str(tmp_path), now_h=1.0)
    monkeypatch.setattr(local_round.cn_probe.config, "CI_HANDOFF_STALE_H", 9.0)
    monkeypatch.setattr(local_round, "_ci_publish_enabled", lambda: False)
    assert "人为关闭" in local_round.ci_handoff_keepalive(str(tmp_path), now_h=1.0)
    assert calls == []
