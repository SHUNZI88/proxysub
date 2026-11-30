"""GitHub Actions workflow 静态契约（2026-11-30）。

背景：Tests 的 paths 原先不含 .github/workflows/**，11-27 一次只改
daily-update.yml 的提交没有触发任何测试；而 workflow 里的发布清单、
重试、权限都属于「坏了就静默停更」的关键路径。这里不引入第三方
actionlint（供应链面），只锁定三件事：

  * 所有 workflow 都是可解析的 YAML，且每个 job 有 runs-on；
  * daily-update 的发布清单永远只含 candidates_*/pending_*，绝不覆盖
    本机实测的 p_* 主资产（2026-11-24「宁旧勿劣」决策）；
  * release 上传有重试、daily-update 会主动补 pool-refresh（夜间保鲜）。
"""

from pathlib import Path

import yaml

WF_DIR = Path(__file__).resolve().parent.parent / ".github" / "workflows"


def _load(name: str) -> dict:
    with open(WF_DIR / name, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _text(name: str) -> str:
    return (WF_DIR / name).read_text(encoding="utf-8")


def _on(doc: dict):
    # PyYAML 按 YAML 1.1 把未加引号的 on 解析成布尔 True
    return doc.get("on", doc.get(True))


def test_all_workflows_parse_and_have_runs_on():
    files = sorted(WF_DIR.glob("*.yml"))
    assert files, "没有找到任何 workflow"
    for p in files:
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        assert isinstance(doc, dict), p.name
        jobs = doc.get("jobs")
        assert isinstance(jobs, dict) and jobs, p.name
        for job_name, job in jobs.items():
            assert isinstance(job, dict), (p.name, job_name)
            assert job.get("runs-on"), f"{p.name}:{job_name} 缺 runs-on"


def test_tests_workflow_triggers_on_workflow_changes():
    """workflow-only 提交也必须跑测试（至少 YAML 契约与既有 1000+ 用例）。"""
    paths = _on(_load("tests.yml"))["push"]["paths"]
    assert ".github/workflows/**" in paths


def test_daily_update_publish_list_never_covers_main_assets():
    """CI 只能用 candidates/pending；p_* 主资产只由本机实测更新。"""
    text = _text("daily-update.yml")
    assert "files=()" in text
    block = text.split("files=()", 1)[1].split("# 订阅内容在场检查", 1)[0]
    assert "candidates_*" in block and "pending_*" in block
    assert "p_*" not in block
    assert "verification_report" not in block


def test_release_uploads_have_retry():
    """瞬时 5xx 曾让池子断档 3.2h；上传必须有有限重试，不能单次失败即放弃。"""
    pool = _text("pool-refresh.yml")
    assert "gh release upload" in pool
    assert "for i in 1 2 3" in pool
    daily = _text("daily-update.yml")
    assert 'gh release upload "$tag" --clobber "${files[@]}"' in daily
    assert "for i in 1 2 3" in daily


def test_pool_refresh_follows_daily_update_completion():
    """夜间本机离线时，由 GitHub 侧在 daily-update 完成后自动刷新池子。

    2026-11-30：采用 workflow_run（无需 token、无 dispatch API 失败面），
    不再在 publish job 里用 GITHUB_TOKEN dispatch（两者同时启用会重复触发，
    且 actions:write 扩大发布 token 权限面）。
    """
    pool = _load("pool-refresh.yml")
    triggers = _on(pool)
    runs = triggers.get("workflow_run")
    assert isinstance(runs, dict), "pool-refresh 缺 workflow_run 触发器"
    assert runs.get("types") == ["completed"]
    assert "main" in (runs.get("branches") or [])
    # 上游名称必须与 daily-update 的 name: 完全一致，否则 GitHub 静默不触发
    assert runs.get("workflows") == [_load("daily-update.yml")["name"]]
    daily_text = _text("daily-update.yml")
    assert "gh workflow run pool-refresh.yml" not in daily_text
    perms = _load("daily-update.yml")["jobs"]["publish"]["permissions"]
    assert "actions" not in perms
    # 链过来时不跟随「别人手工点的」上游 run（public 仓库任何人都能 dispatch）
    guard = str(pool["jobs"]["refresh"].get("if") or "")
    assert "workflow_run.event != 'workflow_dispatch'" in guard
    assert "cancelled" in guard


def test_trigger_contracts_locked():
    """自动入口是这条管线最脆弱的一环：cron 表达式与 dispatch 类型不许被顺手删改。"""
    d = _on(_load("daily-update.yml"))
    assert d["schedule"] == [{"cron": "17 4,10,16,22 * * *"}]
    assert d["repository_dispatch"]["types"] == ["external-trigger"]
    assert "workflow_dispatch" in d
    p = _on(_load("pool-refresh.yml"))
    assert p["schedule"] == [{"cron": "8,28,48 * * * *"}]
    assert p["repository_dispatch"]["types"] == ["pool-refresh"]
    assert "workflow_dispatch" in p


def test_daily_publish_job_contract():
    """发布 job 的依赖/权限/主资产所有权判据/latest 复位，一个都不能被顺手摘掉。"""
    daily = _load("daily-update.yml")
    pub = daily["jobs"]["publish"]
    assert pub["needs"] == "update"
    assert pub["permissions"]["contents"] == "write"
    text = _text("daily-update.yml")
    assert "scripts/verification_fresh.py" in text          # 主资产归属判据
    assert 'gh release edit "$tag" --latest' in text        # 2026-11-20 404 事故的复位闸门


def test_anti_crawl_corrupt_config_fails_not_skips():
    """anti_crawl.json 损坏必须让发布红，而不是与「故意关闭」共用一条静默跳过路径。

    旧写法 JSON 解析失败与 enabled=false 都走 exit 1 → exit 0：整轮 CI 全绿
    却什么都没发布，且本机 CI 心跳会每 3h 空转补触发。rc=2 损坏=失败、
    rc=1 关闭=跳过的分诊是 ci_handoff_keepalive 的前提。
    """
    text = _text("daily-update.yml")
    assert 'if [ "$rc" -eq 2 ]' in text
    assert "sys.exit(2)" in text


def test_pool_refresh_uses_locked_install():
    """pool-refresh 是候选池的供应链入口，不能是唯一装未锁定依赖的 workflow。"""
    text = _text("pool-refresh.yml")
    assert "pip install --require-hashes -r requirements.lock" in text


def test_pip_audit_covers_installed_env():
    """pip-audit 必须审实际安装的环境，而不是重新解析另一组版本。"""
    text = _text("tests.yml")
    run_block = text.split("- name: Dependency audit", 1)[1].split("- name:", 1)[0]
    # 只锁 run: 段里的实际命令；注释里可以提旧写法（讲清楚为什么改）
    run_cmd = run_block.split("run: |", 1)[1]
    assert "pip-audit -r requirements.txt" not in run_cmd
    assert "python -m pip_audit --skip-editable" in run_cmd
