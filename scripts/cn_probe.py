#!/usr/bin/env python3
"""中国出口节点实测（沙箱侧）——Phase 1 核心工作者。

定时任务（北京 01:18/07:18/13:18/19:18 四轮，cron 看门狗每 2h 巡检保活；
等不到新轮次顺延、不丢失）启动本脚本：

  1. 自检：沙箱自身网络必须直连可用（否则节点全挂是冤枉的）；
  2. 下载 CI 交接文档 pending_probe.json / pending_rescue.json，按
     round_id 与上轮报告 tested_round 做**轮次闸门**：新轮次立即测
     （文档只是节点清单，活性由实时拨测决定，年龄不是新鲜信号）；
     已测过则轮询等待新轮次至多 --max-wait 分钟（默认 20，受定时
     任务 1800s 超时约束）；等不到则仅测 carryover——未测轮次顺延
     至下一实测轮测试，不丢失；
  3. carryover：解析当前主资产（p_*_c.yaml，上一轮发布集）——实测集滚动
     携带，本轮未通过的节点自然淘汰（免费节点寿命以小时计，自清洁）；
  4. 预算裁剪：按剩余时间预算（--budget，默认 1800s 对齐任务超时）裁剪
     测试集——rescue 先裁、pending 次之、carryover 不裁；未测节点由 CI
     下轮待测文档从当前候选池重新生成时再现，不丢失；
  5. mihomo 并发拨测（external-controller delay API，gstatic generate_204，
     HTTPS+204 双信号），通过节点**单次切组并行**收集出口 IP/地区证据与
     AI 服务可达性（chatgpt/claude/gemini/copilot/openai_api 状态码，
     证据+排序信号，不构成闸门）；
  6. 合并发布：通过节点构建验证集（clash + sing-box + v2ray + proxies-only），
     AI 可用节点排前（订阅顺序即用户可见性顺序），覆盖发布到主资产 p_*
     （订阅永久地址不变），并发布 verification_report.json（证据 + 统计，
     CI 据此切换主资产所有权）；
  7. 熔断：自检失败/mihomo 起不来/通过数 < VERIFICATION_MIN_PASSED 时
     绝不发布主资产（保留上一轮验证集或 CI 兜底候选集），仅出报告。

所有权约定（与 CI 工作流联动）：
  - 验证新鲜时主资产归本脚本；CI 只发布 candidates_* 与 pending_*；
  - 验证陈旧（连续未产出）时 CI 兜底把候选集发布到主资产。

用法：
  GH_TOKEN=... python3 scripts/cn_probe.py [--dry-run] [--max-wait 20]
  [--budget 1800]
  GH_TOKEN 由调度 prompt 从 /root/.github_pat（持久化 PAT）注入。
"""

from __future__ import annotations

import argparse
import datetime
import glob
import gzip
import hashlib
import json
import os
import platform
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

# 已知持久化 PAT 路径（沙箱内）；环境变量为空时自动兜底载入。
# 绝不可因环境变量为空就断言"没有 token"——见仓库根目录 AGENTS.md。
PERSISTED_PAT_PATH = os.environ.get("PERSISTED_PAT_PATH", "/root/.github_pat")

import common  # noqa: E402
import config  # noqa: E402
import yaml  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gh_compat  # noqa: E402  - GitHub Release 读写适配（gh 优先，REST 兜底）
import xlock  # noqa: E402  - 跨平台文件锁（POSIX flock / Windows msvcrt）

try:
    from output import write_outputs  # noqa: E402
    from score import classify_proxy  # noqa: E402
except Exception:  # 仓库模块缺失时明确失败（脚本与仓库同版本发布）
    write_outputs = None
    classify_proxy = None

# 直连 opener（任务#121）：测量类请求必须绕开一切环境代理。
# 家宽机器上通常常驻 FlClash/Clash（本机 127.0.0.1:7890），若 HTTP(S)_PROXY
# 泄进探针进程，`sandbox_selfcheck` 会变成"经代理能通"（自检失去意义），
# `_sandbox_ip` 会回报代理出口 IP 而非家宽出口（报告字段直接失真）。
# 显式空 ProxyHandler = 无论环境变量怎么写都直连。
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# 延迟探测目标（任务#128，2026-11-05）：原用 google robots.txt 当尺子，
# 实测这把尺子对数据中心 IP 系统性偏慢——同一批节点四个目标对照：
#   google 中位 1660ms / gstatic 1568ms / msft 1449ms / **cf-204 549ms**
# 而用户在 FlClash 里看到的是 75~604ms，与 cf-204 那一列基本对齐。
# 后果：我按 google 尺子判「≤3000ms 可用」的节点，客户端超过一半直接超时。
# 改用 Cloudflare 的 generate_204：HTTP 裸请求、无 TLS、全球任播，最接近
# 客户端 url-test 的真实手感（也是 Clash 系默认测试地址的同族）。
# 2026-11-20 用户决策：判据从 gstatic/CF 任播改为推特（手机端实测假可用根因）。
# 从 config 读，便于一处切换；未配置时回退旧值。
GENERATE_204 = getattr(config, "TWITTER_PROBE_URL", None) or "http://cp.cloudflare.com/generate_204"
# 真实流量测试：必须是中国大陆被封锁、只有经代理才能访问的海外地址。
# 早期用 robots.txt / cdn-cgi/trace「几行字」+ 403/非空 body 兜底作判据，放行大量
# 「能握手但下载龟速」的伪可用节点（用户本地实测即暴露无效）。2026-10-17 改为
# 「硬超时真实下载速度」闸门（见 real_traffic_test / _timed_download）。
REAL_DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes=50000000"  # 50MB，够跑满
# 多源交叉验证（2026-10-26，全面调研后重写测速机制）：
# 实证根因——单源测速会被三类假象误导：①机场对已知测速域名（speed.cloudflare.com）
# 做 QoS 白名单/劫持，测出「先快后断」的假速度；②目标站对代理出口 IP 限流
# （实测 SGP2 直接返回 HTTP 429）；③节点对单一 CDN 路由差、对另一 CDN 正常
# （实测 SG14 在 CF 96KB/s、在阿里云镜像 787KB/s）。
# 调研结论（ipok.io 双源交叉、跨界测速指南、机场 QoS 识别讨论）：必须用
# **互不相关的多套基建**交叉验证，任一源异常不单独定性。
SPEED_SOURCES = [
    # (名称, URL, 权重说明)
    ("cloudflare", "https://speed.cloudflare.com/__down?bytes=50000000"),
    # OVH 法国骨干网测速站：与 CF 完全独立基建，单线程大文件
    ("ovh", "https://proof.ovh.net/files/100Mb.dat"),
    # 阿里云公共镜像：国内 CDN 回源海外，反映「回国链路」质量，
    # 也是用户实际刷国内站点的体感来源（且不易被机场针对性 QoS）
    ("aliyun", "https://mirrors.aliyun.com/ubuntu/ls-lR.gz"),
]
# 测速引擎改用 curl（2026-10-26 实证）：urllib 在经代理下载大体量数据时
# 频繁抛 "TLS/SSL connection has been closed (EOF)" 直接计 0，而同一时刻
# curl 能拿到真实速度——引擎本身的缺陷会把好节点误判为死节点。
# curl 还天然支持 --max-time 整体硬超时与 %{speed_download} 实测速率。
SPEED_TEST_TIMEOUT_S = 10        # 单源单次测速硬超时（秒）
# 单源单次测速的下载量上限（任务#125）：实测单节点单源能拉 18MB，
# 3 源 × 2 轮就是 100MB+/节点，几个节点并发即打满家宽。封到 4MB 足够
# 判「速率 + 量」两个条件（阈值 768KB/128KB/s 只需不到 2MB 就能定论），
# 又不至于把链路压垮。
SPEED_MAX_BYTES = 4 * 1024 * 1024
# 快档：至少 2 个源各自达到该速率才算真快（单源达标可能是该源被特殊优化）
REAL_MIN_BYTES_PER_SEC = 128 * 1024   # 128KB/s ≈ 1Mbps，网页/视频可用底线
SPEED_MIN_SOURCES_OK = 2              # 通过源数下限（共 3 源交叉）
# 源能力差异（2026-11-04 实证，任务#117）：三个测速源的固有上限天差地别——
# 沙箱直连 CF 6356KB/s、OVH 3126KB/s、阿里云 15716KB/s，但经免费节点代理后
# 阿里云中位 72KB/s、OVH 中位 61KB/s、CF 中位 0KB/s。用统一的 128KB/s 去卡
# 每个源，等于要求 OVH 这条慢链路达标——本轮 4 个「阿里云 306~1054KB/s」的
# 好节点就因「只有 1 源达标 < 2」被整批判死，是「节点越来越少」的直接成因。
# 改为双档判据：1 源强达标（≥128KB/s）即可，或 2 源弱达标（≥48KB/s）。
WEAK_MIN_BPS = 48 * 1024              # 弱达标速率下限（≈384Kbps，能开网页）
WEAK_MIN_BYTES = 256 * 1024           # 弱达标下载量下限（防「慢慢凑数」）
FLOW_MIN_BYTES = 256 * 1024           # 「该源确有真实流量」的计数门槛
# 稳定性采样（2026-10-26）：单次测速只反映瞬时。「先快后断」的节点第一次
# 能到 768KB、5 分钟后归零（实证 8 个发布节点里 6 个如此）。故要求分两个
# 时间窗口各测一次，两次都达标才算稳定。
SPEED_STABLE_GAP_S = 8           # 两次采样间隔
REAL_MIN_BYTES = 768 * 1024   # 单次采样至少下载 768KB（≈96KB/s）才算真能应用
# 慢档阈值（2026-10-24 任务#97）：8s 内有真实流量但不足快档——「能连但慢」。
# 这类节点不进主资产（快档标准不放松），但进第二资产 p_*_d.yaml 供用户备选。
# 依据：用户本地测速只要求「有延迟反应」，32KB（≈4KB/s）即有明显体感；
# 旧口径一刀切淘汰了大批「能连但慢」节点，是 326 节点源 0 通过的成因之一。
REAL_SLOW_MIN_BYTES = 32 * 1024
# 主资产延迟上限（2026-10-24 设立 2500ms → 11-04 收紧 1500ms → 11-04 回调 3000ms）。
# 回调理由（任务#117 自我纠错）：1500ms 的依据是「用户客户端实测 2646ms 起全超时」，
# 但**客户端 RTT ≠ 沙箱 RTT**——两者路由、TLS 栈、并发度都不同，不能直接换算。
# 本轮实证反例：RTT 1839ms / 3297ms 的节点真实下载 12.9MB / 11.4MB、398 / 659KB/s，
# 是全批仅有的两个真快节点，却被 1500ms 闸门踢出主资产；而提级进来的 1064/1414ms
# 节点速度只有 114/96KB/s。**延迟高但吞吐好 = 握手慢链路通，不该当废节点**。
# 结论：速度是硬判据，延迟降为排序因子 + 5000ms 极端兜底（挡真死节点）。
# 延迟闸门（任务#128 换算）：google 尺子下的 3000ms ≈ cf-204 尺子下的
# 1000~1200ms。客户端实证：能用的节点 75~604ms，超时的多在 1000ms 以上。
# 取 1500ms 留一点余量，宁可多放一点点，也不把 800ms 的好节点误杀。
CN_MAX_PUBLISH_LATENCY_MS = 1500
REAL_PROBE_URLS = [           # 仅作出口可达性辅助参考，不再单独作为闸门
    "https://www.google.com/robots.txt",
    "https://www.cloudflare.com/cdn-cgi/trace",
]
GEO_URLS = ["https://cip.cc", "https://myip.ipip.net", "http://ip-api.com/json"]
# AI 服务可达性探测（2026-10-20 新增）。背景：沙箱诊断发现已发布的 29 个
# 节点中 13 个对全部 5 个 AI 域无任何 HTTP 响应，而既有闸门只验证
# Google/Cloudflare 可达，对「能否连 AI」完全盲视——订阅地址节点数长期
# 停在 29 且用户实际不可用的重要原因之一。判据要点（v1 诊断实测踩坑后确立）：
#   ① 任何 HTTP 响应（含 403/302/401）都算「可达」——403 是 Cloudflare
#      区域拦截（服务在、该出口被拒），与「无响应」必须分开记录；
#   ② api.openai.com 返回非 403（典型 401 无密钥响应）⇒ API 层未被区域
#      封锁，是「真 AI 可用」的最强信号；chatgpt.com 403 ≠ API 不可用；
#   ③ 禁用 curl -f / urllib 抛异常判失败——它们把 403/404/401 吞成失败，
#      正是 v1 诊断结论全盘失真的原因。
# 探针 URL 一律用站点根路径（早期 v1 用 /cdn-cgi/trace，非 Cloudflare 站点
# 没有该路径，404 被误读为「不可达」）。
AI_TARGETS = {
    "chatgpt": "https://chatgpt.com/",
    "claude": "https://claude.ai/",
    "gemini": "https://gemini.google.com/",
    "copilot": "https://copilot.microsoft.com/",
    "openai_api": "https://api.openai.com/v1/models",
}
# 「真实站点」可达性目标（任务#131，2026-11-06）。
# 实证：24 个订阅节点里 16 个意大利 ss，**测速域名与 apple/microsoft/example
# 都能通，而 google/youtube/chatgpt/github 全部在 TLS 握手被掐断**——这是运营商
# 定向「免流」节点的典型特征：只放行计费豁免名单内的域名，所以测速有数据、
# 真实站点一概不通。而我们的闸门恰好只用测速域名（CF/OVH/阿里云）验证，
# 等于拿它们的白名单做体检。故补一组「用户真正要访问」的目标，状态码任意
# （403/429 也算通——那说明 TLS 与 HTTP 都走通了，只是被目标站策略拒绝）。
SITE_TARGETS = {
    "google": "https://www.google.com/generate_204",
    "youtube": "https://www.youtube.com/",
    "github": "https://github.com/",
}
# 判定「可上网」的必测集合（chatgpt 复用 AI_TARGETS 的那条）
USABILITY_TARGETS = ("google", "youtube", "github", "chatgpt")
USABILITY_MIN_HITS = 2
SITE_TIMEOUT_S = 8
AI_TIMEOUT_S = 8
AI_CONCURRENCY = 5     # 单节点 5 个 AI 域并行（共享同一 PROBE 选择，节点间必须串行）
EVIDENCE_CONCURRENCY = 8   # 单节点证据总并行度：GEO 3 源 + AI 5 域（任务#91 合并）
# 证据收集时间预算（秒）：2026-10-21 合并（任务#91）——原 GEO 与 AI 是两个
# 顺序循环、各 120s 预算，36 节点实测每循环各覆盖 18 个（各跳一半，一半
# 节点没有 AI 数据）。合并为单次切组 + 8 路并行后，单节点耗时从
# GEO(≤24s)+AI(≤8s) 降为 ≈ max(8s)，同预算内可全覆盖典型通过规模。
# 实测修正（同日）：8 路并行经同一节点有带宽争抢，且 urllib socket timeout
# 是每次 recv 超时——龟速节点上 gemini 302 链实测耗时 24.31s，单节点均摊
# 10.5s、120s 仅覆盖 13/28。已加线程级硬超时（_hard_timeout_call：
# socket 8s + 硬截断 10s）封顶单请求成本。
# 证据仅留痕、不构成闸门，无数据不影响发布。耗时上界：真实流量 ~24s +
# 证据 ≤120s + 发布 ~60s ≈ 204s < PUBLISH_RESERVE_S 300s。
EVIDENCE_BUDGET_S = 120
MIHOMO_VERSION = os.environ.get("MIHOMO_VERSION", "v1.19.32")

# 测量 vantage 标签（任务#121）：同一份代码既可在沙箱跑，也可在本机家宽跑。
# 二者网络路径不同（沙箱出口 vs 家宽出口），报告必须能区分——「沙箱测着活、
# 本地用着死」的复盘全靠这两个口径分开统计。默认值保持沙箱不变，避免既有
# 历史数据出现断层。
VANTAGE_LABEL = os.environ.get("PROXYSUB_VANTAGE", "cn-hn-sandbox")
DELAY_TIMEOUT_MS = 5000
DELAY_CONCURRENCY = 16  # 2026-10-27：12→16，提高单轮覆盖（用户痛点「可用节点太少」）
REAL_TRAFFIC_TIMEOUT_S = 8    # 真实下载硬超时预算（秒）
# 并发下调（2026-10-26）：多源交叉 + 两轮采样让单节点耗时增至约 60s
# （3源×10s + 间隔8s + 3源×10s），12 并发会互相抢带宽、把「快节点」
# 压成「慢节点」——测速并发必须低于节点带宽承载，否则自己制造假阴性。
# 真实流量并发（任务#125，2026-11-05 实测下调 6 → 2）。
# 实证：同一批 13 个已发布节点，**并发 6** 时终筛只 0~1 个通过（判「先快后断」），
# **串行**重测 11/12 通过（带速 1.8MB/s、单节点最高拉 18MB）。
# 根因不是节点烂，是测量自伤：每节点每源最多拉十几 MB × 3 源 × 2 轮 × 6 并发，
# 家宽瞬间被打满，第二轮自然掉速。并发降低 + 单源限流（见 SPEED_MAX_BYTES）
# 后，速度闸门测的才是节点，不是自家的带宽上限。
# 目标直测并发（任务#132）：每节点只发 3 个 HTTPS 请求、不下大文件，
# 可以比测速阶段激进；仍限 4 路避免把家宽打满造成假失败。
TARGET_TEST_CONCURRENCY = 4

REAL_TRAFFIC_CONCURRENCY = 2
# 出口证据节点数上限（顺序取证时代的限量残留；预算由 EVIDENCE_BUDGET_S
# 统一封顶，此上限仅在极端通过规模下兜底）。
GEO_MAX_NODES = 120
# GEO socket 超时（5s）**低于** AI_TIMEOUT_S（8s）：实测单节点成本常被
# cip.cc 的 8s 超时主导（myip/ip-api 1~2s 即回），而 GEO 证据是信息性的
# （仅喂 cn_history.cn_egress，非闸门）——三源并行取首个成功，收紧 GEO
# 超时不丢证据（另两源兜底），却能把预算内覆盖节点数提升 ~60%。
# AI 状态码是排序信号，值得满 8s。两者硬截断分别为 7s/10s（_hard_timeout_call）。
GEO_TIMEOUT_S = 5
SELFCHECK_URLS = ["https://www.baidu.com", "https://api.github.com"]
ASSET_RE = re.compile(r"^p_[0-9a-f]+_([cpsvd])\.(yaml|json|txt)$")
# 资产名是**确定性**的（任务#135）：格式 → (代码, 扩展名)。
# 之前资产名靠遍历现网资产反推，主 clash 文件一旦丢失就再也补不回来
# （2026-11-19 实测：_c.yaml 消失后，每轮都打「未找到 clash 对应的主资产名，
#  跳过」，订阅永久 404）。名字必须能算出来，不能只能"发现"。
FMT_ASSET = {"clash": ("c", "yaml"), "proxies_only": ("p", "yaml"),
             "singbox": ("s", "json"), "v2ray": ("v", "txt")}

# 极端兜底：一个 p_* 资产都不存在时使用的固定前缀（订阅永久地址依赖它）
ASSET_PREFIX_FALLBACK = "p_58dd290962"

ASSET_FORMAT = {"c": "clash", "p": "proxies_only", "s": "singbox", "v": "v2ray",
                "d": "degraded"}
VERIFIED_FILE = {
    "clash": "verified_clash.yaml",
    "proxies_only": "verified_proxies_only.yaml",
    "singbox": "verified_singbox.json",
    "v2ray": "verified_v2ray.txt",
}

# 闸门轮询默认窗口（分钟）：受定时任务超时上限 1800s 约束——轮询
# 20min + 有界工作（自检/下载/拨测/取证/发布 ≈6.5min）+ 代理开销，
# 必须留余量。等不到新轮次不影响正确性：该轮次由轮次闸门顺延到
# 下一实测轮测试（不丢失），本轮退化为仅测 carryover 保订阅新鲜。
PENDING_POLL_WINDOW_MIN = 20
# 总时间预算（秒）：与定时任务 timeout 对齐（scheduler-api 上限）。
# 本轮实测 1193 节点端到端 902s（拨测 ~0.62s/节点）；但轮询等待
# 最多 20min 会挤占预算，最坏 1200+902=2102s 击穿超时——故按
# 剩余预算裁剪测试集（见 cap_test_set）。
TASK_BUDGET_S = 1800
# 拨测后预留（秒）：真实流量测试 + 证据收集（GEO+AI 合并，≤EVIDENCE_BUDGET_S）
# + 多格式输出 + 发布 + 收尾开销。真实流量测试加入后，通过节点需经 mixed-port
# 二次访问海外目标，预留从 300s 提升到 360s。
# 2026-10-21 重算（任务#91）：证据段从「GEO ≤120s + AI ≤120s 两个顺序循环」
# 合并为单次切组 8 路并行（≤120s 封顶），预留按 真实流量 ~24s + 证据 ≤120s
# + 发布 ~60s ≈ 204s 估算，降为 300s（留 ~47% 余量）。
PUBLISH_RESERVE_S = 300
# 单节点拨测耗时悲观估计（秒），用于 cap_test_set 预算裁剪。
# 实测耗时构成：delay 初筛（并发 12，约 0.66s/节点，是绝对大头）
# + 真实流量终筛（仅对 delay 通过的少数节点跑，1142 节点轮仅 6s 边际，
# 已被并发+少数稀释、可忽略）。故 PER_NODE_S 只需覆盖 delay 初筛成本，
# 取 1.2 留约 80% 余量吸收个别慢节点/抖动即可。
# 2.0 是过度保守——2026-10-17 一例，误以为真实流量终筛会对每节点翻倍
# 耗时，把 PER_NODE_S 从 1.0 误调到 2.0，导致本轮无故裁剪 413 个待测节点。
PER_NODE_S = 1.2

# 纯 carryover 轮次「保留已发布集」允许的波动带（节点数）。当本轮没有新 CI
# 待测文档（测试集全为 carryover）且重测通过数比已发布集少 ≤ 该值时，视为正常
# 单快照波动（用户自述约 6 个节点浮动），整体保留已发布集而非发布更小的重测
# 子集，避免逐轮侵蚀（39→37→…）违背「固化」诉求；超过该值视为真实退化，走
# 正常自清洁（发布重测通过的子集）。新 CI 轮次（含 pending/rescue）不受此约束。
CARRYOVER_FLUCTUATION_BAND = 8

# 可用档发布名后缀（任务#123）：让用户一眼分辨「快档」与「能连但慢」。
USABLE_NAME_SUFFIX = "·慢"

# ---- 断点续跑（任务#120，2026-11-05）---------------------------------------
# 背景：沙箱按「无活动即休眠」回收，实测轮被杀的位置高度集中在 delay 初筛
# 之后（2026-11-05 的 07:21、13:13 两轮均如此）。此前拨测结果只存在内存
# dict，进程一被杀即整轮白跑：初筛耗时白烧，下一轮从头再来，实测产能被
# 反复清零——这是「13h 未刷新主资产」在执行侧的成因（守护侧另见 #120 的
# 冷却语义修复）。
# 对策：把逐节点结果增量落盘，重启时按「测试集签名」复用。签名只由测试集
# 的 probe_name 集合决定：同一批节点才复用，测试集变了（新交接文档 / 新
# carryover）签名即变、旧检查点自动作废，不会张冠李戴。
CHECKPOINT_FILE = "probe_checkpoint.json"
# 复用有效期（秒）：免费节点寿命以小时计，旧结果不再可信。默认 45 分钟，
# 覆盖「被杀 → 沙箱唤醒 → 守护补跑」的典型间隔，又不至于跨轮复用。
CHECKPOINT_TTL_S = int(os.environ.get("PROXYSUB_CHECKPOINT_TTL_S", "2700"))
# 增量落盘节流（秒）：太密拖慢拨测，太疏丢失已完成的工作。
CHECKPOINT_FLUSH_S = float(os.environ.get("PROXYSUB_CHECKPOINT_FLUSH_S", "15"))


def checkpoint_signature(probe_names: list[str]) -> str:
    """测试集签名：节点名集合 + 数量。集合变了签名就变，旧检查点自动作废。"""
    h = hashlib.sha1()  # noqa: S324 - 仅作集合指纹，非安全用途
    for name in sorted(probe_names):
        h.update(str(name).encode("utf-8", "replace"))
        h.update(b"\x00")
    return f"{len(probe_names)}:{h.hexdigest()[:16]}"


class ProbeCheckpoint:
    """拨测结果的增量检查点（初筛/终筛分阶段，可跨进程复用）。

    只做一件事：让「被打断的轮次」在下次启动时接着跑，而不是从零开始。
    语义边界：
      * 仅在**签名一致且未过期**时复用；
      * 复用不改变判定标准——复用的就是当时同一套 mihomo 探测的结论；
      * 成功发布后由调用方 clear()，避免下一轮误用（新一轮必须重新实测，
        活性由实时拨测决定，这是项目的核心口径）。
    """

    def __init__(self, workdir: str, signature: str, round_id: str,
                 *, ttl_s: int | None = None,
                 flush_s: float | None = None,
                 now: float | None = None) -> None:
        self.path = os.path.join(workdir, CHECKPOINT_FILE)
        self.signature = signature
        self.round_id = round_id
        self.ttl_s = CHECKPOINT_TTL_S if ttl_s is None else ttl_s
        self.flush_s = CHECKPOINT_FLUSH_S if flush_s is None else flush_s
        self.now = now
        self.delay_done: set[str] = set()
        self.real_done: set[str] = set()
        self.results: dict[str, dict] = {}
        self._last_flush = 0.0
        self._dirty = False

    def _ts(self) -> float:
        return time.time() if self.now is None else self.now

    def load(self) -> tuple[set[str], set[str], dict[str, dict]]:
        """读检查点。签名不符 / 过期 / 损坏 / 缺字段一律当作不存在。"""
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return set(), set(), {}
        if not isinstance(data, dict) or data.get("signature") != self.signature:
            return set(), set(), {}
        try:
            age = self._ts() - float(data.get("saved_at") or 0)
        except (TypeError, ValueError):
            return set(), set(), {}
        if age < 0 or age > self.ttl_s:
            return set(), set(), {}
        results = data.get("results") if isinstance(data.get("results"), dict) else {}
        self.results = {k: v for k, v in results.items() if isinstance(v, dict)}
        self.delay_done = set(self.results)
        # 终筛已做的判据是「有 real_traffic 字段」：主循环对每个进入终筛的
        # 节点都无条件写入该字段（无论通过与否），故它等价于「该节点已定论」。
        self.real_done = {k for k, v in self.results.items() if "real_traffic" in v}
        return set(self.delay_done), set(self.real_done), dict(self.results)

    def mark_delay(self, name: str, result: dict) -> None:
        self.results[name] = dict(result)
        self.delay_done.add(name)
        self._dirty = True
        self.flush()

    def mark_real(self, name: str, result: dict) -> None:
        self.results[name] = dict(result)
        self.real_done.add(name)
        self._dirty = True
        self.flush()

    def flush(self, force: bool = False) -> None:
        """节流落盘（原子写：临时文件 + os.replace，避免半截 JSON 被复用）。"""
        if not self._dirty:
            return
        now = self._ts()
        if not force and now - self._last_flush < self.flush_s:
            return
        payload = {
            "version": 1,
            "signature": self.signature,
            "round_id": self.round_id,
            "saved_at": now,
            "results": self.results,
        }
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, default=str)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            self._last_flush = now
            self._dirty = False
        except OSError:
            # 检查点写失败不致命：最坏结果退化为「整轮重跑」，与修复前一致。
            pass

    def clear(self) -> None:
        """删除检查点（成功发布后调用，防下一轮误用旧结论）。"""
        for p in (self.path, self.path + ".tmp"):
            try:
                os.unlink(p)
            except OSError:
                pass
        self.delay_done.clear()
        self.real_done.clear()
        self.results.clear()
        self._dirty = False



ASSET_FORMAT_REV = {"clean_proxies_only.yaml": "proxies_only",
                    "clean_singbox.json": "singbox",
                    "clean_v2ray.txt": "v2ray"}


def default_tag() -> str:
    """Release tag：与 CI 工作流同源（anti_crawl.json 的 release_tag）。"""
    try:
        with open(os.path.join(REPO_ROOT, "anti_crawl.json"), encoding="utf-8") as f:
            return json.load(f).get("release_tag") or "sub"
    except Exception:
        return "sub"


def log(msg: str) -> None:
    print(f"[cn-probe {datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def run(cmd: list[str], timeout: int = 120, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def upload_asset_with_retry(tag: str, staged: str,
                            attempts: int = 3) -> tuple[bool, str]:
    """上传 Release 资产并重试（任务#116，纯 I/O 封装）。

    实证：2026-11-04 09:36 上传 clash 资产返回 HTTP 502，旧实现只记一条警告
    就继续——结果 clash 停在上一轮的 12 个旧节点、其余格式已是新的 2 个，
    用户订阅各格式内容不一致（clash 用户仍在用废节点）。GitHub Release
    上传偶发 5xx 属常态，必须退避重试。

    实现走 gh_compat（gh 优先、REST 兜底）：本机无 gh 时仍可上传，
    沙箱里 gh 偶发 5xx/挂起时也多一条可用路径。
    """
    last = ""
    for i in range(max(1, attempts)):
        ok, err = gh_compat.upload_asset(tag, staged)
        if ok:
            return True, ""
        last = (err or "").strip()[:200]
        if i < attempts - 1:
            time.sleep(2 * (i + 1))
    return False, last


def _upload_report(tag: str, path: str) -> None:
    """上传 verification_report.json（CI 判定主资产所有权的唯一来源）。

    失败必须显式告警：CI 读不到新报告就会认为本 vantage 没有产出，进而兜底
    把候选集覆盖主资产（2026-10-17「五层根因」之一），静默失败代价极高。
    """
    ok, err = gh_compat.upload_asset(tag, path)
    if not ok:
        log(f"警告: 上传 {os.path.basename(path)} 失败: {err}")


def _assets_from_prev_report(report_path: str) -> list[dict]:
    """从上一轮 verification_report.json 反推主/第二资产名（任务#121 兜底）。

    `main_assets` 是上一轮**实际发布成功**的资产名列表，`degraded_asset` 是
    第二资产——两者合起来足以支撑 carryover 加载，不需要再查 Release API。
    读取失败一律返回空列表（调用方按「无 carryover」降级，行为与改动前一致）。
    """
    try:
        with open(report_path, encoding="utf-8") as f:
            rep = json.load(f)
    except (OSError, ValueError):
        return []
    names: list[str] = []
    for n in (rep.get("main_assets") or []):
        if isinstance(n, str) and n:
            names.append(n)
    deg = rep.get("degraded_asset")
    if isinstance(deg, str) and deg:
        names.append(deg)
    return [{"name": n} for n in dict.fromkeys(names)]


def gh_download(tag: str, pattern: str, dest: str, retries: int = 1) -> bool:
    """下载 Release 资产：优先 gh，失败/超时自动回退 curl（Bearer token）。

    回退原因（grok 2.4）：实测某些沙箱环境下 `gh release download` 会长时间
    挂起无响应，而直连 `curl` 走 API 更稳定。两者任一成功即视为下载成功。

    ⚠️ 健壮性铁律（2026-10-17 续）：gh 与 curl 的挂起都表现为
    `subprocess.TimeoutExpired`（**异常**），而非非零返回码。早期实现只判
    `returncode`、未捕获超时异常，于是一次网络抖动就让 `gh_download` 抛异常、
    整脚本崩溃——本次重测即因此：curl 下载 `pending_rescue.json` 超时 120s、
    异常未捕获，新轮次实测尚未开始就崩。现改为：gh + curl 两路**均显式捕获
    TimeoutExpired**，整函数重试 `retries` 次，最终仍失败**优雅返回 False**
    （绝不抛出），由调用方决定降级策略（如 rescue 缺失则退化为 carryover 实測）。
    """
    last_err = "未执行"
    for attempt in range(retries + 1):
        # 单一入口交给 gh_compat：gh 优先、失败自动回退直链下载。
        # 直链对公开仓库免 token——这是本机（Windows，无 gh）能跑通实测的前提。
        errs: list[str] = []
        try:
            if gh_compat.download_asset(tag, pattern, dest, timeout=60, errs=errs):
                via = " > ".join(getattr(gh_compat, "_LAST_VIA", []) or []) or "未知通道"
                log(f"下载 {pattern} 成功（{via}）")
                return True
            last_err = "；".join(errs) if errs else "gh 与直链均失败"
        except subprocess.TimeoutExpired:
            last_err = "下载超时"
            log(f"提示: 下载 {pattern} 超时")
        except Exception as e:  # noqa: BLE001 - 下载失败绝不向上抛
            last_err = f"{type(e).__name__}: {e}"
        if attempt < retries:
            log(f"下载 {pattern} 失败（{last_err}），8s 后重试（第 {attempt + 2}/{retries + 1} 次）")
            time.sleep(8)
    log(f"熔断: 下载 {pattern} 重试 {retries} 次仍失败（{last_err}）——将由调用方降级处理")
    return False


def auth_selfcheck(required: bool = True) -> bool:
    """鉴权自检（grok 2.3）：GH_TOKEN 缺失或凭据无效则立即失败，避免空转。

    `required=False` 用于 `--dry-run`：本机验证链路时常常还没有 PAT，而
    匿名足以读取公开 Release；dry-run 本来就不发布，不必被 token 挡住。

    返回 True 表示可继续；False 表示应非 0 退出。

    注（2026-10-15 复盘）：本函数的失败信息必须给出「去哪找凭据」的指引，
    否则 AI 协作者容易把「环境变量为空」误判为「没有 token」——项目里有持久化
    PAT，路径见下方提示与仓库根目录 AGENTS.md。
    """
    # 自动兜底：环境变量缺失时，从已知持久化路径补充（避免误判"没有 token"）。
    # 候选路径由 gh_compat 统一维护：沙箱 /root/.github_pat、家宽 ~/.proxysub_pat。
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        token = gh_compat.token()
        if token:
            os.environ["GH_TOKEN"] = token
            log("提示: 环境变量无 token，已载入凭据（来源: "
                + gh_compat.token_source() + "）")
    if not token:
        if not required:
            log("提示: dry-run 且无 token——仅匿名读取公开 Release，本轮不发布")
            return True
        _paths = " / ".join(gh_compat.pat_paths())
        log(
            "熔断: 环境变量 GH_TOKEN/GITHUB_TOKEN 均未设置，且持久化路径"
            f"（{_paths}）均不存在——无法读写 Release，中止。\n"
            "  【给 AI 协作者】本仓库凭据存在多处，环境变量通常为空，"
            "绝不等于\"没有 token\"。断言前请依次检查：\n"
            f"    ① 持久化 PAT 文件: {_paths}（本机放 ~/.proxysub_pat）\n"
            "    ② 项目文档: docs/cn_probe.md、scripts/cn_probe.py、monitor_1617_run.py\n"
            "    ③ 环境变量: GH_TOKEN / GITHUB_TOKEN\n"
            "  正确用法: export GH_TOKEN=\"$(cat /root/.github_pat)\"（沙箱）\n"
            "  完整规则见仓库根目录 AGENTS.md。"
        )
        return False
    # gh 自动从 GH_TOKEN 读取；有 gh 时用 `gh auth status`（含 401 检测），
    # 没有 gh（本机 Windows）时打一次 REST /user——同一件事两种通道，
    # 否则本机连「token 是否可用」都无法自检。
    ok, detail = gh_compat.auth_ok()
    if not ok:
        # 重试一次再判失败（任务#137）：本机夜间到 api.github.com 会偶发
        # TLS 握手超时，而 gh 把网络错误统一报成「Timeout trying to log in」。
        # 一次抖动就中止整轮，等于当天少一轮发布——成本远大于多等 4 秒。
        time.sleep(4)
        ok2, detail2 = gh_compat.auth_ok()
        if ok2:
            log(f"提示: 鉴权首次失败（{detail}），重试通过——判定为网络抖动")
            return True
        detail = f"{detail}；重试仍失败: {detail2}"
    if not ok:
        log(
            f"熔断: 鉴权失败（{detail}）——中止。\n"
            f"  【给 AI 协作者】token 可能已失效/轮换，请核对 "
            f"{' / '.join(gh_compat.pat_paths())} 是否为最新，"
            "并参考 AGENTS.md 的凭据规则。"
        )
        return False
    log(f"鉴权自检通过: {detail}")
    return True


def _official_url_map() -> dict:
    """构造 src_key(url) -> url 映射（任务#117）。

    报告里 by_source 的键是 `owner/repo`，而 source_scores.json 的主键是完整
    URL。不传映射时 evolution 会写「影子短键」，主 URL 永远拿不到 cn 维度——
    实证 79 源仅 26 个有 cn 实证，头部零产源（311 测 0 通过）恰好是盲区。
    """
    try:
        with open(os.path.join(REPO_ROOT, "sources.json"), encoding="utf-8") as f:
            src = json.load(f)
    except Exception:
        return {}
    out: dict = {}
    for u in (src.get("official") or []):
        url = u.get("url") if isinstance(u, dict) else u
        if url:
            out.setdefault(common.src_key(url), url)
    return out


def release_assets(tag: str) -> list[dict]:
    """列出 tag 下的资产。走 gh_compat：有 gh 用 gh，没有走 REST。

    原实现直连 `gh release view`，Windows 本机没有 gh 时恒返回空列表，
    于是 carryover 全丢、只能测候选集——这是「搬到家宽」必须解掉的绑定。
    """
    return gh_compat.release_assets(tag)


def parse_ts(s: str) -> datetime.datetime | None:
    try:
        dt = datetime.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)
    except Exception:
        return None


# ---------------------------------------------------------------- 轮次闸门
def gate_decision(doc_round: str | None, last_round: str | None) -> str:
    """交接文档闸门判定（轮次比对，替代早期的年龄比对）。

    CI 定时运行受 GitHub 调度器排队影响（实测 18–159 分钟），发布时刻
    不可预期；交接文档本质是「节点清单」，活性由实时拨测决定，故年龄
    不是有效的新鲜信号，「轮次是否测过」才是。新轮次立即测；重度延迟
    未赶上的轮次顺延到下一实测轮——由 cadence 匹配保证不丢失。

    返回 "test"（新轮次，立即测）/ "wait"（无新轮次，可轮候）。
    """
    if doc_round and doc_round != last_round:
        return "test"
    return "wait"


def doc_round_id(path: str) -> str | None:
    """读取交接文档的 round_id（缺失/不可解析返回 None）。"""
    try:
        with open(path, encoding="utf-8") as f:
            rid = json.load(f).get("round_id")
        return str(rid) if rid else None
    except Exception:
        return None


def pending_asset_stamp(assets: list[dict], name: str) -> str | None:
    """交接文档资产的时间戳（gh 为 updatedAt，REST 为 updated_at）。"""
    for a in assets or []:
        if isinstance(a, dict) and a.get("name") == name:
            v = a.get("updatedAt") or a.get("updated_at")
            return str(v) if v else None
    return None


def pending_unchanged(seen: dict | None, doc_round: str | None,
                      stamp: str | None) -> bool:
    """交接文档自上次轮次以来未变化 → 本轮不必轮询空等（2026-11-30）。

    实测 CI 停摆时每轮白等 224s（5 轮/日 ≈ 18.7 分钟）；轮询的本意是
    「新 CI 轮次可能马上落地」，但同一 round_id + 同一 updatedAt 说明
    CI 根本没有新产出，等待只会挤占预算。缺任一信号都按「可能变化」处理。
    """
    if not seen or not doc_round or not stamp:
        return False
    return (str(seen.get("round") or "") == doc_round
            and str(seen.get("updated_at") or "") == stamp)


def resolve_tested_round(consumed_round: str | None,
                         last_round: str | None) -> str | None:
    """报告记录的 tested_round：本轮消费的轮次；未消费则继承上轮。

    继承而非清空：仅测 carryover 的轮次若把已测信息抹掉，下一轮会
    重复测试同一文档。
    """
    return consumed_round or last_round


def counts_by(items: list, key) -> dict:
    """分组计数（排障用）。"""
    out: dict = {}
    for it in items:
        k = key(it)
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def interleave_by_source(bucket: list[dict]) -> list[dict]:
    """把一个桶按来源轮转重排（纯函数，任务#132）。

    免费聚合源的供给量差距极大：一个源能灌 300 个节点、另一个只有 5 个。
    直接按下标截断，等于把名额全给了最大的那个源——审计时发现 980 个候选里
    近一半来自两三个源，发布出来自然「满屏同一个国家」。轮转重排后，
    350 个名额会均摊到全部 19 个源上。
    """
    groups: dict[str, list[dict]] = {}
    for n in bucket:
        groups.setdefault(str(n.get("src") or "?"), []).append(n)
    out: list[dict] = []
    idx = 0
    while True:
        added = False
        for g in groups.values():
            if idx < len(g):
                out.append(g[idx])
                added = True
        if not added:
            break
        idx += 1
    return out


def dedupe_physical(nodes: list[dict],
                    per_server: int | None = None,
                    per_c24: int | None = None) -> tuple[list[dict], dict]:
    """初筛物理多样性去重（纯函数，任务#138）。

    与 `apply_server_quota`（发布侧）的区别：这里发生在**进测试集之前**，
    目的是不把测试预算花在同一台机器的重复身份上。

    事故现场：发布 36 个节点只有 17 台唯一服务器、22 个意大利、25 个 ss:19999。
    机制是多个聚合源复读同一批公共扫描池机器，并给每台机器起随机 host 名，
    导致 fingerprint（含 host）各不相同、去重完全失效。用户在 FlClash 里看到
    一屏「不同名字的意大利节点」，实际带宽全挤在同一批机器上，一连就超时。

    两级约束：
      - server：完全相同的主机名/地址只放行 per_server 个（冗余备份足够）；
      - /24   ：同一 IPv4 /24 最多 per_c24 个（防单机房刷量）。
    域名不做 /24 归并（无法解析时退化为按域名本身计），宁可漏限不可误伤。

    返回 (保留集, 统计)。统计用于日志留痕，不做决策。
    """
    ps = int(per_server if per_server is not None
             else getattr(config, "PRESELECT_PER_SERVER", 2))
    pc = int(per_c24 if per_c24 is not None
             else getattr(config, "PRESELECT_PER_C24", 3))
    kept: list[dict] = []
    by_srv: dict[str, int] = {}
    by_net: dict[str, int] = {}
    drop_srv = drop_net = 0
    for n in nodes:
        p = n.get("proxy") or {}
        srv = str(p.get("server") or "?").strip().lower()
        net = _c24_of(srv)
        if by_srv.get(srv, 0) >= ps:
            drop_srv += 1
            continue
        if net and by_net.get(net, 0) >= pc:
            drop_net += 1
            continue
        by_srv[srv] = by_srv.get(srv, 0) + 1
        if net:
            by_net[net] = by_net.get(net, 0) + 1
        kept.append(n)
    stat = {"in": len(nodes), "kept": len(kept),
            "drop_server": drop_srv, "drop_c24": drop_net,
            "uniq_server": len(by_srv), "uniq_c24": len(by_net)}
    return kept, stat


def _c24_of(host: str) -> str:
    """IPv4 取前三段；非 IPv4（域名）返回空串，表示不参与 /24 归并。"""
    parts = host.split(".")
    if len(parts) == 4 and all(x.isdigit() and 0 <= int(x) <= 255 for x in parts):
        return ".".join(parts[:3])
    return ""


def prune_invalid_cfg(mihomo: str, workdir: str, cfg: dict, cfg_path: str,
                      max_rounds: int = 15) -> list[str]:
    """用 `mihomo -t` 找出会让整份配置加载失败的节点并剔除（任务#138）。

    事故（2026-11-20）：新并入的源带来一个 vless 节点，REALITY short-id 只有
    1 字节（长度 2 的 hex），mihomo 直接
    `level=fatal Parse config error: proxy 635: invalid REALITY short ID`，
    **整份 817 个节点的配置加载失败**，整轮熔断、资产不更新。

    静态闸门（common.protocol_gate_reason）只能覆盖已知规则，永远追不上
    mihomo 的全部校验。所以启动前必须实跑一次 `-t`：让 mihomo 自己指出
    哪个节点非法，剔掉再验，直到配置能加载。宁可少测一个节点，不能整轮归零。

    返回被剔除节点的说明（空 = 配置健康）。cfg 会被就地修改。
    """
    dropped: list[str] = []
    proxies = cfg.get("proxies") or []
    groups = cfg.get("proxy-groups") or []
    for _ in range(max_rounds):
        try:
            with open(cfg_path, "w", encoding="utf-8") as f:
                yaml.dump(cfg, f, allow_unicode=True, sort_keys=False)
        except OSError:
            return dropped
        try:
            r = subprocess.run([mihomo, "-t", "-d", workdir, "-f", cfg_path],
                               capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=120)
        except (subprocess.SubprocessError, OSError):
            return dropped
        if r.returncode == 0:
            return dropped
        out = (r.stderr or "") + (r.stdout or "")
        m = re.search(r"proxy (\d+):\s*(.+)", out)
        if not m:
            log(f"配置预检失败但无法定位节点（前 200 字）：{out.strip()[:200]}")
            return dropped
        idx = int(m.group(1))
        why = m.group(2).strip().splitlines()[0].rstrip('"').strip()[:80]
        if idx >= len(proxies):
            log(f"配置预检: 报错索引 {idx} 超出范围（共 {len(proxies)}），放弃自动剔除")
            return dropped
        victim = proxies.pop(idx)
        nm = str(victim.get("name"))
        for g in groups:
            g["proxies"] = [x for x in (g.get("proxies") or []) if x != nm]
        dropped.append(f"{nm}（{why}）")
        log(f"配置预检: 剔除会拖垮整轮的节点 {nm} —— {why}")
    return dropped


def cap_test_set(nodes: list[dict], budget_s: float,
                 per_node_s: float = PER_NODE_S) -> tuple[list[dict], int]:
    """按剩余时间预算裁剪测试集，返回 (保留集, 裁剪数)。

    轮询等待（至多 20min）会挤占 1800s 预算：本轮实测 1193 节点端到端
    902s，若文档在轮询尾声才出现，1200+902=2102s 必超时。按**优先级
    填充**裁剪（保留集规模恒 ≤ max_nodes，硬保 1800s 不击穿）：
      - carryover 最高优先级（订阅生命线，已发布节点重测开销小）；
      - pending 次之（含最终发布集，订阅骨干）；
      - rescue 最低（救援池产能低——本轮 0/100 通过）；
    未测节点不丢失：CI 下轮待测文档从当前候选池重新生成时再现。
    预算耗尽（max_nodes=0）时返回空集——main() 据此跳过本轮、保留
    上一轮已发布验证集，绝不把规模失控的拨测推过超时线。
    """
    max_nodes = max(0, int(budget_s / per_node_s))
    # 显式上限（任务#130）：per_node_s 只覆盖初筛，不覆盖 5 次稳定性采样与
    # 真实流量测试；源池恢复后单轮上千节点会让一轮跑到 70 分钟。
    _cap = int(getattr(config, "TEST_SET_MAX_NODES", 0) or 0)
    if _cap > 0:
        max_nodes = min(max_nodes, _cap)
    if len(nodes) <= max_nodes:
        return nodes, 0
    carry = [n for n in nodes if n.get("origin") in ("carryover", "user_pool")]
    pend = [n for n in nodes if n.get("origin") == "pending"]
    resc = [n for n in nodes if n.get("origin") == "rescue"]
    kept: list[dict] = []
    # 优先级：carryover+user_pool（订阅生命线与地面真相）> pending > rescue
    for bucket in (carry, interleave_by_source(pend), resc):
        room = max_nodes - len(kept)
        if room <= 0:
            break
        kept.extend(bucket[:room])
    return kept, len(nodes) - len(kept)


def _wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson 得分区间（95%）——小样本下比正态近似稳健（n=0 时返回 (0,0)）。

    用于协议分层统计（P2-a）：小样本协议（如 anytls n=8）的朴素通过率极不稳定，
    必须同时给出置信区间，才能避免"看数字下结论"（2026-10-15 复盘教训）。

    实现已上收 `common.wilson_ci`（2026-10-20）：CI 侧源级淘汰/晋升/倾斜判据
    共用同一实现，避免两侧漂移。本包装仅保留原名供既有调用与测试使用。
    """
    return common.wilson_ci(k, n, z)


def _agg_two(nodes: list[dict], verified: list[dict], key_fn,
             *, with_ci: bool = False) -> dict:
    """按 key_fn 聚合 tested/passed 双口径（Phase 2.2，分源/分协议）。

    返回 {key: {"tested": N, "passed": M}}，按通过数降序、再按待测数降序。
    with_ci=True 时额外给出 pass_rate 与 95% Wilson 置信区间（P2-a，分协议用），
    用于判断小样本协议的通过率是否具备统计显著性。
    """
    tested: dict[str, int] = {}
    passed: dict[str, int] = {}
    for n in nodes:
        k = key_fn(n)
        tested[k] = tested.get(k, 0) + 1
    for n in verified:
        k = key_fn(n)
        passed[k] = passed.get(k, 0) + 1
    keys = sorted(tested, key=lambda k: (-passed.get(k, 0), -tested[k]))
    out: dict[str, dict] = {}
    for k in keys:
        t, p = tested[k], passed.get(k, 0)
        row: dict = {"tested": t, "passed": p}
        if with_ci:
            lo, hi = _wilson_ci(p, t)
            row["pass_rate"] = round(p / t, 4) if t else 0.0
            row["ci95_low"] = round(lo, 4)
            row["ci95_high"] = round(hi, 4)
            row["sample_ok"] = t >= config.PROTOCOL_MIN_SAMPLE
        out[k] = row
    return out


def _agg_source_ai(nodes: list[dict], verified: list[dict],
                   results: dict) -> dict:
    """分源聚合：tested/passed + AI 证据三口径（2026-10-21，任务#92）。

    `by_source` 每行由 `{tested, passed}` 扩为 `{tested, passed,
    ai_tested, ai_reachable, ai_api}`。AI 口径只覆盖**有 ai 数据的
    通过节点**——证据收集仅对通过节点执行且受 EVIDENCE_BUDGET_S 约束
    （可能跳过尾部），ai_tested 即该源实际探测数；无 AI 数据的源三项
    记 0 而非缺键（「无证据」与「零」必须可区分，下游按 ai_tested==0
    判无证据）。排序沿用 tested/passed 口径（通过数降序、待测数降序）。

    用途（任务#94 接线）：CI 侧 evolution 据此计算分源 AI 效率，作为
    候选晋升与拨测配额倾斜的**有效性**判据——源的反哺口径必须是节点
    真实可用性（cn 通过 + AI 可达），而非独有性等代理指标。
    """
    rows = _agg_two(nodes, verified, key_fn=lambda n: n["src"])
    ai_t: dict[str, int] = {}
    ai_r: dict[str, int] = {}
    ai_a: dict[str, int] = {}
    for n in verified:
        ai = results.get(n["probe_name"], {}).get("ai")
        if not ai:
            continue
        k = n["src"]
        ai_t[k] = ai_t.get(k, 0) + 1
        if ai.get("ai_reachable"):
            ai_r[k] = ai_r.get(k, 0) + 1
        if ai.get("ai_api"):
            ai_a[k] = ai_a.get(k, 0) + 1
    for k, row in rows.items():
        row["ai_tested"] = ai_t.get(k, 0)
        row["ai_reachable"] = ai_r.get(k, 0)
        row["ai_api"] = ai_a.get(k, 0)
    return rows


# ---------------------------------------------------------------- 自检
def sandbox_selfcheck() -> bool:
    for url in SELFCHECK_URLS:
        try:
            req = urllib.request.Request(url, method="HEAD")
            with _DIRECT_OPENER.open(req, timeout=10) as resp:
                if resp.status < 400:
                    return True
        except Exception:
            continue
    return False


# ---------------------------------------------------------------- 节点装载
def load_doc_nodes(path: str, origin: str) -> list[dict]:
    """交接文档 -> 节点记录（clash 原生 proxies 直接可用）。"""
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except Exception as e:
        log(f"警告: 解析 {os.path.basename(path)} 失败: {e}")
        return []
    nodes = []
    for n in doc.get("nodes", []):
        proxy = n.get("proxy")
        if not isinstance(proxy, dict) or not proxy.get("server"):
            continue
        nodes.append({
            "fp": n.get("fp") or common.fingerprint(proxy),
            "name": str(n.get("name") or proxy.get("name") or "node"),
            "proxy": proxy,
            "origin": origin,
            "final": bool(n.get("final")),
            "us_ok": bool(n.get("us_ok")),
            "src": str(n["src"]) if n.get("src") else None,
        })
    return nodes


def even_sample(items: list, n: int) -> list:
    """全表均匀取样（纯函数，任务#133）。

    聚合源的开头往往是最早收录、最旧的一批。实测 anaer/Sub 1796 个节点，
    取前 100 个全部失效；按位置截断等于每轮都在测最旧的那一段。
    """
    if n <= 0 or len(items) <= n:
        return list(items)
    step = len(items) / float(n)
    return [items[int(i * step)] for i in range(n)]


def source_mirrors(url: str) -> list[str]:
    """同一份订阅文件的多个可达通道（纯函数，任务#138）。

    实测（2026-11-20 09:20，家宽）：raw.githubusercontent.com 已经极不稳定——
    同一 URL 连测 3 次只有 1 次 200，另两次卡满 19 秒后 code=000；同一时刻
    14 个源里 13 个抓取失败、只剩非 GitHub 域名的 tt.vg 有产出。这一轮因此
    只抓到 26 个节点、新血通过 0 个。
    而 jsDelivr 的两个节点都稳定 200：gcore 2.1s、cdn 7.5s（同一文件 183KB）。

    所以抓取必须多通道，且**不能把 raw 的失败当成源失效**——这是两件事。
    非 GitHub 地址原样返回，不做改写。
    """
    m = re.match(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$", url)
    if not m:
        return [url]
    owner, repo, branch, path = m.groups()
    return [
        url,                                                     # 原站（通畅时最快）
        f"https://gcore.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}",
        f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}",
    ]


def fetch_live_pool(workdir: str, per_source: int | None = None,
                    timeout: int = 20) -> list[dict]:
    """实时抓取官方源，产出与 pending 同形的待测节点（任务#133）。

    **为什么必须实时抓**：本地轮次原来只测 CI 生成的 pending_probe.json，
    实测其 generated_at 与实测时刻相差 3~6 小时（2026-11-07：02:16Z 生成、
    06:05Z 才测）。免费节点寿命以小时计，等于「拿已经凉了的名单去体检」——
    1137 个候选只过 3 个（0.26%），而被用户随手一抓的源里活节点远多于此。
    结论：这不是源枯竭，也不是测量失灵，是**供给链路把新鲜节点放凉了**。

    抓取失败不致命：返回空列表，调用方继续用快照（退化行为与修复前一致）。
    """
    per_source = int(per_source or getattr(config, "LIVE_PER_SOURCE", 120))
    src_file = os.path.join(REPO_ROOT, "sources.json")
    try:
        with open(src_file, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        log(f"警告: 读取 sources.json 失败，跳过实时抓取（{e}）")
        return []
    urls: list[str] = []
    for item in (data.get("official") or []):
        u = item.get("url") if isinstance(item, dict) else item
        if u:
            urls.append(u)
    if not urls:
        return []

    def _one(url: str) -> list[dict]:
        txt = None
        # 多通道回退（任务#138）：raw.githubusercontent 现在一半以上的请求会
        # 卡满超时（实测 3 次只有 1 次成功），jsDelivr 的同文件则稳定 200。
        # 每个通道各给 12s，失败就换下一个，不让单通道抖动判死整个源。
        for _chan in source_mirrors(url):
            try:
                req = urllib.request.Request(_chan, headers={"User-Agent": "curl/8"})
                with urllib.request.urlopen(req, timeout=max(8, min(timeout, 15))) as r:
                    txt = r.read().decode("utf-8", "ignore")
                if txt:
                    break
            except Exception:
                txt = None
                continue
        if not txt:
            return []
        # 两种源格式都要吃（2026-11-23）：Clash YAML 与分享链接 txt。
        # 旧实现只认 yaml 的 proxies 字段，分享链接源（vless://、ss://、trojan://）
        # 会被 safe_load 解析成字符串后直接丢弃——日志表现为「→ 0 个（空/失败）」，
        # 极易误判成源失效。CI 侧 pool_build 早已用 parse_subscription_text，
        # 本机侧漏了这一条，两边口径不一致。俄罗斯侧聚合仓（如 ProxyNodeHub 收录的
        # 那批）几乎全是分享链接，必须补齐。
        out = []
        try:
            doc = yaml.safe_load(txt)
        except Exception:
            doc = None
        if isinstance(doc, dict):
            for proxy in (doc.get("proxies") or []):
                if isinstance(proxy, dict) and proxy.get("server"):
                    out.append(proxy)
        if not out:
            try:
                out = [p for p in common.parse_subscription_text(txt)
                       if isinstance(p, dict) and p.get("server")]
            except Exception:
                out = []
        out = [p for p in out if not common.protocol_gate_reason(p)]
        return even_sample(out, per_source)

    # 总时限 + 逐源回报（任务#133）：不能因为一两个源黑洞化就拖死整轮。
    # 实测：ex.map 会等最慢的那一批，22 个源里只要有一个 SYN 被丢，
    # 整轮就卡在抓取阶段 7 分钟以上、日志一片空白——用户看到的是「没动静」。
    budget = float(getattr(config, "LIVE_FETCH_BUDGET_S", 90))
    fetched: dict[str, list[dict]] = {}
    ex = ThreadPoolExecutor(max_workers=8)
    futs = {ex.submit(_one, u): u for u in urls}
    try:
        for fut in as_completed(futs, timeout=budget):
            url = futs[fut]
            try:
                fetched[url] = fut.result()
            except Exception:
                fetched[url] = []
            short = url.rsplit("/", 1)[-1][:28]
            n = len(fetched[url])
            log(f"实时抓取：{short} → {n} 个" + ("" if n else "（空/失败）"))
    except Exception:
        log(f"实时抓取：超出总时限 {budget:.0f}s，已取到的源先用于本轮，"
            f"剩余 {len(urls) - len(fetched)} 个跳过")
    finally:
        for f in futs:
            f.cancel()
        ex.shutdown(wait=False)

    seen: set[str] = set()
    seen_hp: set[str] = set()      # 任务#138：同 server:port 只留一个身份
    nodes: list[dict] = []
    per_src: dict[str, int] = {}
    dup_hp = 0
    for url, proxies in fetched.items():
        if not proxies:
            continue
        short = url.split("githubusercontent.com/")[-1].split("/")[0] if "githubusercontent" in url else url[:24]
        for proxy in proxies:
            fp = common.fingerprint(proxy)
            if fp in seen:
                continue
            # 同一入口（server:port）换了凭据仍是同一台机器的同一入口，
            # 多留一份只会在测试集里重复消耗名额、并在发布后让用户看到
            # 「多个不同名字的节点其实是同一个」。
            hp = f"{str(proxy.get('server') or '').strip().lower()}:{proxy.get('port')}"
            if hp in seen_hp:
                dup_hp += 1
                continue
            seen.add(fp)
            seen_hp.add(hp)
            per_src[short] = per_src.get(short, 0) + 1
            nodes.append({
                "fp": fp,
                "name": str(proxy.get("name") or "node"),
                "proxy": dict(proxy),
                "origin": "pending",
                "final": False,
                "us_ok": False,
                "src": short,
                "live": True,
            })
    if nodes:
        dead = sum(1 for p in fetched.values() if not p)
        log(f"实时抓取: {len(nodes)} 个节点 / {len(urls)} 个源"
            f"（{len(per_src)} 个源有产出，{dead} 个源抓取失败或为空）"
            + (f"；同入口去重 {dup_hp} 个" if dup_hp else ""))
        try:
            doc_path = os.path.join(workdir, "pending_live.json")
            with open(doc_path, "w", encoding="utf-8") as f:
                json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                           "nodes": [{"fp": n["fp"], "name": n["name"],
                                      "proxy": n["proxy"], "src": n["src"]}
                                     for n in nodes]}, f, ensure_ascii=False)
        except OSError:
            pass
    return nodes


def canon_src(src: str) -> str:
    """把源标识归一到稳定短键：owner/repo → owner；URL → host；短名不变。

    池子侧 `pool_build.src_tag` 产出 `owner/repo`（如 `ermaozi/get_subscribe`），
    本机实时抓取 `fetch_live_pool` 产出短名（如 `ermaozi`），`source_yield.json`
    因此累积两套键（实测 42 键中二者并存），产出率被割裂：采样器只查得到半套
    历史、判死另半套。统一在此归一，两个抓取通道与统计口径共用同一把尺子。
    """
    s = str(src or "?").strip()
    if not s or s == "?":
        return "?"
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("?", 1)[0].split("#", 1)[0]
    parts = [p for p in s.split("/") if p]
    return parts[0][:48] if parts else "?"


def load_source_yield(workdir: str) -> dict[str, dict]:
    """逐源历史产出率（本机实测口径）：{src: {tested, passed}}。

    用途只有一个——把有限的拨测名额向**真能出节点**的源倾斜。此前 14 个源
    平均分配名额，实测结果是 311 个节点测下来 0 通过的大源吃掉 76% 预算
    （见 docs 第 21 节）。产出率是唯一值得优化的目标函数。

    2026-11-20 修复：读取时把短名/全名两套键按 `canon_src` 合并。此前
    `ermaozi`(t=321) 与 `ermaozi/get_subscribe`(t=62) 各记各的，采样器查
    全名 src 时只看得到 62 的样本，历史被严重低估。
    """
    path = os.path.join(workdir, getattr(config, "SOURCE_YIELD_FILE", "source_yield.json"))
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, dict] = {}
    for key, rec in data.items():
        if not isinstance(rec, dict):
            continue
        ck = canon_src(key)
        slot = out.setdefault(ck, {"tested": 0, "passed": 0, "rounds": 0})
        for field in ("tested", "passed", "rounds"):
            slot[field] = int(slot.get(field) or 0) + int(rec.get(field) or 0)
    return out


def note_source_yield(workdir: str, by_source: dict) -> dict:
    """把本轮 by_source 统计累加进 source_yield.json（衰减式，坏源能被淘汰）。"""
    path = os.path.join(workdir, getattr(config, "SOURCE_YIELD_FILE", "source_yield.json"))
    cur = load_source_yield(workdir)
    for src, st in (by_source or {}).items():
        if not isinstance(st, dict):
            continue
        tested = int(st.get("tested") or 0)
        passed = int(st.get("passed") or 0)
        if tested <= 0:
            continue
        src = canon_src(src)  # 归一化后累加，避免短名/全名双键割裂
        rec = cur.get(src) or {"tested": 0, "passed": 0, "rounds": 0}
        # 历史按 0.7 衰减：让最近的实测更有话语权，同时不至于一轮定生死
        rec["tested"] = int(rec.get("tested", 0) * 0.7) + tested
        rec["passed"] = int(rec.get("passed", 0) * 0.7) + passed
        rec["rounds"] = int(rec.get("rounds", 0)) + 1
        cur[src] = rec
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cur, f, ensure_ascii=False, indent=1)
    except OSError as e:
        log(f"警告: 写 source_yield 失败: {e}")
    return cur


# ---- 逐轮源流水账（2026-11-25）：淘汰判据的唯一依据 ----------------------
# source_yield.json 是 0.7 衰减 + int 截断的取样权重，单个 passed 下一轮即被
# 抹成 0，且混入降级轮/试验轮，不能用来判「连续多轮 0 通过」。流水账逐轮原样
# 记录，并带上本轮测试集口径，淘汰只认合格轮。
ROUND_META: dict = {"testset": "unknown", "trial": False,
                    "policy_stats": {}}
LEDGER_FILE = "source_ledger.jsonl"
RETIRE_ROUNDS_N = 6      # 合格轮中连续 0 通过的最少轮数
RETIRE_MIN_TESTED = 150  # 这些轮累计测试数下限（真实 1% 源误判概率 < 25%）
# 已证零产源的每轮探针名额（2026-11-27）。此前它们仍按 min_per*1.5=30 保底，
# 14 个死源 × 30 = 420 个名额/轮（实测中因多 URL/池占比更高，约占半轮预算）。
# 现在只留 5 个探针：一旦有 1 个通过就退出 dead 集（最近 6 轮不再全零），
# 恢复 30 保底——既不饿死复活机会，也不再用半轮预算给死源做体检。
DEAD_SRC_FLOOR = 5


def append_source_ledger(workdir: str, by_source: dict, round_id: str) -> None:
    """每轮每源一行：tested/passed 原值 + 测试集口径 + 是否试验轮。"""
    rows: dict[str, list[int]] = {}
    for src, st in (by_source or {}).items():
        if not isinstance(st, dict) or int(st.get("tested") or 0) <= 0:
            continue
        r = rows.setdefault(canon_src(src), [0, 0])
        r[0] += int(st.get("tested") or 0)
        r[1] += int(st.get("passed") or 0)
    qualified = ROUND_META.get("testset") == "ci_pool" and not ROUND_META.get("trial")
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        with open(os.path.join(workdir, LEDGER_FILE), "a", encoding="utf-8") as f:
            for src, (t, p) in sorted(rows.items()):
                f.write(json.dumps({"ts": ts, "round": round_id, "src": src,
                                    "tested": t, "passed": p,
                                    "testset": ROUND_META.get("testset"),
                                    "trial": bool(ROUND_META.get("trial")),
                                    "qualified": qualified},
                                   ensure_ascii=False) + "\n")
    except OSError as e:
        log(f"警告: 写源流水账失败: {e}")


def source_retire_candidates(workdir: str, n: int = RETIRE_ROUNDS_N,
                             min_tested: int = RETIRE_MIN_TESTED) -> list[dict]:
    """只读：合格轮中**最近 n 轮**全部 0 通过且累计 tested≥min_tested 的源。

    只出候选，不删任何源——是否淘汰由用户逐个确认。某源某轮无记录（抓取
    失败/未被取样）不算 0 通过，也不打断连续性，只是不计入。
    """
    per: dict[str, list[dict]] = {}
    try:
        with open(os.path.join(workdir, LEDGER_FILE), encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("qualified"):
                    per.setdefault(r["src"], []).append(r)
    except OSError:
        return []
    out = []
    for src, rs in per.items():
        last = rs[-n:]
        if len(last) < n:
            continue
        t = sum(r["tested"] for r in last)
        if all(r["passed"] == 0 for r in last) and t >= min_tested:
            out.append({"src": src, "rounds": len(last), "tested": t,
                        "since": last[0]["ts"], "until": last[-1]["ts"]})
    return sorted(out, key=lambda d: -d["tested"])


def pool_sample(pool: list[dict], limit: int, yields: dict | None = None,
                round_id: str = "", min_per: int | None = None,
                dead_srcs: set[str] | None = None) -> list[dict]:
    """从 CI 池子里按「逐源历史产出率」取样，返回待测节点（纯函数）。

    为什么不是均匀抽样：各源产出率差两个数量级（实测 33% vs 0%）。均匀抽样
    等于把 96% 的名额浪费在几乎不出节点的源上。做法是四层：

      1. 保底：每源先给 min_per 个，保证新源/未评源有机会被验证（否则它
         永远没有历史、永远拿不到名额，形成自我实现的淘汰）；
      2. 余量按产出率权重分配，单源不超过总量的 45%——防止一个大源把
         整轮测试变成它一家的体检；
      3. 源内用轮次 id 做种子随机取，跨轮次自然轮换，池子最终被cover；
      4. **已证零产源限流**（2026-11-27）：`dead_srcs` 是 source_ledger 中
         连续 6 个合格轮 0 通过、累计 tested>=150 的源。它们只拿
         DEAD_SRC_FLOOR 个探针名额，其余预算让给有产出的源。此前这些源仍
         按 30 个保底，14 个死源占掉半轮拨测预算；一旦某个源在探针里通过
         1 个节点，它就不再满足「最近 6 轮全零」，自动退出 dead 集。

    产出率用 (passed+1)/(tested+20) 平滑：新源默认约 5%，既不吹高也不判死。
    """
    limit = max(0, int(limit))
    if not pool or limit <= 0:
        return []
    yields = yields or {}
    min_per = int(min_per if min_per is not None else
                  getattr(config, "POOL_MIN_PER_SRC", 20))
    dead = {canon_src(s) for s in (dead_srcs or ())}
    by: dict[str, list[dict]] = {}
    for n in pool:
        by.setdefault(canon_src(n.get("src")), []).append(n)

    def rate(src: str) -> float:
        rec = yields.get(src) or {}
        t = float(rec.get("tested") or 0)
        p = float(rec.get("passed") or 0)
        return (p + 1.0) / (t + 20.0)

    def floor_for(src: str) -> int:
        """每源保底名额。

        2026-11-21 15:40 重要修正（用户「资源日渐枯竭」的真正机制）：
        原逻辑「p==0 且 t>=60 → 只给 max(5, min_per//2)=10 个」形成**自锁**：
          判据严 → 该源 60 个全不通过 → 判「零产出」→ 每轮只给 10 个名额
          → 10 个里仍测不出 → 继续零产出 → 永久钉死。
        实测证据：source_yield.json 里 24 源有 20 源 passed=0 被钉在 10 个名额，
        而它们握着 2278 个候选里的绝大多数；POOL_SAMPLE_N=2600 却只取样 1203。
        **更致命的是口径错配**：这些 tested/passed 是旧 gstatic 判据下积累的，
        判据已换成推特（更严），历史「零产出」只反映判据变更，不再反映源的质量。
        用旧地图导航新路线，等于把 80% 的货源变相删掉——用户直觉完全正确。

        现策略：零产出源保底提到 min_per*1.5（默认 30），仍保留惩罚但不饿死；
        真正的「判死」门槛从 t>=60 提到 t>=150，要求更多证据。
        """
        if src in dead:
            return DEAD_SRC_FLOOR
        rec = yields.get(src) or {}
        t = int(rec.get("tested") or 0)
        p = int(rec.get("passed") or 0)
        if t == 0:
            return min_per
        if p == 0 and t >= 150:
            return max(30, int(min_per * 1.5))
        return min_per

    def hard_cap(src: str) -> int:
        """单源上界：正常 45%，已证零产出则收紧到 35%（2026-11-21 15:40 放宽）。

        原为「收紧到探针级 = floor_for」，配合 floor_for 的 10 个保底，把零产出源
        彻底锁死在 10 个名额——2278 个候选只能取样 1203，其余从未被测过。
        现保留「防止单源吃掉整轮」的初衷（35% 上限仍远低于 45%），但不再把
        零产出源饿死。判死门槛同步从 tested>=60 提到 >=150（更多证据）。
        """
        if src in dead:
            return DEAD_SRC_FLOOR
        rec = yields.get(src) or {}
        if int(rec.get("passed") or 0) == 0 and int(rec.get("tested") or 0) >= 150:
            return max(30, int(limit * 0.35))
        return max(1, int(limit * 0.45))

    alloc: dict[str, int] = {}
    for src, items in by.items():
        alloc[src] = min(len(items), floor_for(src), hard_cap(src))
    used = sum(alloc.values())
    remaining = limit - used
    if remaining > 0:
        weights = {src: rate(src) for src in by}
        total_w = sum(weights.values()) or 1.0
        # 先按权重分配一次
        for src in sorted(by, key=lambda s: -weights[s]):
            room = min(len(by[src]) - alloc[src], hard_cap(src) - alloc[src])
            if room <= 0:
                continue
            want = int(round(remaining * weights[src] / total_w))
            add = max(0, min(room, want))
            alloc[src] += add
            remaining -= add
        # 取整会剩零头；再按权重从高到低补齐，直到没有余量或没人还有空间
        # （单源上限是有意的：不让一个大源把整轮变成它一家的体检）
        while remaining > 0:
            progressed = False
            for src in sorted(by, key=lambda s: -weights[s]):
                if remaining <= 0:
                    break
                room = min(len(by[src]) - alloc[src], hard_cap(src) - alloc[src])
                if room <= 0:
                    continue
                add = max(1, min(room, remaining))
                alloc[src] += add
                remaining -= add
                progressed = True
            if not progressed:
                break
    out: list[dict] = []
    for src, items in by.items():
        k = alloc.get(src, 0)
        if k <= 0:
            continue
        if k >= len(items):
            out.extend(items)
            continue
        out.extend(random.Random(f"{src}|{round_id}").sample(items, k))
    return out


def _pool_dispatch_stamp_path(workdir: str) -> str:
    return os.path.join(workdir, "pool_keepalive.json")


def _pool_last_dispatch(workdir: str) -> float:
    try:
        with open(_pool_dispatch_stamp_path(workdir), encoding="utf-8") as f:
            return float((json.load(f) or {}).get("last_dispatch_ts") or 0)
    except Exception:
        return 0.0


def _note_pool_dispatch(workdir: str, ts: float | None = None) -> None:
    try:
        with open(_pool_dispatch_stamp_path(workdir), "w", encoding="utf-8") as f:
            json.dump({"last_dispatch_ts": time.time() if ts is None else float(ts)}, f)
    except Exception:
        pass


def dispatch_pool_refresh(workdir: str, why: str, logger=None) -> bool | None:
    """带冷却的 pool-refresh 触发（2026-11-30）。True/False；冷却中返回 None。

    实证：池子缺失、下载失败、龄期未知这三条路径旧代码直接 return，既不
    dispatch、也不留任何以后可重试的痕迹——而这恰恰是最需要重建的时候。
    现在所有「拿不到可用池子」的路径统一走这里，用
    POOL_DISPATCH_COOLDOWN_S（默认 30 分钟）冷却避免一轮内重复触发。
    """
    _log = logger or log
    now = time.time()
    last = _pool_last_dispatch(workdir)
    cooldown = float(getattr(config, "POOL_DISPATCH_COOLDOWN_S", 1800) or 0)
    if last and cooldown > 0 and now - last < cooldown:
        _log(f"池子保活: {why}；{int(now - last)}s 前刚请求过重建，冷却中")
        return None
    try:
        ok, msg = gh_compat.dispatch_workflow(
            getattr(config, "POOL_WORKFLOW", "pool-refresh.yml"))
    except Exception as e:  # noqa: BLE001 - 触发失败绝不能拖垮本轮
        ok, msg = False, f"{type(e).__name__}: {e}"
    _note_pool_dispatch(workdir, now)
    _log(f"池子保活: {why} → 重建请求 {'成功' if ok else '失败'}：{msg}")
    return ok


def pool_keepalive(workdir: str, logger=None) -> float | None:
    """池子保活：不开跑实测也要检查 CI 池年龄，过旧就触发重建（2026-11-21）。

    缺口（实证）：`round_guard` 以「资产未超龄」跳过本轮时，cn_probe 整个不启动，
    load_ci_pool 里的自愈触发自然也不会执行。于是池子从上一轮发布起一路放旧：
    09:00 轮跳过（资产 9.6h < 10h 线）时，池子已 3.7h 未刷新；再放旧到超过
    POOL_MAX_AGE_H(4h)，load_ci_pool 会直接判定「过旧不使用」，只剩节点库与
    实时抓取——这是产出悄无声息下滑的隐性机制，日志里看不出来。

    成本：一次 pool.json.gz 读取（~115KB）+ 必要时一次 workflow_dispatch，<1s。
    失败只记一行，绝不阻断本地轮次。
    """
    tag = getattr(config, "POOL_RELEASE_TAG", "pool")
    name = getattr(config, "POOL_FILE", "pool.json") + ".gz"
    dest = os.path.join(workdir, "_pool_keepalive.json.gz")
    # 可注入 logger（2026-11-23）：本函数由 local_round 调用时，默认 log() 走
    # stdout，而计划任务无人接收 stdout——保活的成功/失败在 local_round.log
    # 里完全不可见，导致「池子 5 小时没刷新」查不到任何痕迹。
    _log = logger or log
    age_h = None
    try:
        if gh_download(tag, name, dest, retries=2):
            with gzip.open(dest, "rt", encoding="utf-8") as f:
                ts = parse_ts(json.load(f).get("generated_at"))
            if ts is not None:
                age_h = (datetime.datetime.now(datetime.timezone.utc)
                         - ts).total_seconds() / 3600
    except Exception as e:  # noqa: BLE001
        _log(f"池子保活: 读取龄期失败（{type(e).__name__}）")
    finally:
        try:
            os.remove(dest)
        except OSError:
            pass

    if age_h is None:
        # 2026-11-30：读不到龄期通常意味着池子缺失/下载失败，此前直接 return，
        # 池子永远不会被重建。
        dispatch_pool_refresh(workdir, "池子缺失或龄期读取失败", logger=_log)
        return None
    trigger_h = float(getattr(config, "POOL_TRIGGER_AGE_H", 0.75))
    if age_h > trigger_h:
        dispatch_pool_refresh(
            workdir,
            f"CI 池已 {age_h:.2f}h 未更新（> {trigger_h:.2f}h）",
            logger=_log)
    else:
        _log(f"池子保活: CI 池龄期 {age_h:.2f}h，无需重建")
    return age_h


def load_ci_pool(workdir: str, tag: str | None = None, max_age_h: float | None = None,
                 round_id: str = "") -> list[dict]:
    """下载 CI 构建的候选池（海外抓取），返回与 pending 同形的节点。

    ⚠️ 池子所在的 **Release tag 与主资产不同**：主资产在 `sub`（每轮覆盖），
    池子在 `config.POOL_RELEASE_TAG`（默认 `pool`，CI 每 20 分钟覆盖）。

    任务#140 的架构（抓源与初选在 GitHub、本机只做实测）**因为这一条没接上
    而从未真正生效**：调用方把自己那轮的 `tag`（= `sub`）传进来，于是每轮都在
    `sub` 的资产里找 `pool.json.gz`，必然找不到 → 一律「下载失败」→ 一律降级
    本机自抓。日志看起来像是"网络拿不到池子"，实际是找错了仓库里的位置。
    `tag` 参数保留仅作兼容，**真实取值只认 config.POOL_RELEASE_TAG**。

    返回空列表表示「本轮拿不到可用池子」，由调用方决定是否降级自抓。
    龄期超过 POOL_MAX_AGE_H 视为不可用：免费节点寿命以小时计，池子越旧
    有效率衰减越快，本地实测预算不该花在已经凉了的名单上。
    """
    pool_tag = getattr(config, "POOL_RELEASE_TAG", "pool")
    if tag and tag != pool_tag:
        log(f"提示: 候选池在 release「{pool_tag}」，不在本轮资产「{tag}」——按池子 tag 取")
    tag = pool_tag
    name = getattr(config, "POOL_FILE", "pool.json") + ".gz"
    dest = os.path.join(workdir, name)
    try:
        if os.path.exists(dest):
            os.remove(dest)          # 防止下载失败时误用上一轮的旧池子
    except OSError:
        pass
    # 多试几次：CI 每 20 分钟 --clobber 覆盖同名资产，覆盖瞬间会 404；
    # 家宽到 GitHub 对象存储也只有 10~30KB/s，一次抖动不该让整轮降级自抓。
    if not gh_download(tag, name, dest, retries=3):
        log(f"CI 候选池: 下载失败（release「{tag}」无 {name} 或网络不可用）")
        dispatch_pool_refresh(workdir, "CI 候选池下载失败", logger=log)
        return []
    try:
        with gzip.open(dest, "rt", encoding="utf-8") as f:
            doc = json.load(f)
    except Exception as e:
        log(f"CI 候选池: 解析失败 {e}")
        dispatch_pool_refresh(workdir, "CI 候选池解析失败", logger=log)
        return []
    ts = parse_ts(doc.get("generated_at"))
    age_h = None
    if ts is not None:
        age_h = (datetime.datetime.now(datetime.timezone.utc) - ts).total_seconds() / 3600
    limit_h = float(max_age_h if max_age_h is not None else
                    getattr(config, "POOL_MAX_AGE_H", 4.0))
    if age_h is None:
        # 2026-11-30：龄期未知 ≠ 新鲜。CI 的 pool_build 必定写 generated_at，
        # 缺失只可能是文件损坏/来源不明；按不可用处理并触发重建。
        log("CI 候选池: 龄期未知（generated_at 缺失/非法），不使用")
        dispatch_pool_refresh(workdir, "CI 候选池龄期未知", logger=log)
        return []
    if age_h > limit_h:
        log(f"CI 候选池: 过旧（{age_h:.1f}h > {limit_h:.0f}h），不使用")
        dispatch_pool_refresh(workdir, "CI 候选池过旧", logger=log)
        return []
    raw = doc.get("nodes") or []
    nodes = []
    for n in raw:
        proxy = n.get("proxy") if isinstance(n, dict) else None
        if not isinstance(proxy, dict) or not proxy.get("server"):
            continue
        if common.protocol_gate_reason(proxy):
            continue
        nodes.append({
            "fp": n.get("fp") or common.fingerprint(proxy),
            "name": str(proxy.get("name") or "node"),
            "proxy": dict(proxy),
            "origin": "pending",
            "final": False,
            "us_ok": False,
            "src": str(n.get("src") or "?"),
            "live": True,
        })
    srcs = {n["src"] for n in nodes}
    age_txt = f"{age_h:.1f}h" if age_h is not None else "龄期未知"
    log(f"CI 候选池: {len(nodes)} 个 / {len(srcs)} 个源（{age_txt} 前构建，海外抓取）")
    # 自愈：池子偏旧就自己拍一下 CI（GitHub 的 schedule 在本仓库从未触发过，
    # 见 gh_compat.dispatch_workflow 的说明）。只触发不等待——本轮用现有的，
    # 下一轮就有新的。失败只记一行，绝不影响本轮。
    _trigger_h = float(getattr(config, "POOL_TRIGGER_AGE_H", 0.75))
    if age_h > _trigger_h:
        dispatch_pool_refresh(
            workdir, f"CI 候选池已旧（{age_h:.1f}h > {_trigger_h:.2f}h）",
            logger=log)
    return nodes


def load_carryover(main_clash: str) -> list[dict]:
    """当前主资产（上一轮发布集）-> carryover 节点（滚动携带+自清洁）。"""
    if not os.path.exists(main_clash):
        return []
    try:
        with open(main_clash, encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
    except Exception as e:
        log(f"警告: 解析主资产失败: {e}")
        return []
    nodes = []
    # 策略屏蔽（用户 2026-11-20；2026-11-30 加物理指纹）：上一轮主资产里被
    # 屏蔽的节点不再 carryover，否则会靠滚动携带永久常驻，发布侧过滤也会被
    # 下一轮重新带回。地区 + provider_key 同一口径。
    for p in cfg.get("proxies", []) or []:
        if not isinstance(p, dict) or not p.get("server"):
            continue
        if node_block_reason(p):
            continue
        nodes.append({
            "fp": common.fingerprint(p),
            "name": str(p.get("name") or "node"),
            "proxy": dict(p),
            "origin": "carryover",
            # final 语义修正（2026-10-24 任务#96）：final = 本轮实测通过，
            # 由 main() 在拨测通过后统一置位。carryover 继承自上一轮发布集，
            # 上一轮通过≠本轮通过，此处不再硬编码 True（否则报告 nodes[] 里
            # 未复测/未通过的 carryover 节点会带着 final=True「带病上榜」，
            # 且 verified_rank 的双 vantage 判据被继承标记污染）。
            "final": False,
            "us_ok": False,  # 上一轮是美国视角，未知；仅作参考
        })
    return nodes


def load_slow_carryover(workdir: str, exclude_fps: set[str]) -> list[dict]:
    """第二资产（慢档）-> 回炉复测节点（2026-10-28 修复）。

    旧实现只从主资产加载 carryover：节点一旦降级慢档就永远退出测试集，
    即使下一轮已恢复也再无机会——「AI 慢档提级」设计因此空转（实证：
    6 个存活的 carryover 慢档节点滞留第二资产，其中含用户本地实测可用的
    节点）。此处从本地最新慢档资产加载，按 fingerprint 去重（与主资产
    carryover / 待测池重叠者跳过），origin 仍标 carryover。
    """
    cands: list[str] = []
    for pat in ("p_*_d.yaml", "verified_degraded_clash.yaml"):
        cands += glob.glob(os.path.join(workdir, pat))
    if not cands:
        return []
    path = max(cands, key=os.path.getmtime)  # 只取最新一份
    try:
        with open(path, encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
    except Exception as e:
        log(f"警告: 解析慢档资产失败: {e}")
        return []
    nodes = []
    blocked = 0
    for p in cfg.get("proxies", []) or []:
        if not isinstance(p, dict) or not p.get("server"):
            continue
        # 2026-11-30：第二资产此前没有地区/指纹过滤，实测 7 个意大利节点
        # 每轮被回炉复测、再被发布闸门剔除，形成空转循环。与主资产同一口径。
        if node_block_reason(p):
            blocked += 1
            continue
        fp = common.fingerprint(p)
        if fp in exclude_fps:
            continue
        exclude_fps.add(fp)
        nodes.append({
            "fp": fp,
            "name": str(p.get("name") or "node"),
            "proxy": dict(p),
            "origin": "carryover",
            "final": False,
            "us_ok": False,
        })
    if nodes or blocked:
        log(f"慢档回炉: {len(nodes)} 个第二资产节点并入复测集"
            f"（{os.path.basename(path)}）"
            + (f"；{blocked} 个被策略屏蔽（地区/物理指纹）不再回炉" if blocked else ""))
        if blocked == 0 and nodes:
            log_policy_canary({}, "慢档回炉")  # 命中 0 → 提示规则可能已失效
    return nodes


def _lib_path(workdir: str) -> str:
    return os.path.join(workdir, config.NODE_LIBRARY_FILE)


def _epoch_of(stamp) -> float:
    """ISO 时间串 -> epoch 秒；不可解析返回 0（视为最旧）。"""
    try:
        dt = datetime.datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def save_node_library(nodes: list[dict], workdir: str, stamp: str,
                      tested: list[tuple[dict, bool]] | None = None) -> int:
    """把本轮通过/降级节点的**完整配置**存档（任务#117），供后续轮次跨源复测。

    动机：carryover 只从「上一轮主资产 + 上一轮第二资产」滚动。节点连续两轮
    没通过（晚高峰拥堵很常见）配置即彻底丢失——实测 cn_history 存着 781 个
    「历史通过过」的指纹、338 个「通过 ≥3 次」，本地却一个配置都找不回
    （clean_clash 仅 60 个）。没有节点库，订阅数量只能随源供给波动，
    这是「时多时少」的机制根源。

    只存通过/降级（有真实流量）的节点，不存从没通过的——避免库里沉淀垃圾。

    **任务#130 补正**：原实现只存「本轮通过 + 慢档」，于是每个节点只要有一轮
    没通过（晚高峰、抖动、过了新闸门），配置就彻底丢失——池子只减不增，
    这是「订阅源锐减」的机制根源之一。现在 `tested` 把**本轮测过的全部节点**
    都写进库（含失败的），只记 last_seen / fails，不增加 passes；
    裁剪也改为按 last_seen，而非 last_pass——否则「最近没通过」的记录会被清掉，
    等于又把复测入口堵回去。
    """
    path = _lib_path(workdir)
    lib: dict = {}
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                lib = (json.load(f) or {}).get("nodes") or {}
        except Exception:
            lib = {}
    now = time.time()
    added = 0
    for n in nodes:
        p = n.get("proxy")
        if not isinstance(p, dict) or not p.get("server"):
            continue
        rec = lib.get(n["fp"]) or {"passes": 0}
        rec["proxy"] = dict(p)
        rec["last_pass"] = stamp
        rec["last_probe_ts"] = int(now)
        rec["passes"] = int(rec.get("passes") or 0) + 1
        lib[n["fp"]] = rec
        added += 1
    # 全量测试记录：只更新存在性/计数，不增加 passes
    for n, ok in (tested or []):
        p = n.get("proxy")
        if not isinstance(p, dict) or not p.get("server"):
            continue
        rec = lib.get(n["fp"]) or {"passes": 0}
        rec.setdefault("proxy", dict(p))
        rec["last_seen_ts"] = int(now)
        rec["last_ok"] = bool(ok)
        rec["fails"] = 0 if ok else int(rec.get("fails") or 0) + 1
        # 可用性不达标（免流白名单型）单列标记：这类节点复测再多次也过不了
        # 真实站点，继续排队只是浪费拨测预算（任务#131）。
        if n.get("_usability_fail"):
            rec["usability_bad_ts"] = int(now)
            rec["usability_reason"] = n.get("_usability_fail")
        lib[n["fp"]] = rec

    # 裁剪按「最近一次见到」而不是「最近一次通过」：后者会把仍在复测中的
    # 节点清掉，等于把复测入口重新堵死（任务#130）。
    cutoff = now - config.NODE_LIBRARY_MAX_AGE_D * 86400
    lib = {k: v for k, v in lib.items()
           if max(_epoch_of(v.get("last_pass")), float(v.get("last_seen_ts") or 0)) >= cutoff}
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"nodes": lib}, f, ensure_ascii=False)
    except Exception as e:
        log(f"警告: 节点库写入失败: {e}")
        return 0
    return added


def load_node_library(workdir: str, exclude_fps: set[str], *,
                      limit: int | None = None) -> list[dict]:
    """从节点库挑「历史通过过、本轮尚未入池」的节点复测（任务#117）。

    2026-11-24 改判据方向（实测驱动）：
      旧实现按 passes 降序取前 N 个，注释写「通过次数是长期可用的最强证据」。
      但 passes 是**累计值**，高 passes 往往意味着「很久以前很稳、现在早废」——
      实测 140 个库节点（7 天内通过过、≥2 次、不在当前发布集）稳定 21.4%，
      而库里 17613 条从无通过记录的点同样参与排序竞争，实际被选中的偏老。
      现改为「先按最近一次通过时间降序」，并通过 NODE_LIBRARY_PASS_AGE_D
      设一个通过龄期窗口：超过窗口的库节点不再占复测名额（节点会衰减，
      捞回来也大概率是死的，白烧稳定性复测的 3 次采样）。
    """
    path = _lib_path(workdir)
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as f:
            lib = (json.load(f) or {}).get("nodes") or {}
    except Exception:
        return []
    limit = config.NODE_LIBRARY_LOAD_LIMIT if limit is None else limit
    now = time.time()
    quiet_s = float(getattr(config, "NODE_LIBRARY_RETEST_H", 6)) * 3600
    pass_age_s = float(getattr(config, "NODE_LIBRARY_PASS_AGE_D", 10)) * 86400
    cands = []
    skipped_fresh = 0
    skipped_stale = 0
    for fp, rec in lib.items():
        if fp in exclude_fps:
            continue
        p = rec.get("proxy")
        if not isinstance(p, dict) or not p.get("server"):
            continue
        # 被策略屏蔽（地区/物理指纹）的库节点不占复测名额（2026-11-24，
        # 2026-11-30 扩到 provider_key）：发布侧一定会被剔除，捞回来测等于
        # 白烧一轮稳定性复测。与 load_carryover 的口径保持一致。
        if node_block_reason(p):
            continue
        bad_ts = float(rec.get("usability_bad_ts") or 0)
        if bad_ts and now - bad_ts < float(getattr(config, "USABILITY_BAD_QUIET_D", 7)) * 86400:
            continue      # 可用性判定不合格的节点，静默期内不再占复测名额
        last_pass = _epoch_of(rec.get("last_pass"))
        if pass_age_s > 0 and (not last_pass or now - last_pass > pass_age_s):
            skipped_stale += 1
            continue      # 通过记录过旧：衰减概率高，不占名额
        seen = float(rec.get("last_seen_ts") or 0) or last_pass
        # 刚测过的让位：否则高 passes 的节点每轮都占满名额，新血永远进不来
        if now - seen < quiet_s:
            skipped_fresh += 1
            continue
        cands.append((last_pass, int(rec.get("passes") or 0), seen, fp, p))
    # 最近通过优先（存活率的最强单一预测因子）；同档内 passes 多优先，
    # 再审最近没测的优先（轮转，避免同几条霸占名额）。
    cands.sort(key=lambda x: (-x[0], -x[1], x[2]))
    per_srv = int(getattr(config, "NODE_LIBRARY_PER_SERVER", 0) or 0)
    by_srv: dict[str, int] = {}
    out: list[dict] = []
    for last_pass, passes, seen, fp, p in cands:
        if len(out) >= limit:
            break
        srv = str(p.get("server") or "?")
        if per_srv and by_srv.get(srv, 0) >= per_srv:
            continue      # 同一台机器的第 N+1 个小号：不占名额，让给别的主机
        by_srv[srv] = by_srv.get(srv, 0) + 1
        exclude_fps.add(fp)
        out.append({
            "fp": fp,
            "name": str(p.get("name") or "node"),
            "proxy": dict(p),
            "origin": "carryover",
            "final": False,
            "us_ok": False,
        })
    if out or skipped_fresh or skipped_stale:
        log(f"节点库: {len(out)} 个历史节点并入复测集"
            f"（库内共 {len(lib)} 个；{skipped_fresh} 个刚测过让位，"
            f"{skipped_stale} 个通过记录超 {pass_age_s / 86400:.0f} 天不用，"
            f"本轮取 {limit}，按最近通过时间优先，同机 ≤{per_srv or '∞'}；"
            f"覆盖 {len(by_srv)} 台主机）")
    return out


def load_user_pool(workdir: str, tag: str, learning: dict | None) -> list[dict]:
    """用户实测验证常驻池（任务#119）。

    返回「用户本地判定 alive 且完整配置可恢复」的节点，每轮无条件并入主资产。
    设计依据（实证，勿删）：
      * 用户家宽与沙箱（腾讯云上海）是两条不同路径，8 个用户实测 alive 的
        节点在沙箱 0 通过，其中 6 个握手失败、2 个仅 38~40KB/s；用沙箱结果
        否决用户地面真相是系统性误杀。
      * 本轮 310 个候选中 294 个在 delay 初筛即被淘汰，根本不在 degraded 里，
        旧的 select_alive_keeps 对它们完全无感——这是「越测越少」的断点。
    因此池内节点不参与沙箱准入判定，沙箱结果只用于排序/标注。dead 仍硬否决，
    超时按 config.USER_POOL_MAX_AGE_S 退役（不搞「一周集体失忆」式一刀切）。
    """
    path = os.path.join(REPO_ROOT, config.USER_POOL_FILE)
    if not os.path.exists(path):
        alt = os.path.join(workdir, config.USER_POOL_FILE)
        if not os.path.exists(alt):
            gh_download(tag, config.USER_POOL_FILE, alt)
        if os.path.exists(alt):
            path = alt
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as f:
            recs = (json.load(f) or {}).get("nodes") or {}
    except Exception as e:
        log(f"警告: 用户验证池读取失败: {type(e).__name__}: {e}")
        return []
    now = time.time()
    out: list[dict] = []
    for i, (fp, rec) in enumerate(recs.items()):
        if str(rec.get("verdict") or "").lower() != "alive":
            continue
        p = rec.get("proxy")
        if not isinstance(p, dict) or not p.get("server"):
            continue
        ts = float(rec.get("ts") or 0)
        if ts and (now - ts) > config.USER_POOL_MAX_AGE_S:
            continue
        name = str(rec.get("name") or p.get("name") or "node")
        if user_verdict({"fp": fp, "name": name}, learning) == "dead":
            continue
        out.append({
            "fp": fp,
            "name": name,
            "proxy": dict(p),
            "origin": "user_pool",
            "final": False,
            "us_ok": False,
            "probe_name": f"userpool_{i}",
            "_user_verified": True,
            "_user_ts": ts,
            "_user_stale": bool(ts and (now - ts) > config.USER_POOL_STALE_S),
        })
    return out


def split_user_pool(pool: list[dict], *, same_vantage: bool) -> tuple[list[dict], list[dict]]:
    """把用户池节点分成「必须本轮复测」与「可豁免直发」两组（任务#122）。

    背景（2026-11-05 实证）：发布 15 个节点，用户本地 FlClash 6 超时 1 失败；
    现场复测发现**坏的 7 个恰好就是池里 7 个未复测节点，delay 阶段全灭**
    （证据年龄 7.3 天）。旧逻辑对池内节点一律免测、只在日志里写一句
    「建议复验」就把它们并进主资产——明知过期仍直发，是「测得准」的直接漏洞。

    新规则（两条，缺一不可）：
      * **同 vantage**（本机家宽跑的家宽实测）→ 全部必须复测：
        原豁免理由是「沙箱路径 ≠ 用户家宽路径」，同一 vantage 下这个理由不存在；
      * **证据过期**（超过 USER_POOL_STALE_S）→ 无论哪个 vantage 都必须复测：
        过期证据等于没有证据。

    返回 (require, exempt)；纯函数，便于回归。
    """
    require: list[dict] = []
    exempt: list[dict] = []
    for n in pool:
        if same_vantage or n.get("_user_stale"):
            require.append(n)
        else:
            exempt.append(n)
    return require, exempt


def _pool_unrecoverable(workdir: str) -> list[str]:
    """池里没找回配置的用户 alive 节点名（如实留痕，供用户补录，绝不编造）。"""
    for path in (os.path.join(REPO_ROOT, config.USER_POOL_FILE),
                 os.path.join(workdir, config.USER_POOL_FILE)):
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    return list((json.load(f) or {}).get("unrecoverable") or [])
            except Exception:
                return []
    return []


def dedup_nodes(groups: list[tuple[str, list[dict]]]) -> list[dict]:
    """按 (origin 优先级, 出现顺序) 去重；探测名保证全局唯一（mihomo 硬性要求）。

    2026-10-16 修复：旧实现用 `used_names[name] += 1` 计数生成 `name#n`，
    但当原始名本身已带 `#2` 后缀时（订阅源常见），会与计数生成的 `#2` 撞名，
    导致 mihomo 启动即报 "is the duplicate name" 并退出，cn_probe 熔断（exit 3），
    实测集永远发不出来。改用「全局已用名集合 + 冲突时递增加后缀直到不重复」，
    无论原始名长什么样都保证唯一。
    """
    seen_fp: dict[str, dict] = {}
    for _origin, nodes in groups:
        for n in nodes:
            seen_fp.setdefault(n["fp"], n)
    out: list[dict] = []
    used: set[str] = set()
    for n in seen_fp.values():
        base = n["name"]
        name = base
        if name in used:
            i = 2
            while f"{base}#{i}" in used:
                i += 1
            name = f"{base}#{i}"
        used.add(name)
        n["probe_name"] = name
        out.append(n)
    return out


# ---------------------------------------------------------------- mihomo
def mihomo_asset(plat: str | None = None) -> tuple[str, str]:
    """返回 (Release 资产名, 解包后二进制文件名)。

    平台差异（任务#121）：
      * Linux 沙箱：`mihomo-linux-amd64-vX.gz`（原样，不改沙箱行为）；
      * Windows 本机：`mihomo-windows-amd64-compatible-vX.zip`——
        选 `compatible` 而非 amd64-v3，因为 v3 需要 AVX2，老 CPU（Ivy Bridge
        级别的 i7-3770）跑 v3 会直接 illegal instruction；compatible 是官方
        提供的最大兼容构建，性能足够拨测。

    `plat` 显式传入时按该平台返回（测试用），默认按当前系统判断。
    """
    ver = MIHOMO_VERSION
    if plat is None:
        plat = "nt" if os.name == "nt" else "posix"
    if plat == "nt":
        arch = platform.machine().lower()
        if arch in ("arm64", "aarch64"):
            return f"mihomo-windows-arm64-{ver}.zip", "mihomo.exe"
        if arch in ("x86", "i386", "i686"):
            return f"mihomo-windows-386-{ver}.zip", "mihomo.exe"
        return f"mihomo-windows-amd64-compatible-{ver}.zip", "mihomo.exe"
    return f"mihomo-linux-amd64-{ver}.gz", "mihomo"


def _extract_mihomo(archive: str, dest: str, asset_name: str) -> bool:
    """解包 mihomo（zip 或 gz）。用标准库而非外部 `gunzip`/`unzip`：

    Windows 上没有 `gunzip`，原实现（curl + gunzip）在那边必然失败；
    标准库两条路都能走，沙箱行为不变。
    """
    try:
        if asset_name.endswith(".zip"):
            with zipfile.ZipFile(archive) as zf:
                cand = [n for n in zf.namelist()
                        if os.path.basename(n).lower().startswith("mihomo")]
                if not cand:
                    return False
                with zf.open(cand[0]) as src, open(dest, "wb") as out:
                    shutil.copyfileobj(src, out)
        else:
            with gzip.open(archive, "rb") as src, open(dest, "wb") as out:
                shutil.copyfileobj(src, out)
        return os.path.exists(dest) and os.path.getsize(dest) > 0
    except (OSError, zipfile.BadZipFile, EOFError):
        return False


def ensure_mihomo(workdir: str) -> str | None:
    """找到或下载可用的 mihomo，返回可执行文件路径（失败返回 None）。"""
    _, exe = mihomo_asset()
    for local in ("/usr/local/bin/mihomo", os.path.join(workdir, exe)):
        if os.path.exists(local):
            v = run([local, "-v"])
            if (v.returncode == 0
                    and MIHOMO_VERSION.lstrip("v") in (v.stdout or "") + (v.stderr or "")):
                return local
    dest = os.path.join(workdir, exe)
    asset, _ = mihomo_asset()
    url = (f"https://github.com/MetaCubeX/mihomo/releases/download/"
           f"{MIHOMO_VERSION}/{asset}")
    archive = f"{dest}.dl"
    for i in range(3):
        # 下载交给 gh_compat.download_url：直连优先、失败走镜像。
        # 家宽直连 GitHub 资产常被挂住，没有镜像层这一步本机永远拿不到 mihomo。
        ok = gh_compat.download_url(url, archive, max_time=420)
        if ok and _extract_mihomo(archive, dest, asset):
            if os.name != "nt":
                os.chmod(dest, 0o755)
            try:
                os.unlink(archive)
            except OSError:
                pass
            return dest
        time.sleep(3 * (i + 1))
    return None


def free_port(start: int) -> int:
    for p in range(start, start + 20):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    return start


def wait_controller(port: int, timeout: int = 30) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/version", timeout=3) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def api_get(port: int, path: str, timeout: int = 10) -> dict | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=timeout) as r:
            return json.loads(r.read().decode())
    except Exception:
        return None


def api_put(port: int, path: str, body: dict) -> bool:
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}", data=json.dumps(body).encode(),
            method="PUT", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status == 204
    except Exception:
        return False


def delay_test(port: int, name: str) -> dict:
    """单节点延迟测试：HTTPS generate_204，失败重试一次。"""
    quoted = urllib.parse.quote(name, safe="")
    for attempt, timeout in enumerate((DELAY_TIMEOUT_MS, 8000)):
        data = api_get(port, f"/proxies/{quoted}/delay"
                             f"?url={urllib.parse.quote(GENERATE_204, safe='')}"
                             f"&timeout={timeout}", timeout=timeout / 1000 + 5)
        if data and isinstance(data.get("delay"), (int, float)):
            return {"ok": True, "latency_ms": int(data["delay"])}
        if attempt == 0:
            continue
    return {"ok": False, "latency_ms": None}


def _timed_download(proxy: str, url: str, budget: int, min_bytes: int) -> int:
    """预算内硬超时下载：返回累计下载字节；超时或不足 min_bytes 均返回实际值。

    用独立线程 + join(timeout) 实现「整体硬超时」——urllib 的 socket timeout
    是每次 recv 超时而非整体超时，龟速节点会持续以几 KB/s 流入而整体远超预算
    （曾观测到单节点下载耗时 324s），故必须线程级强制截断。
    """
    import concurrent.futures
    def _dl() -> int:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        buf = 0
        try:
            # 关键：socket 超时 = budget，使慢节点首次 recv 即超时失败，
            # 避免「单次 read 阻塞超时」绕过 while 的预算检查（曾致龟速节点误判可用）。
            with opener.open(req, timeout=budget) as r:
                t0 = time.time()
                while time.time() - t0 < budget:
                    chunk = r.read(16384)
                    if not chunk:
                        break
                    buf += len(chunk)
                    if buf >= min_bytes:
                        break
        except Exception:
            pass
        return buf
    with concurrent.futures.ThreadPoolExecutor(1) as ex:
        fut = ex.submit(_dl)
        try:
            return fut.result(timeout=budget + 4)
        except Exception:
            return 0


def _curl_speed(proxy: str, url: str, budget: int) -> dict:
    """单源测速（curl 引擎）：返回 {bytes, bps, code}；任何异常返回 0。

    用 curl 而非 urllib：实证 urllib 经代理下载大体量数据频繁抛
    "TLS/SSL connection has been closed (EOF)" 直接计 0，同时刻 curl 却能
    拿到真实速率——引擎缺陷会把好节点误判为死节点。curl 的 --max-time 是
    整体硬超时，%{speed_download} 即平均速率（B/s）。
    """
    try:
        # 用 os.devnull 而不是硬编码 "/dev/null"（任务#121）：Windows 上没有
        # /dev/null，curl 打不开输出文件会以写错误码退出、size_download 恒为 0
        # ——实测第一轮本机 dry-run 因此把 29 个初筛通过节点全判死（0/29），
        # 而它们在家宽上其实是通的。这类"平台差异伪装成节点死亡"的坑，
        # 只有在用户真实网络上跑一遍才会暴露。
        r = run(["curl", "-s", "-o", os.devnull,
                 "-r", f"0-{SPEED_MAX_BYTES - 1}",
                 "-w", "%{size_download}|%{speed_download}|%{http_code}",
                 "--proxy", proxy, "--max-time", str(budget), url],
                timeout=budget + 6)
    except subprocess.TimeoutExpired:
        return {"bytes": 0, "bps": 0, "code": None}
    if r.returncode != 0 and not (r.stdout or "").strip():
        return {"bytes": 0, "bps": 0, "code": None}
    try:
        parts = (r.stdout or "").strip().split("|")
        size = int(float(parts[0] or 0))
        bps = int(float(parts[1] or 0))
        code = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
    except Exception:
        return {"bytes": 0, "bps": 0, "code": None}
    return {"bytes": size, "bps": bps, "code": code}


def _speed_once(proxy: str, source: tuple[str, str], budget: int) -> dict:
    """单源单次采样：判定该源是否达标（速率 + 实际下载量双条件）。"""
    name, url = source
    res = _curl_speed(proxy, url, budget)
    # 403/429/503 等：目标站限流或风控，该源本次不可信，不计通过也不计失败
    if res["code"] in (403, 429, 503, 451):
        return {"source": name, "ok": False, "blocked": True, **res}
    ok = (res["bps"] >= REAL_MIN_BYTES_PER_SEC
          and res["bytes"] >= REAL_MIN_BYTES)
    return {"source": name, "ok": ok, "blocked": False, **res}


def judge_speed_round(details: list[dict]) -> bool:
    """单轮测速判据（任务#117 双档判据，纯函数便于回归）。

    背景：三个测速源经免费节点代理后的固有带宽差异极大（本轮实测中位：
    阿里云 72KB/s、OVH 61KB/s、CF 0KB/s），而沙箱直连时三者分别有
    15716/3126/6356KB/s。用统一的 128KB/s 并列卡每个源，等于要求最慢的
    源也达标——本轮 4 个「阿里云 306~1054KB/s、OVH 仅 64~109KB/s」的
    好节点全被判死，是「节点越来越少」的直接成因。

    新判据（二者其一 + 流量源计数）：
      - strong：单源 ≥128KB/s 且下载 ≥768KB —— 1 个即证明链路真有带宽；
      - weak  ：单源 ≥48KB/s 且下载 ≥256KB —— 2 个互证（免费节点常态）。
    另要求「有真实流量的源（≥256KB）」≥2 个，挡掉单源偶发放行；
    可用源 ≤1 时（目标站集体 429），退化为单源强达标判决。
    """
    usable = [d for d in details if not d["blocked"]]
    strong = [d for d in usable
              if d["bps"] >= REAL_MIN_BYTES_PER_SEC and d["bytes"] >= REAL_MIN_BYTES]
    weak = [d for d in usable
            if d["bps"] >= WEAK_MIN_BPS and d["bytes"] >= WEAK_MIN_BYTES]
    flowing = [d for d in usable if d["bytes"] >= FLOW_MIN_BYTES]
    if len(usable) <= 1:
        # 目标站集体风控/限流：可用源不足以交叉，退化单源强达标判决
        return len(strong) >= 1
    # 弱档路径不能再用「单源 ≥768KB」卡——两源各 400KB 合起来已近 1MB，
    # 却没有任何单源达到 768KB。改用「总真实流量 ≥768KB」保证不是凑数。
    total_flow = sum(d["bytes"] for d in flowing)
    return (len(flowing) >= SPEED_MIN_SOURCES_OK
            and (len(strong) >= 1
                 or (len(weak) >= 2 and total_flow >= REAL_MIN_BYTES)))


def real_traffic_test(api_port: int, mixed_port: int, name: str) -> dict:
    """真实流量闸门（2026-10-26 全面重写，多源交叉 + 稳定性采样）。

    历史教训链：
    - 2026-10-16 前：只取 robots.txt/trace 几行字，403 兜底放行 → 伪可用。
    - 2026-10-17：改为单源硬超时下载（speed.cloudflare.com 1MB/8s）。
    - 2026-10-24：250KB→768KB 收紧。
    - 2026-10-26：用户实测「8 个节点无一有效」复盘发现单源测速存在三类
      系统性假象——机场对已知测速域名 QoS 白名单（先快后断）、目标站对代理
      出口 IP 限流（实测 HTTP 429）、节点对单一 CDN 路由差而对另一 CDN 正常
      （实测 SG14 在 CF 96KB/s、阿里云 787KB/s）。同时 786432 字节在多节点
      完全一致，是「刚好凑够门槛就断」的典型特征，而非真实测速。

    新判据（三层）：
    1. **多源交叉**：3 个互不相关基建（CF / OVH / 阿里云）各自测速，
       至少 SPEED_MIN_SOURCES_OK(2) 个源达标才通过；被限流的源不计入分母。
    2. **速率而非总量**：要求平均速率 ≥128KB/s 且下载量 ≥768KB，
       杜绝「慢慢凑够字节数」。
    3. **稳定性采样**：间隔 SPEED_STABLE_GAP_S 再测一次，两轮都通过才算
       稳定通过——直接剔除「先快后断」的节点（这是用户本地无一可用的主因）。

    返回 ok=True 仅当两轮均满足多源交叉；degraded=True 表示有真实流量但
    未达快档（进第二资产 p_*_d.yaml），由 AI 提级路径决定是否回升主资产。
    """
    if not api_put(api_port, "/proxies/PROBE", {"name": name}):
        return {"ok": False}
    proxy = f"http://127.0.0.1:{mixed_port}"

    def _round() -> tuple[bool, int, list[dict]]:
        """跑一遍全部源，返回 (是否通过, 最优速率, 各源明细)。"""
        details = []
        for src in SPEED_SOURCES:
            details.append(_speed_once(proxy, src, SPEED_TEST_TIMEOUT_S))
        usable = [d for d in details if not d["blocked"]]
        best_bps = max((d["bps"] for d in details), default=0)
        # 判据抽为纯函数 judge_speed_round（任务#117）：各源经代理后的固有
        # 带宽差异极大，统一门槛会系统性误杀阿里云快、OVH 慢的好节点。
        ok = judge_speed_round(details)
        return ok, best_bps, details

    ok1, bps1, det1 = _round()
    if not ok1:
        best_bytes = max((d["bytes"] for d in det1), default=0)
        best_bps = max((d["bps"] for d in det1), default=0)
        # 慢档：有真实流量但未达快档 → 第二资产
        if best_bytes >= REAL_SLOW_MIN_BYTES:
            return {"ok": False, "degraded": True, "bytes": best_bytes,
                    "bps": best_bps, "sources": det1, "rounds": 1}
        return {"ok": False, "bytes": best_bytes, "bps": best_bps,
                "sources": det1, "rounds": 1}

    # 第二轮稳定性采样：换序避免总是同一个源先建立连接
    time.sleep(SPEED_STABLE_GAP_S)
    ok2, bps2, det2 = _round()
    best_bytes = max([d["bytes"] for d in det1 + det2], default=0)
    if ok2:
        return {"ok": True, "bytes": best_bytes, "bps": min(bps1, bps2),
                "min_bps": min(bps1, bps2), "sources": det1 + det2,
                "rounds": 2, "stable": True}
    # 首轮达标、复测不达标 = 典型的「先快后断」——判 degraded 而非通过
    return {"ok": False, "degraded": True, "bytes": best_bytes,
            "bps": bps2, "sources": det1 + det2, "rounds": 2,
            "stable": False, "unstable": True}


def _geo_evidence_via_proxy(url: str, proxy: str, timeout: int) -> dict:
    """经代理取 GEO 站点响应并解析出口证据；任何异常吞掉返回 {}。

    与 `_http_status_via_proxy` 同一模式（异常绝不向上抛）：证据收集不构成
    闸门，单源失败由其余源兜底。⚠️ P0-1 教训（2026-10-15）：GEO 请求
    **必须**经 mihomo mixed-port 代理再发出——裸 urlopen 直连拿到的恒为
    沙箱自身出口（exit_ip 恒为沙箱 IP），该字段对「节点真实落地」毫无
    判别力。整体硬超时见 `_hard_timeout_call`。回归防线见
    tests/test_cn_probe.py 的 node_evidence 代理断言。
    """
    def _req():
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
            with opener.open(req, timeout=timeout) as r:
                text = r.read().decode("utf-8", "replace")
            return _parse_geo(text)
        except Exception:
            return {}
    out = _hard_timeout_call(_req, timeout)
    return out if out is not None else {}


def _parse_geo(text: str) -> dict:
    ip = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", text)
    loc = re.search(r"(?:地址|来自于|来自|country)\s*[:：]\s*([^\n]{2,60})", text)
    ev: dict = {}
    if ip:
        ev["exit_ip"] = ip.group(1)
    if loc:
        ev["exit_loc"] = loc.group(1).strip()
    return ev if ev.get("exit_ip") else {}


def _hard_timeout_call(fn, timeout: float):
    """线程级硬超时执行 fn()；超时/异常返回 None。

    为什么必须线程级强制截断（2026-10-21 实测复踩 2026-10-17 教训）：
    urllib 的 socket timeout 是**每次 recv 超时**而非整体超时——龟速节点
    上的滴流响应（实测 gemini.google.com 302 重定向链经慢节点耗时 24.31s，
    而 socket timeout 只有 8s）会把单次证据请求拖到数倍预算，8 路并行下单
    节点成本失控（合并循环实测均摊 10.5s/节点，120s 预算只覆盖 13/28）。
    与 `_timed_download` 同一教训：整体硬超时，超时按「无数据」处理。

    实现要点：用 **daemon 线程 + join(timeout+2)**，不用
    `ThreadPoolExecutor` 的 `with` 块——后者退出时 shutdown(wait=True)
    会把已超时的线程重新等满（首版即此 bug：测试实测截断失效，控制权
    仍被拖住 5s）。daemon 线程不阻塞解释器退出。
    """
    box: dict = {}

    def _run():
        try:
            box["r"] = fn()
        except BaseException as e:  # 证据收集不构成闸门：任何失败按无数据处理
            box["err"] = e

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    t.join(timeout + 2)
    return None if t.is_alive() else box.get("r")


def _http_probe_via_proxy(url: str, proxy: str,
                         timeout: float) -> tuple[int | None, int | None]:
    """经代理请求，返回 (状态码, TTFB 毫秒)（任务#137）。

    为什么必须要 TTFB：只判「有没有响应」，会把「8 秒才返回一个 204」算作合格
    ——客户端里那就是一直转圈。2026-11-19 实测：按状态码判 20 个节点 7 个合格，
    但同一批的 TTFB 中位 3~8 秒，实际几无可用的。
    """
    t0 = time.time()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

    def _req():
        req = urllib.request.Request(url, headers={
            "User-Agent": "Mozilla/5.0", "Accept": "*/*", "Connection": "close"})
        try:
            with opener.open(req, timeout=timeout) as r:
                r.read(512)
                return int(r.status), int((time.time() - t0) * 1000)
        except urllib.error.HTTPError as e:
            return int(e.code), int((time.time() - t0) * 1000)
        except Exception:
            return None, None

    return _hard_timeout_call(_req, timeout + 3)


def _http_status_via_proxy(url: str, proxy: str, timeout: int) -> int | None:
    """经代理取 URL 的 HTTP 状态码；任何响应（含 4xx/5xx）都算「有响应」。

    不用 curl -f，也不用 urllib 抛异常判失败：403/401/302 都是有效响应，
    正是 AI 可达性判据要区分的状态（v1 诊断用 curl -f 把它们吞成失败，
    导致「13/29 节点完全不通 AI」的真实盲区被误判为方法学噪声）。
    整体硬超时见 `_hard_timeout_call`。
    """
    def _req():
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with opener.open(req, timeout=timeout) as r:
                return int(r.status)
        except urllib.error.HTTPError as e:
            return int(e.code)  # 401/403/404 等：有响应，返回真实状态码
        except Exception:
            return None          # 超时/连接失败/DNS：无响应
    return _hard_timeout_call(_req, timeout)


def classify_ai(codes: dict) -> dict:
    """把各 AI 域 HTTP 状态码归并为 ai_reachable / ai_api 判据（纯函数）。

    判据（2026-10-20 沙箱诊断确立）：
      - 任何 HTTP 响应（含 403/302/401）= 可达；None/超时/连接失败 = 不可达；
      - ai_api = openai_api 返回非 403 状态码——401（无密钥的正常响应）
        说明 API 层未被区域封锁，是「真 AI 可用」的最强信号；
      - chatgpt 403 只说明 Cloudflare 拒绝了该出口的网页端访问，与 API
        可用性是两回事，两者分开记录、不可互推。
    """
    reach = [k for k, v in codes.items() if v]
    oai = codes.get("openai_api")
    return {
        "codes": codes,
        "reach": reach,
        "ai_reachable": bool(reach),
        "ai_api": bool(oai and oai != 403),
    }


def node_evidence(api_port: int, mixed_port: int, name: str) -> dict:
    """单次切组，并行收集出口证据 + AI 可达性证据（2026-10-21 合并，任务#91）。

    原实现是两个顺序循环：`exit_evidence`（逐节点切组 + GEO 3 源**顺序**
    回退，最坏 24s/节点）与 `ai_probe`（再逐节点切组 + 5 域并行，8s/节点），
    各自 120s 预算——36 节点实测每循环各覆盖 18 个，**一半通过节点没有
    AI 数据**（排序时按「未知」沉底，有效节点被埋）。两者共用同一个
    PROBE 选择器与 mixed-port，合并为一次切组 + 8 路并行（GEO 3 + AI 5）
    后，单节点耗时从 ≈24s+8s 降为 ≈max(8s)，同预算内可全覆盖。

    返回 `{"geo": {...} or {}, "ai": classify_ai(codes)}`；切组失败
    （API 故障）返回 `{}`——调用方按「无数据」处理，不影响发布。
    """
    if not api_put(api_port, "/proxies/PROBE", {"name": name}):
        return {}
    proxy = f"http://127.0.0.1:{mixed_port}"
    # 8 路并行：GEO 3 源 + AI 5 域。各任务内部吞异常（_geo_evidence_via_proxy
    # 返回 {}、_http_status_via_proxy 返回 None），result() 不会抛。
    with ThreadPoolExecutor(max_workers=EVIDENCE_CONCURRENCY) as ex:
        geo_futs = [ex.submit(_geo_evidence_via_proxy, u, proxy, GEO_TIMEOUT_S)
                    for u in GEO_URLS]
        ai_futs = [ex.submit(_http_status_via_proxy, u, proxy, AI_TIMEOUT_S)
                   for u in AI_TARGETS.values()]
        site_futs = [ex.submit(_http_status_via_proxy, u, proxy, SITE_TIMEOUT_S)
                     for u in SITE_TARGETS.values()]
        geo_results = [f.result() for f in geo_futs]
        ai_codes = dict(zip(AI_TARGETS, (f.result() for f in ai_futs)))
        site_codes = dict(zip(SITE_TARGETS, (f.result() for f in site_futs)))
    geo_ev: dict = {}
    for url, ev in zip(GEO_URLS, geo_results):
        if ev:
            ev["via"] = url
            geo_ev = ev
            break
    # codes 保留原始状态码：可用性闸门要判「TLS 有没有走通」，403 也算通
    codes = dict(site_codes)
    codes["chatgpt"] = ai_codes.get("chatgpt")
    return {"geo": geo_ev, "ai": classify_ai(ai_codes), "codes": codes}


def usability_verdict(codes: dict | None, need: int | None = None) -> tuple[bool, str]:
    """真实站点可达性判定（纯函数，任务#131）。

    `codes` 是 {站点: HTTP 状态码 or None}。判据：只要有 HTTP 响应就算「通」，
    包括 403/429——那说明 TLS 握手与 HTTP 往返都完成了，只是被目标站按策略
    拒绝；免流节点则在 TLS 阶段就被掐断（None）。

    默认要求 USABILITY_MIN_HITS(2) / 4 个必测站点。返回 (是否可用, 说明)。
    """
    need = USABILITY_MIN_HITS if need is None else need
    codes = codes or {}
    hit = [k for k in USABILITY_TARGETS if codes.get(k)]
    detail = f"{len(hit)}/{len(USABILITY_TARGETS)}"
    if hit:
        detail += ":" + ",".join(hit)
    return len(hit) >= need, detail


def target_test(api_port: int, mixed_port: int, name: str) -> dict:
    """直接打 ChatGPT / Claude / YouTube（任务#132）。

    用户的要求是「别再做代理指标，直接测我要用的站」。这不只是简化，更是
    纠偏：测速域名、4MB 下载、AI API 端点都曾与真实用途背离（上一轮 20 个
    节点 API 可达而 chatgpt 网页全 403）。

    判据：三站任一返回 2xx/3xx 即算可用（403/超时都不算——403 意味着
    Cloudflare 把这个出口拦了，用户浏览器里同样打不开）。
    `ai_ok` 单列：chatgpt 或 claude 至少一个通，用于名字标注。
    """
    if not api_put(api_port, "/proxies/PROBE", {"name": name}):
        return {"ok": False, "targets": {}, "ai_ok": False}
    proxy = f"http://127.0.0.1:{mixed_port}"
    sites = getattr(config, "TARGET_SITES", {}) or {}
    timeout = float(getattr(config, "TARGET_TIMEOUT_S", 3))
    ttfbs: dict[str, int | None] = {}
    codes: dict[str, int | None] = {}
    with ThreadPoolExecutor(max_workers=max(1, len(sites))) as ex:
        futs = {k: ex.submit(_http_probe_via_proxy, u, proxy, timeout)
                for k, u in sites.items()}
        for k, f in futs.items():
            try:
                code, ms = f.result()
            except Exception:
                code, ms = None, None
            codes[k] = code
            ttfbs[k] = ms
    # 双判据（任务#137）：状态 2xx/3xx **且** TTFB 在限内。
    # 只判状态会把「8 秒返回 204」算合格——客户端里就是一直转圈。
    lim = int(getattr(config, "TARGET_TTFB_MAX_MS", 2000))
    good = [k for k, v in codes.items()
            if v and 200 <= int(v) < 400 and (ttfbs.get(k) or 10 ** 9) <= lim]
    ai_ok = any(k in good for k in ("chatgpt", "claude"))
    need = int(getattr(config, "TARGET_MIN_HITS", 1))
    return {"ok": len(good) >= need, "targets": codes, "ttfb": ttfbs,
            "hits": good, "ai_ok": ai_ok}


def alloc_port(start: int, used: set[int]) -> int:
    """分配一个未被本进程占用的端口（free_port 会重给出同一端口）。"""
    for port in range(start, start + 400):
        if port in used:
            continue
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
        used.add(port)
        return port
    raise RuntimeError("无可用端口")


def start_shards(proxies: list[dict], workdir: str, k: int) -> list[dict]:
    """启动 k 个独立 mihomo 实例（任务#133）。

    为什么必须是独立实例：`target_test` 靠 `PUT /proxies/PROBE` 切换选组，
    而一个实例里只有一个 PROBE。四个线程并发测四个节点时，后一个 `PUT` 会
    把前一个节点的流量改道——结果挂到别的节点头上。实测对照（29 个节点）：
    串行与 4 路并发有 2 个结论相反（1 个假通过、1 个假淘汰）。假通过会让
    用户看到「发布出来却打不开」，假淘汰会让好节点被永久丢弃。
    k 个实例 = k 条独立通道，每片串行切换，竞态消失，同时保留并行吞吐。
    """
    exe = ensure_mihomo(workdir)
    if not exe:
        log("分片启动失败: mihomo 不可用")
        return []
    base = os.path.join(workdir, "shards")
    os.makedirs(base, exist_ok=True)
    used: set[int] = set()
    shards: list[dict] = []

    # 启动前**统一预检一次**（任务#140）：一个非法节点（2022-blake3 密钥长度
    # 不对、REALITY short-id 非法等）会让 mihomo fatal 退出——6 个分片全灭、
    # 整轮静默零产出，且日志只说「mihomo 未就绪」，看不出根因。此前只有主
    # 配置走 prune_invalid_cfg，分片没有。
    # 只验一遍而不是每片验一遍：k 个实例的 proxies 完全相同，重复验只是把
    # 15 轮 `-t` 乘以 k，白等几分钟。
    pre_dir = os.path.join(base, "_pre")
    os.makedirs(pre_dir, exist_ok=True)
    pre_cfg = {
        "mixed-port": 17800, "allow-lan": False, "mode": "rule",
        "log-level": "warning", "external-controller": "127.0.0.1:17900",
        "unified-delay": True,
        "proxies": [dict(p) for p in proxies],
        "proxy-groups": [{"name": "PROBE", "type": "select",
                          "proxies": [p["name"] for p in proxies] + ["DIRECT"]}],
        "rules": ["MATCH,PROBE"],
    }
    bad = prune_invalid_cfg(exe, pre_dir, pre_cfg, os.path.join(pre_dir, "cfg.yaml"))
    proxies = pre_cfg.get("proxies") or []
    if bad:
        log(f"分片预检: 剔除 {len(bad)} 个会让配置整体加载失败的节点，"
            f"剩 {len(proxies)} 个可测")
    if not proxies:
        log("分片预检: 无合法节点，跳过本轮拨测")
        return []

    for i in range(max(1, k)):
        d = os.path.join(base, f"s{i}")
        os.makedirs(d, exist_ok=True)
        mixed = alloc_port(17890 + i * 4, used)
        api = alloc_port(17990 + i * 4, used)
        cfg = {
            "mixed-port": mixed, "allow-lan": False, "mode": "rule",
            "log-level": "warning", "external-controller": f"127.0.0.1:{api}",
            "unified-delay": True,
            "proxies": [dict(p) for p in proxies],
            "proxy-groups": [{"name": "PROBE", "type": "select",
                              "proxies": [p["name"] for p in proxies] + ["DIRECT"]}],
            "rules": ["MATCH,PROBE"],
        }
        cp = os.path.join(d, "cfg.yaml")
        with open(cp, "w", encoding="utf-8") as f:
            yaml.dump(cfg, f, allow_unicode=True, sort_keys=False)
        proc = subprocess.Popen(
            [exe, "-d", d, "-f", cp],
            stdout=open(os.path.join(d, "m.log"), "w"), stderr=subprocess.STDOUT)
        shards.append({"api": api, "mixed": mixed, "proc": proc, "dir": d})
    for sh in shards:
        if not wait_controller(sh["api"], timeout=45):
            log(f"分片启动失败: 实例 {os.path.basename(sh['dir'])} 未就绪"
                f"（配置仍无法加载，见 {sh['dir']}/m.log）")
            stop_shards(shards)
            return []
    return shards


def stop_shards(shards: list[dict]) -> None:
    for sh in shards:
        try:
            sh["proc"].terminate()
            sh["proc"].wait(timeout=8)
        except Exception:
            try:
                sh["proc"].kill()
            except Exception:
                pass


def run_sharded(shards: list[dict], items: list, fn):
    """把 items 轮转分给各分片，每片**串行**执行 fn(shard, item)。

    串行是正确性要求（见 start_shards），并行度来自分片数而不是线程数。
    """
    out: dict = {}
    if not shards or not items:
        return out
    lock = threading.Lock()

    def worker(shard: dict, queue: list) -> None:
        for it in queue:
            try:
                res = fn(shard, it)
            except Exception:
                res = None
            with lock:
                out[it] = res

    threads = [threading.Thread(target=worker, args=(sh, items[i::len(shards)]),
                                daemon=True)
               for i, sh in enumerate(shards)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


THROUGHPUT_URL = "https://speed.cloudflare.com/__down?bytes={n}"


def measure_throughput(api_port: int, mixed_port: int, name: str,
                       bytes_target: int | None = None,
                       timeout: float | None = None) -> float:
    """经节点下载一小段，返回 KB/s（失败返回 0.0，任务#136）。

    为什么必须有这一项：延迟与「能不能开网页」都测不出**通但不动**。实测
    （2026-11-19，32 个已发布节点）英国 781ms/21KB/s、加拿大 1057ms/0KB/s
    这类节点在客户端表现就是「连上了但一直转圈」，而它们能过延迟闸门、
    也能过目标站闸门（首包有响应）。
    """
    n = int(bytes_target or getattr(config, "THROUGHPUT_BYTES", 1024 * 1024))
    tmo = float(timeout or getattr(config, "THROUGHPUT_TIMEOUT_S", 12))
    if not api_put(api_port, "/proxies/PROBE", {"name": name}):
        return 0.0
    proxy = f"http://127.0.0.1:{mixed_port}"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
    t0 = time.time()
    total = 0
    try:
        req = urllib.request.Request(THROUGHPUT_URL.format(n=n),
                                     headers={"User-Agent": "curl/8"})
        with opener.open(req, timeout=tmo) as r:
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if time.time() - t0 > tmo:
                    break
    except Exception:
        pass
    dt = max(time.time() - t0, 0.001)
    return total / dt / 1024


def run_target_phase(nodes: list[dict], workdir: str, api_port: int,
                     mixed_port: int, log=print) -> dict:
    """分片并行直测 + 复测确认，返回 {probe_name: rt}（任务#133）。

    两道设计都有实证支撑：
      * **分片**：单实例 4 路并发会因选组竞态把结论挂错节点；
      * **复测确认**（TARGET_CONFIRM_PASSES=2）：单次采样会把「偶发可用」判成
        可用——用户客户端里 29 个有 11 个超时，主要就是这个来源。第一轮通过者
        立刻在另一个分片上再测一次，两轮都过才发布。
    另在收尾时用分片（6 路，接近串行）补测延迟：初筛是 24 路并发，RTT 明显虚高。
    """
    if not nodes:
        return {}
    k = int(getattr(config, "SHARD_K", 6))
    passes = max(1, int(getattr(config, "TARGET_CONFIRM_PASSES", 2)))
    proxies = [dict(n["proxy"], name=n["probe_name"]) for n in nodes]
    shards = start_shards(proxies, workdir, k)
    if not shards:
        log("提示: 分片实例启动失败，回退单实例串行直测（慢但结论正确）")
        out = {}
        for n in nodes:
            out[n["probe_name"]] = target_test(api_port, mixed_port, n["probe_name"])
        return out
    out: dict = {}
    try:
        alive = [n["probe_name"] for n in nodes]
        tot = len(alive)
        # 「累计通过 passes 次」而非「连续 passes 次都过」（任务#137）：
        # 夜间抖动实测 16 个首轮通过者只有 4 个能连续通过，而免费节点的失败
        # 多为间歇性（丢包/上游限速），不是节点已死。最多尝试 attempts 次，
        # 累计达标即算稳定——既拦住「只灵一次」的，也不把间歇抖动的判死。
        attempts = max(passes, int(getattr(config, "TARGET_CONFIRM_ATTEMPTS", 3)))
        cnt = {nm: 0 for nm in alive}
        pending = list(alive)
        for rnd in range(1, attempts + 1):
            if not pending:
                break
            res = run_sharded(shards, pending,
                              lambda sh, nm: target_test(sh["api"], sh["mixed"], nm))
            for nm in pending:
                r = res.get(nm) or {"ok": False, "targets": {}}
                out[nm] = r
                if r.get("ok"):
                    cnt[nm] += 1
            done = [nm for nm in pending if cnt[nm] >= passes]
            # 诊断（任务#140）：把「一个响应都没有」与「有响应但超过 TTFB 上限」
            # 分开报。实测第一轮 0/103 全是有响应但首包超限（冷启动），只报
            # 「0 通过」会让人误判成节点全死。
            _resp = sum(1 for nm in pending
                        if any((out.get(nm) or {}).get("targets", {}).values()))
            pending = [nm for nm in pending if nm not in done]
            log(f"目标直测第 {rnd}/{attempts} 轮: 累计达标 "
                f"{sum(1 for nm in cnt if cnt[nm] >= passes)}/{tot}"
                f"（本轮有 HTTP 响应 {_resp}/{len(pending) + len(done)}）")
        for nm in pending:
            if out.get(nm) is not None:
                out[nm] = dict(out[nm], ok=False)
        alive = [nm for nm in cnt if cnt[nm] >= passes]
        if alive:
            lat = run_sharded(shards, alive,
                              lambda sh, nm: delay_once(
                                  sh["api"], nm,
                                  int(getattr(config, "TARGET_LATENCY_TIMEOUT_MS", 5000))))
            for nm, r in lat.items():
                if r and r.get("ok") and r.get("latency_ms"):
                    out[nm]["latency_ms"] = int(r["latency_ms"])
            # 吞吐（任务#136）：只对最终通过者测，成本 ≈ 每节点 2s / 分片数。
            thr = run_sharded(shards, alive,
                              lambda sh, nm: measure_throughput(
                                  sh["api"], sh["mixed"], nm))
            for nm, kbps in thr.items():
                if out.get(nm) is not None:
                    out[nm]["kbps"] = round(float(kbps or 0), 1)
            _slow = [nm for nm in alive if float((out.get(nm) or {}).get("kbps") or 0) <= 0]
            if _slow:
                log(f"吞吐测量: {len(alive)} 个，其中 {len(_slow)} 个下载量为 0")
    finally:
        stop_shards(shards)
    return out


def synth_ai_from_targets(nodes: list[dict], results: dict) -> None:
    """直测模式下用目标站结果合成 AI 口径（任务#133）。

    证据采集原本要串行跑满 GEO+AI 八个目标，占上一轮 55% 的时长（361s/660s），
    却对发布决策零贡献——`codes` 已由 target_test 给出。这里把 chatgpt/claude
    的实测结果映射成 `ai` 结构，保证报告口径与 dashboard 不断裂。
    """
    for n in nodes:
        ev = results.get(n["probe_name"]) or {}
        codes = ev.get("codes") or {}
        if not codes:
            continue
        ev["ai"] = {
            "codes": {k: codes.get(k) for k in ("chatgpt", "claude", "youtube")},
            # reach 沿用 classify_ai 语义：任何 HTTP 响应（含 403）都算可达；
            # ai_api 才是「能不能真开」——用实测 ai_ok 填充，两者别混。
            "reach": [k for k, v in codes.items() if v],
            "ai_reachable": any(codes.values()),
            "ai_api": bool(ev.get("ai_ok")),
        }


_REGION_WORDS = ("意大利", "美国", "法国", "德国", "日本", "香港", "台湾", "新加坡",
                 "韩国", "英国", "荷兰", "加拿大", "印度", "阿联酋", "捷克", "越南",
                 "波兰", "西班牙", "土耳其", "巴西", "澳大利亚", "俄罗斯", "泰国",
                 "马来西亚", "菲律宾", "印尼", "阿根廷", "墨西哥", "瑞典", "瑞士")


# ISO 国家代码 → 中文（免费源大量用 `_IT_` / `| ITA` 这类写法，只认中文会漏）
_ISO_REGION = {
    "IT": "意大利", "ITA": "意大利", "US": "美国", "USA": "美国",
    "FR": "法国", "FRA": "法国", "DE": "德国", "DEU": "德国",
    "JP": "日本", "JPN": "日本", "HK": "香港", "HKG": "香港",
    "TW": "台湾", "TWN": "台湾", "SG": "新加坡", "SGP": "新加坡",
    "KR": "韩国", "KOR": "韩国", "GB": "英国", "UK": "英国", "GBR": "英国",
    "NL": "荷兰", "NLD": "荷兰", "CA": "加拿大", "CAN": "加拿大",
    "IN": "印度", "IND": "印度", "AE": "阿联酋", "ARE": "阿联酋",
    "CZ": "捷克", "CZE": "捷克", "VN": "越南", "VNM": "越南",
    "RU": "俄罗斯", "RUS": "俄罗斯", "TR": "土耳其", "TUR": "土耳其",
    "BR": "巴西", "BRA": "巴西", "AU": "澳大利亚", "AUS": "澳大利亚",
}


def region_of(name: str) -> str:
    """从节点名推断地区（用于多样性配额）。

    两级识别：中文地名 → ISO 代码（`_IT_` / `| ITA` / `[HKG]`）。
    只认中文会漏掉大量节点——实测上一轮 5 个「其他」其实全是意大利节点，
    等于绕过了地区配额（这是跨轮复现「满屏意大利」的直接原因）。
    """
    n = str(name or "")
    for w in _REGION_WORDS:
        if w in n:
            return w
    # 国旗 emoji（🇮🇹 = 两个区域指示符）→ 国家代码。免费源的节点名大量只用旗帜，
    # 不解析它，同一批意大利节点就会被算作「其他」而绕过地区配额。
    for ch in n:
        cp = ord(ch)
        if 0x1F1E6 <= cp <= 0x1F1FF:
            i = n.index(ch)
            pair = n[i:i + 2]
            if len(pair) == 2:
                code = "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in pair)
                if code in _ISO_REGION:
                    return _ISO_REGION[code]
            break
    up = n.upper()
    for code, zh in _ISO_REGION.items():
        # 只匹配独立的 2~3 位代码段，避免 "ITA" 命中 "ITALY..." 之类的巧合
        if re.search(rf"(?<![A-Z]){code}(?![A-Z])", up):
            return zh
    return "其他"


def family_of(name: str) -> str:
    """从节点名推断「供应商家族」（用于多样性配额）。

    免费聚合源常把同一供应商的几百个节点灌进池子，名字里带同一个域名或
    同一段固定前缀（如 dokng.com / v2nodes / `IT_意大利_IPV4`）。按家族限流，
    比按 IP 限流更能压住「满屏同一个国家」。
    """
    n = str(name or "")
    m = re.search(r"([a-z0-9-]+\.(?:com|net|org|xyz|top|cc|io))", n.lower())
    if m:
        return m.group(1)
    for w in _REGION_WORDS:
        if w in n:
            tail = n.split(w)[-1]
            token = re.sub(r"[^A-Za-z_]+", "", tail)[:10]
            return f"{w}{token}"
    return n[:8] or "其他"


def provider_key(p: dict) -> str:
    """物理供应商指纹：同一账号在多个 IP 上开同端口/同密码的批量节点。

    FlClash 实测（2026-11-20）：19 个「意大利节点」来自 10 个 IP，
    但端口全是 19999、密码完全相同、同属 202.50.253.0/24、出口 ASN 全是
    30088。它们名字不同（6 个家族）、fingerprint 不同，却属于同一个供应商，
    一旦该机场故障或被封就同时归零。只有凭据能识别出这种批量入口。

    vless/vmess/trojan 的 uuid 与 ss 的 cipher+password 都纳入指纹；
    缺少任何凭据字段时返回空串——宁可漏限不可误伤。
    """
    typ = str(p.get("type") or "").lower()
    port = str(p.get("port") or "")
    cred = str(p.get("password") or p.get("uuid") or "")
    cipher = str(p.get("cipher") or "")
    if not typ or not port or not (cred or cipher):
        return ""
    raw = f"{typ}|{port}|{cipher}|{cred}".encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()[:16]


def node_block_reason(proxy: dict) -> str:
    """节点被策略屏蔽的原因；空串 = 不屏蔽（2026-11-30）。

    地区屏蔽（BLOCK_REGIONS）只能识别「名字写着意大利」的节点；实测同一家
    机房会把同一批端点改名成数字/德国/荷兰，而 dedup 与发布过滤都按测试名
    判断，region_of 因此被绕过。物理指纹补上这一层：
      * BLOCK_PROVIDER_KEYS：同凭据指纹（type|port|cipher|credential）；
      * BLOCK_PROVIDER_C24：IPv4 /24 快照（可选，默认关闭）。
    返回可读原因（region/provider/c24），供日志与报告统计；不修改节点。
    """
    p = proxy if isinstance(proxy, dict) else {}
    regions = set(getattr(config, "BLOCK_REGIONS", ()) or ())
    if regions and region_of(str(p.get("name") or "")) in regions:
        return "region"
    keys = set(getattr(config, "BLOCK_PROVIDER_KEYS", ()) or ())
    if keys and provider_key(p) in keys:
        return "provider"
    nets = set(getattr(config, "BLOCK_PROVIDER_C24", ()) or ())
    if nets:
        c24 = _c24_of(str(p.get("server") or "").strip().lower())
        if c24 and c24 in nets:
            return "c24"
    return ""


def node_block_reason_of(node: dict) -> str:
    """测试/发布节点（{name, proxy}）的屏蔽原因。

    发布侧以节点名（测试名）为准——与改写前 region_of(n["name"]) 的口径
    一致；代理里可能残留 pool/库里的旧名，不能让它决定去留。
    """
    n = node if isinstance(node, dict) else {}
    p = dict(n.get("proxy") or {})
    if n.get("name"):
        p["name"] = n.get("name")
    return node_block_reason(p)


def apply_physical_cap(nodes: list[dict], per_provider: int | None = None,
                       per_c24: int | None = None) -> tuple[list[dict], list[dict]]:
    """按物理指纹给主资产限额（纯函数，2026-11-30）。

    与 apply_diversity_cap 分开：后者被 LEGACY_STRICT_GATES=False 整体旁路，
    连带把 MAX_NODES_PER_PROVIDER / MAX_NODES_PER_C24_FINAL 也关了。这两条
    是物理集中度安全网（同一机场的批量入口一损俱损），应独立于旧闸门常开。
    只做 provider_key 与 /24 两个维度；域名端点不参与 /24 归并。
    保持入参顺序（调用方已按 verified_rank 排好），返回 (kept, dropped)。
    """
    cap_p = int(per_provider if per_provider is not None
                else getattr(config, "MAX_NODES_PER_PROVIDER", 4))
    cap_c24 = int(per_c24 if per_c24 is not None
                  else getattr(config, "MAX_NODES_PER_C24_FINAL", 4))
    kept: list[dict] = []
    dropped: list[dict] = []
    by_p: dict[str, int] = {}
    by_c: dict[str, int] = {}
    for n in nodes:
        p = n.get("proxy") or {}
        pk = provider_key(p)
        c24 = _c24_of(str(p.get("server") or "").strip().lower())
        if pk and by_p.get(pk, 0) >= cap_p:
            dropped.append(n)
            continue
        if c24 and by_c.get(c24, 0) >= cap_c24:
            dropped.append(n)
            continue
        if pk:
            by_p[pk] = by_p.get(pk, 0) + 1
        if c24:
            by_c[c24] = by_c.get(c24, 0) + 1
        kept.append(n)
    return kept, dropped


def policy_canary_stats(nodes: list[dict]) -> dict:
    """BLOCK_* 在给定节点集合上的命中统计（轮换 canary，2026-11-30）。

    为什么要有它：BLOCK_PROVIDER_KEYS 按凭据指纹判死节点，机场一旦换密码/
    端口，指纹自动失效——从外面看管线「一切正常」，屏蔽却已经静默失效。
    每轮把候选集/慢档的命中数写进 report["policy_stats"] 并在日志里给出
    「命中归零」警告，让失效从静默变成一行可检索的证据。纯只读，不改节点。
    """
    out: dict[str, int] = {}
    for n in nodes:
        r = node_block_reason_of(n)
        if r:
            out[r] = out.get(r, 0) + 1
    return out


def log_policy_canary(stats: dict, where: str) -> None:
    """canary 告警入口：命中数为 0 时提示规则可能已失效（只告警不阻断）。"""
    keys = set(getattr(config, "BLOCK_REGIONS", ()) or ())
    keys |= set(getattr(config, "BLOCK_PROVIDER_KEYS", ()) or ())
    keys |= set(getattr(config, "BLOCK_PROVIDER_C24", ()) or ())
    if not keys:
        return
    total = sum(stats.values())
    if total == 0:
        log(f"策略 canary: {where} 命中 0 个——若连续多轮为 0，多半是机场已"
            f"换凭据/改名，BLOCK_* 规则静默失效，需重新评估（config.py）")
    else:
        log(f"策略 canary: {where} 命中 {total} 个（{stats}）")


def apply_diversity_cap(nodes: list[dict], per_server: int | None = None,
                        per_region: int | None = None,
                        per_family: int | None = None,
                        region_share: float | None = None,
                        reserve_fresh: int | None = None,
                        per_provider: int | None = None,
                        per_c24: int | None = None) -> tuple[list[dict], list[dict]]:
    """同一服务器地址的主资产配额（纯函数，任务#131）。

    实证：24 个节点里 16 个意大利 ss，来自 15 个地址但命名/指纹同源，说明
    同一供应商在用大量端口灌节点。集中度太高有两个后果：
      1. 供应商挂了订阅同时归零（单点故障）；
      2. 用户看到「几乎都是意大利节点」，主观可用性极差。
    按 server 限流，超出的退回第二资产（不删除，仍在复测池里）。

    ## 新鲜度预留（2026-11-20，用户决策）

    原实现**按列表顺序**发配额，而 `quality_key` 把 carryover 整档排在新节点
    之前。两者叠加产生一个棘轮：上一轮的主资产先把各地区名额吃满，同地区的
    新节点永远排不进去——实测一轮 75 个达标里，主资产只进得来 **1 个**
    pending，其余 19 个全是上轮的老面孔，主资产被锁死在旧集合上。

    现在改为两段式：先给每个地区预留 `reserve_fresh` 个名额，**只发给本轮
    新通过的节点**（origin 非 carryover），剩余名额再按原顺序分给所有人。
    这样每轮都能换掉几个最旧的，而总量与地区/家族/单机上限都不变。

    返回 (kept, dropped)，kept 保持入参顺序（输出排序由调用方另行负责）。
    """
    cap = int(per_server or getattr(config, "MAX_NODES_PER_SERVER", 3))
    cap_r = int(per_region or getattr(config, "MAX_NODES_PER_REGION", 5))
    cap_f = int(per_family or getattr(config, "MAX_NODES_PER_FAMILY", 3))
    cap_p = int(per_provider if per_provider is not None
                else getattr(config, "MAX_NODES_PER_PROVIDER", 4))
    cap_c24 = int(per_c24 if per_c24 is not None
                  else getattr(config, "MAX_NODES_PER_C24_FINAL", 4))
    # 地区上限改为「固定值与比例取小」（任务#138 收尾）：
    # 固定 12 在发布集只有 15 个时等于不设限——实测出现过 15 个里 9 个意大利
    # （60%），用户观感仍是「又是意大利」。改为单地区 ≤ max(3, ⌈n×share⌉)，
    # 让限额随发布规模自适应：21 个时上限 9，15 个时上限 6，8 个时仍是 3。
    share = float(region_share if region_share is not None
                  else getattr(config, "MAX_REGION_SHARE", 0.4))
    n_total = len(nodes)
    cap_share = max(3, -(-int(n_total * share * 1000) // 1000))  # 向上取整
    if cap_r > cap_share:
        cap_r = cap_share
    reserve = int(reserve_fresh if reserve_fresh is not None
                  else getattr(config, "MAX_FRESH_RESERVE_PER_REGION", 2))
    reserve = max(0, min(reserve, cap_r))

    by_srv: dict[str, int] = {}
    by_reg: dict[str, int] = {}
    by_fam: dict[str, int] = {}
    by_prov: dict[str, int] = {}
    by_net: dict[str, int] = {}
    kept_ids: set[int] = set()

    def _try_keep(n: dict) -> bool:
        p = n.get("proxy") or {}
        srv = str(p.get("server") or "?")
        nm = str(n.get("name") or p.get("name") or "")
        reg, fam = region_of(nm), family_of(nm)
        pk, net = provider_key(p), _c24_of(srv.lower())
        if (by_srv.get(srv, 0) >= cap or by_reg.get(reg, 0) >= cap_r
                or by_fam.get(fam, 0) >= cap_f
                or (pk and by_prov.get(pk, 0) >= cap_p)
                or (net and by_net.get(net, 0) >= cap_c24)):
            return False
        by_srv[srv] = by_srv.get(srv, 0) + 1
        by_reg[reg] = by_reg.get(reg, 0) + 1
        by_fam[fam] = by_fam.get(fam, 0) + 1
        if pk:
            by_prov[pk] = by_prov.get(pk, 0) + 1
        if net:
            by_net[net] = by_net.get(net, 0) + 1
        kept_ids.add(id(n))
        return True

    if reserve:
        # 第一段：按地区预留，只发给本轮新通过的节点
        given: dict[str, int] = {}
        for n in nodes:
            if n.get("origin") == "carryover":
                continue
            p = n.get("proxy") or {}
            nm = str(n.get("name") or p.get("name") or "")
            reg = region_of(nm)
            if given.get(reg, 0) >= reserve:
                continue
            if _try_keep(n):
                given[reg] = given.get(reg, 0) + 1
    # 第二段：剩余名额按原顺序分配（含未被预留吃掉名额的老节点）
    for n in nodes:
        if id(n) in kept_ids:
            continue
        _try_keep(n)

    kept = [n for n in nodes if id(n) in kept_ids]
    dropped = [n for n in nodes if id(n) not in kept_ids]
    return kept, dropped


def load_learning() -> dict:
    """加载历史实测数据（survival.json + cn_history.json + user_probe.json）。

    2026-10-28 任务#111：池侧（拨测样本选择）早已用 survival.streak 排序，
    但发布侧一直没接——16 轮长命节点与 1 轮新面孔在主资产同权。
    2026-10-29 任务#113：接入用户本地实测回灌（user_probe.json）——用户
    家宽的成败才是最终事实，沙箱只是「上海这一跳」。
    文件缺失/损坏时返回空结构（学习静默降级为无历史模式）。
    """
    learning: dict = {"survival": {}, "cn_hist": {}, "user": {}}
    for key, path in (("survival", config.SURVIVAL_FILE),
                      ("cn_hist", config.CN_HISTORY_FILE),
                      ("user", config.USER_PROBE_FILE)):
        try:
            with open(path, encoding="utf-8") as f:
                learning[key] = json.load(f) or {}
        except Exception:
            learning[key] = {}
    return learning


def user_verdict(n: dict, learning: dict | None) -> str | None:
    """用户本地实测结论（2026-10-29 任务#113）：'alive' / 'dead' / None。

    回灌文件格式（用户侧客户端测速结果导出）：
        {"nodes": {"<节点名或指纹>": {"result": "alive|dead",
                                      "ts": 1780000000, "latency_ms": 220}}}
    有效期分设（任务#116）：alive 7 天、dead 14 天——alive 证据是「保活」依据，
    取久一点可稳定订阅数量；dead 是硬否决，也要记得久（封禁极少自动恢复）。
    """
    if not learning:
        return None
    up = learning.get("user") or {}
    rec = up.get("nodes") if isinstance(up.get("nodes"), dict) else up
    if not isinstance(rec, dict):
        return None
    fp = n.get("fp")
    name = n.get("name")
    item = None
    for key in (fp, name):
        if key and key in rec:
            item = rec[key]
            break
    if not isinstance(item, dict):
        return None
    r = str(item.get("result") or "").lower()
    if r not in ("alive", "dead"):
        return None
    try:
        ts = float(item.get("ts") or 0)
    except Exception:
        ts = 0
    ttl = (config.USER_PROBE_ALIVE_MAX_AGE_S if r == "alive"
           else config.USER_PROBE_DEAD_MAX_AGE_S)
    if ts and (time.time() - ts) > ttl:
        return None
    return r


def longevity_tier(n: dict, learning: dict | None) -> int:
    """长寿档（#111；2026-10-29 按用户实测数据校准）：历史 CN 通过率主导。

    **校准依据**（用户本地实测 12 节点 vs 沙箱数据）：
      - 历史 CN 通过率：存活组中位 76%，死亡组中位 0%  ← 唯一强预测信号
      - survival.streak：存活组中位 2 vs 死亡组 3        ← 无区分度（甚至反相关）
        原因：streak 只记「在源里出现过几天」，不记「实测可用」——US LA 04
        streak=5 但历史 0/14 全败，照样被排到前面。
      - 沙箱实测速度：存活组中位 65KB/s vs 死亡组 545KB/s ← **反向**，
        「先快后断」节点在临死前会出现速率尖峰。

    档位：
      0 = 铁证可用：cn_pass/cn_runs ≥ LONGEVITY_CN_PASS_RATE（样本 ≥5）
      1 = 中等证据：carryover 复测存活，或历史通过率一般但有过通过
      2 = 新面孔：无历史实证（单轮数据不可信）
    """
    if not learning:
        return 1 if n.get("origin") == "carryover" else 2
    fp = n.get("fp")
    c = learning.get("cn_hist", {}).get(fp, {}) if fp else {}
    runs = int(c.get("cn_runs") or 0)
    passed = int(c.get("cn_pass") or 0)
    if runs >= 5 and passed / runs >= config.LONGEVITY_CN_PASS_RATE:
        return 0
    s = learning.get("survival", {}).get(fp, {}) if fp else {}
    streak = int(s.get("streak") or 0)
    if streak >= config.LONGEVITY_STREAK_MIN and runs >= 5 and passed > 0:
        return 0        # streak 仅作辅助，且要求历史至少通过过一次
    if n.get("origin") == "carryover":
        return 1
    if runs >= 5 and passed > 0:
        return 1        # 有过通过记录但比率一般
    return 2


def select_alive_keeps(degraded: list[dict], results: dict,
                       learning: dict | None, cap: int | None = None) -> list[dict]:
    """用户实测 alive 的长效保活筛选（纯函数，任务#116）。

    只收「延迟仍达标」的节点：延迟测不出说明链路已死，不能因一周前的
    alive 记录误保。速度落慢档不算否决——用户实测是地面真相，沙箱测速
    只代表「腾讯云上海这一跳」，速度抖动不足以判定「不能用」。
    """
    if not config.USER_PROBE_ALIVE_KEEP:
        return []
    if cap is None:
        cap = CN_MAX_PUBLISH_LATENCY_MS
    out: list[dict] = []
    for n in degraded:
        if user_verdict(n, learning) != "alive":
            continue
        lat = results.get(n["probe_name"], {}).get("latency_ms") or 99999
        if lat <= cap:
            out.append(n)
    return out


def mark_final_flags(nodes: list[dict], passed: list[dict]) -> int:
    """把报告里 nodes[].final 严格对齐「本轮实测通过」（任务#118）。

    旧实现只置 True 不置 False，从 CI pending_probe.json 继承来的 final=True
    原样带进报告。实证本轮 311 条记录里 88 个「未测节点」被标 final=True，
    而真正通过的 4 个是 final=False——字段语义整个反了，任何按 final 做的
    统计都会把死节点算成可用节点。

    返回被置为 final=True 的节点数。
    """
    for n in nodes:
        n["final"] = False
    cnt = 0
    for n in passed:
        n["final"] = True
        cnt += 1
    return cnt


def select_ai_promotions(degraded: list[dict], results: dict,
                         cap: int | None = None) -> tuple[list[dict], int]:
    """从降级集中挑出可提级的「AI 干净」节点（纯函数，任务#116）。

    两个必要条件，缺一不可：
      1. **强信号** ai_reachable 且 ai_api。ai_reachable 只要有任何 HTTP 响应
         （含 403 / Cloudflare 拦截）即为真——2026-11-04 实证 14 个发布节点
         chatgpt/claude 全 403 却都判「AI 可用」；ai_api（openai_api != 403，
         即 401/200）才说明 Cloudflare 放行到 API 层、IP 干净。
      2. **延迟线取严** ≤ min(AI_PROMOTE_MAX_LATENCY_MS, CN_MAX_PUBLISH_LATENCY_MS)。
         旧实现提级用 3500ms、主闸门用 2500ms，导致 6.05 降级的节点被 6.6
         提回，同轮自相矛盾；取严后提级无法突破主资产延迟线。

    返回 (可提级节点, 因延迟超限被拒数)。
    """
    if cap is None:
        cap = min(config.AI_PROMOTE_MAX_LATENCY_MS, CN_MAX_PUBLISH_LATENCY_MS)
    promoted: list[dict] = []
    rejected = 0
    for n in degraded:
        ai = results.get(n["probe_name"], {}).get("ai") or {}
        if not (ai.get("ai_reachable") and ai.get("ai_api")):
            continue
        lat = results.get(n["probe_name"], {}).get("latency_ms") or 99999
        if lat > cap:
            rejected += 1
            continue
        # 速度底线（任务#117）：实证本轮 5 个提级节点里 3 个只有 37~50KB/s
        # （AI 干净、延迟达标，但打开网页都费劲）。AI 干净≠能用，提级必须
        # 至少达到弱档速率（48KB/s），否则宁可留在第二资产。
        rt = results.get(n["probe_name"], {}).get("real_traffic") or {}
        if (rt.get("bps") or 0) < WEAK_MIN_BPS:
            rejected += 1
            continue
        promoted.append(n)
    return promoted, rejected


def best_source_flow(rt: dict) -> tuple[int, int]:
    """单节点真实流量测试里「最好的那一源」的 (bytes, bps)。

    多源交叉的目的就是「某个源被限流不代表节点不行」，所以取最大值而不是
    平均——平均会被 0 字节的源稀释，把好节点算成慢节点。
    """
    srcs = [d for d in (rt.get("sources") or []) if isinstance(d, dict)]
    if not srcs:
        return 0, 0
    return (max(int(d.get("bytes") or 0) for d in srcs),
            max(int(d.get("bps") or 0) for d in srcs))


def delay_once(port: int, name: str, timeout_ms: int | None = None) -> dict:
    """单次延迟探测，**不重试**（任务#129）。

    稳定性采样必须用它，不能用 delay_test：后者失败会自动重试一次（5s→8s），
    一次偶发失败被重试洗成「成功」——而这正是我们要测的东西。实测对照：
    用 delay_test 采 5 次，23 个节点全部「5/5 通过」；改用单次探测，
    立刻分出 18 个 5/5、3 个 4/5、2 个 1~2/5。

    附带好处：失败样本 3s 就返回，不像 delay_test 要等 5s+8s 两轮。
    """
    t = int(timeout_ms or getattr(config, "STABILITY_TIMEOUT_MS", 3000))
    quoted = urllib.parse.quote(name, safe="")
    data = api_get(port, f"/proxies/{quoted}/delay"
                         f"?url={urllib.parse.quote(GENERATE_204, safe='')}"
                         f"&timeout={t}", timeout=t / 1000 + 3)
    if data and isinstance(data.get("delay"), (int, float)):
        return {"ok": True, "latency_ms": int(data["delay"])}
    return {"ok": False, "latency_ms": None}


def client_grade_verify(nodes: list[dict], workdir: str) -> tuple[list[dict], dict]:
    """客户端同款终验（2026-11-21）：低并发 / 多轮全通过 / 中位延迟上限。

    为什么必须有这一层（用户 2026-11-20、11-21 连续两次反馈「手机端大量超时」）：
      初筛是 16 路并发，自家并发把 RTT 抬高（同批节点并发 4486ms / 串行 2780ms），
      再叠加 delay_test「5s 失败→8s 重试」——"8 秒内碰巧返回一次"就算连通。
      而手机 FlClash 的 url-test 是单机低并发、超时更短，两者测的不是同一件事。
      实证（2026-11-21 09:31，对上一轮发布的 12 个节点，4 并发/5s/3 轮）：
        稳定 3/3 三个、波动 2/3 三个、全超时 6 个；稳定者中位 1143~1547ms，
        波动者 2587~3731ms——延迟本身就是好坏分界线。

    判定（两个条件同时满足才算稳定可用）：
      1. 通过轮数 >= CLIENT_GRADE_MIN_PASS_ROUNDS（默认要求全通过）
      2. 成功样本中位延迟 <= CLIENT_GRADE_LATENCY_CAP_MS（默认 2500ms）

    **不新增判据维度**：端点仍是 GENERATE_204（推特主判据），只把「能连一次」
    升级为「稳定能连且不卡」。这是对用户「手机端别超时」诉求的直接回应。

    返回 (kept, verdicts)；verdicts[fp] = {"rounds","passed","median_ms","ok"}。
    """
    if not nodes:
        return [], {}
    if not getattr(config, "CLIENT_GRADE_ENABLED", False):
        return list(nodes), {}

    mihomo = ensure_mihomo(workdir)
    if not mihomo:
        log("客户端终验: mihomo 不可用，跳过终验（保留全部候选，不阻断发布）")
        return list(nodes), {}

    rounds = int(getattr(config, "CLIENT_GRADE_ROUNDS", 3))
    conc = max(1, int(getattr(config, "CLIENT_GRADE_CONCURRENCY", 4)))
    tmo = int(getattr(config, "CLIENT_GRADE_TIMEOUT_MS", 5000))
    need = int(getattr(config, "CLIENT_GRADE_MIN_PASS_ROUNDS", rounds))
    cap = int(getattr(config, "CLIENT_GRADE_LATENCY_CAP_MS", 2500))
    gap = float(getattr(config, "CLIENT_GRADE_GAP_S", 12))

    mixed_port, api_port = free_port(7898), free_port(9098)
    # global + 直选节点：只做 delay 探测，不需要规则/分组（与手机 url-test 同构）
    cfg = {
        "mixed-port": mixed_port,
        "allow-lan": False,
        "mode": "global",
        "log-level": "warning",
        # 与主拨测、与客户端同量纲（见主拨测处 unified-delay 注释）
        "unified-delay": True,
        "external-controller": f"127.0.0.1:{api_port}",
        "proxies": [dict(n["proxy"], name=n["probe_name"]) for n in nodes],
    }
    cfg_path = os.path.join(workdir, "client_grade_config.yaml")
    try:
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    except Exception as e:
        log(f"客户端终验: 写配置失败（{e}），跳过终验")
        return list(nodes), {}

    log(f"客户端终验: {len(nodes)} 个候选 × {rounds} 轮 × {conc} 并发 × {tmo}ms "
        f"（端点=推特主判据，全通过且中位≤{cap}ms 才算稳定）")
    mlog = os.path.join(workdir, "client_grade_mihomo.log")
    with open(mlog, "w", encoding="utf-8") as fh:
        proc = subprocess.Popen([mihomo, "-d", workdir, "-f", cfg_path],
                                stdout=fh, stderr=subprocess.STDOUT)
    try:
        if not wait_controller(api_port, timeout=30):
            log("客户端终验: 控制器未就绪，跳过终验（保留全部候选）")
            return list(nodes), {}
        by_name = {n["probe_name"]: n for n in nodes}
        names = list(by_name)
        verdicts: dict[str, dict] = {n["fp"]: {"rounds": [], "passed": 0,
                                              "median_ms": None, "ok": False}
                                     for n in nodes}
        for rd in range(1, rounds + 1):
            t0 = time.time()
            with ThreadPoolExecutor(max_workers=conc) as ex:
                futs = {ex.submit(delay_once, api_port, nm, tmo): nm for nm in names}
                for fu in as_completed(futs):
                    nm = futs[fu]
                    try:
                        r = fu.result()
                    except Exception:
                        r = {"ok": False, "latency_ms": None}
                    rec = verdicts[by_name[nm]["fp"]]
                    rec["rounds"].append(r.get("latency_ms"))
                    if r.get("ok"):
                        rec["passed"] += 1
            okc = sum(1 for nm in names if verdicts[by_name[nm]["fp"]]["passed"] >= rd)
            log(f"  终验第{rd}/{rounds}轮: 累计全通过 {okc}/{len(names)}"
                f"（本轮耗时 {time.time() - t0:.0f}s）")
            if rd < rounds:
                time.sleep(gap)
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    kept, dropped_slow, dropped_flaky = [], [], []
    for n in nodes:
        rec = verdicts[n["fp"]]
        good = sorted(v for v in rec["rounds"] if v is not None)
        rec["median_ms"] = good[len(good) // 2] if good else None
        if rec["passed"] < need:
            dropped_flaky.append(n)
        elif rec["median_ms"] is not None and rec["median_ms"] > cap:
            dropped_slow.append(n)
        else:
            rec["ok"] = True
            kept.append(n)

    # 按稳定度排序（2026-11-21 15:40）：通过轮数多的在前、同轮数按中位延迟升序。
    # 免费节点寿命是小时级，挑选越严 ≠ 用户拿到越能用；正确做法是广撒网 + 排序，
    # 让用户端 url-test 优先命中稳定节点，而不是把波动节点整批删掉。
    if getattr(config, "CLIENT_GRADE_SORT_BY_STABILITY", False):
        kept.sort(key=lambda n: (-verdicts[n["fp"]]["passed"],
                                 verdicts[n["fp"]]["median_ms"] or 99999))

    how_many = {}  # 稳定度分布，便于判断这批货源的质量
    for n in kept:
        p = verdicts[n["fp"]]["passed"]
        how_many[p] = how_many.get(p, 0) + 1
    dist = " / ".join(f"{k}轮通过 {v}个" for k, v in sorted(how_many.items(),
                                                            reverse=True))
    log(f"客户端终验结果: 保留 {len(kept)} / 候选 {len(nodes)}"
        f"（全死剔除 {len(dropped_flaky)}、延迟超 {cap}ms 剔除 {len(dropped_slow)}）"
        f"{('；稳定度分布 ' + dist) if dist else ''}")
    for n in dropped_flaky:
        r = verdicts[n["fp"]]
        log(f"  · 全死 {r['passed']}/{rounds}: {str(n.get('name'))[:38]} {r['rounds']}")
    for n in dropped_slow:
        r = verdicts[n["fp"]]
        log(f"  · 延迟高 中位{r['median_ms']}ms: {str(n.get('name'))[:38]}")
    return kept, verdicts


def dedupe_delay_passed(nodes: list[dict], results: dict) -> tuple[list[dict], int]:
    """串行复测前按 server:port 去掉同端点别名（2026-11-30）。

    最终发布去重本来就按端点只留一个；先把 53 个重复副本串行采样一遍
    纯属浪费（实测 128 个 delay 通过里 53 个重复，7.73s/个 ≈ 410s/轮）。
    保留 delay RTT 最低的别名；RTT 缺失或相同取先出现者，结果确定。
    """
    best: dict[tuple[str, str], tuple[int, str]] = {}
    for n in nodes:
        p = n.get("proxy") or {}
        key = (str(p.get("server") or "").strip().lower(),
               str(p.get("port") or ""))
        lat = (results.get(n.get("probe_name")) or {}).get("latency_ms")
        try:
            lat_i = int(lat)
        except (TypeError, ValueError):
            lat_i = 10 ** 9
        nm = str(n.get("probe_name") or "")
        cur = best.get(key)
        if cur is None or lat_i < cur[0]:
            best[key] = (lat_i, nm)
    keep = {v[1] for v in best.values()}
    out = [n for n in nodes if str(n.get("probe_name") or "") in keep]
    for n in nodes:
        nm = str(n.get("probe_name") or "")
        if nm not in keep:
            results.setdefault(nm, {})["deduped_alias"] = True
    return out, len(nodes) - len(out)


def serial_latency_recheck_multi(groups: list[tuple[int, list[dict]]],
                                 results: dict, delay_fn=None,
                                 samples: int | None = None,
                                 min_pass: int | None = None) -> dict:
    """多分片版稳定性复测：**组内串行、组间并行**（2026-11-30）。

    每片一个独立 mihomo 实例（端口不同），片内仍按「多次采样取中位 +
    通过数≥min_pass」的原有判据；并行度只来自分片数，不引入线程级并发
    采样。返回结构与 serial_latency_recheck 相同。
    """
    fn = delay_fn or (lambda port, name: delay_once(port, name))
    samples = samples if samples is not None else getattr(
        config, "SERIAL_LATENCY_SAMPLES", 5)
    min_pass = min_pass if min_pass is not None else getattr(
        config, "SERIAL_LATENCY_MIN_PASS", 4)
    lock = threading.Lock()
    stats = {"fixed": 0, "unstable": [], "checked": 0}

    def worker(port: int, group: list[dict]) -> None:
        fixed, unstable, checked = 0, [], 0
        for n in group:
            key = n["probe_name"]
            cur = (results.get(key) or {}).get("latency_ms")
            ok: list[int] = []
            for _ in range(max(1, samples)):
                one = fn(port, key)
                if one.get("ok") and one.get("latency_ms"):
                    ok.append(int(one["latency_ms"]))
            checked += 1
            if len(ok) < min_pass:
                unstable.append(key)
                continue
            ok.sort()
            new = ok[len(ok) // 2]
            if cur is None or new != cur:
                with lock:
                    results.setdefault(key, {})["latency_ms"] = new
                fixed += 1
        with lock:
            stats["fixed"] += fixed
            stats["unstable"].extend(unstable)
            stats["checked"] += checked

    threads = [threading.Thread(target=worker, args=(port, grp), daemon=True)
               for port, grp in groups if grp]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return stats


def serial_latency_recheck_sharded(nodes: list[dict], results: dict,
                                   workdir: str, k: int = 6,
                                   log=print) -> dict | None:
    """启动 k 个独立 mihomo 实例做稳定性复测；启动失败返回 None 由调用方回退。"""
    proxies = [dict(n["proxy"], name=n["probe_name"]) for n in nodes]
    shards = start_shards(proxies, workdir, k)
    if not shards:
        return None
    try:
        log(f"串行复测改用 {len(shards)} 个独立分片（片内仍串行采样）")
        groups = [(sh["api"], nodes[i::len(shards)])
                  for i, sh in enumerate(shards)]
        return serial_latency_recheck_multi(groups, results)
    finally:
        stop_shards(shards)


def serial_latency_recheck(api_port: int, nodes: list[dict], results: dict,
                          delay_fn=None, samples: int | None = None,
                          min_pass: int | None = None) -> dict:
    """串行多次采样测延迟，返回 {"fixed", "unstable", "checked"}（任务#127/#129）。

    两件事一起做，因为都要串行探测、共用同一次遍历：

    1. **用真实延迟覆盖并发初筛值**（#127）：初筛 16 路并发会把 RTT 抬高
       （同批节点并发 4486ms、串行 2780ms），而下游 3000ms 降级、1500ms 填充
       剔除、报告延迟全吃这个数。
    2. **稳定性判定**（#129）：单次采样等于赌运气。实证已发布 23 个各测 5 次：
       18 个 5/5、3 个 4/5、2 个 1~2/5——后者正是用户在客户端看到「超时」的
       那批，它们靠「单次恰好成功」混进了主资产。

    延迟取成功样本的**中位数**（不是最小：最小是运气最好的那一次，
    不是用户常态体验）。通过数 < min_pass 的节点记入 unstable，由调用方剔除。
    """
    # 默认用 delay_once 而非 delay_test：后者内部重试会把偶发失败洗成成功
    fn = delay_fn or (lambda port, name: delay_once(port, name))
    samples = samples if samples is not None else getattr(
        config, "SERIAL_LATENCY_SAMPLES", 5)
    min_pass = min_pass if min_pass is not None else getattr(
        config, "SERIAL_LATENCY_MIN_PASS", 4)
    fixed, unstable, checked = 0, [], 0
    for n in nodes:
        key = n["probe_name"]
        cur = (results.get(key) or {}).get("latency_ms")
        ok: list[int] = []
        for _ in range(max(1, samples)):
            one = fn(api_port, key)
            if one.get("ok") and one.get("latency_ms"):
                ok.append(int(one["latency_ms"]))
        checked += 1
        if len(ok) < min_pass:
            unstable.append(key)
            continue
        ok.sort()
        new = ok[len(ok) // 2]
        if cur is None or new != cur:
            results.setdefault(key, {})["latency_ms"] = new
            fixed += 1
    return {"fixed": fixed, "unstable": unstable, "checked": checked}


def select_thin_nodes(nodes: list[dict], results: dict,
                      min_kbps: float | None = None) -> list[dict]:
    """实测速率不达标的节点（纯函数，任务#136）。

    「缺测不判」：没有 kbps 记录的节点不在此列——不拿缺失当不合格，否则
    任何测量漏项都会静默砍节点（项目里已犯过同类错误：证据缺失被当成"不满足"）。
    """
    lim = float(min_kbps if min_kbps is not None
                else getattr(config, "MIN_PUBLISH_KBPS", 64))
    out = []
    for n in nodes:
        kbps = (results.get(n["probe_name"]) or {}).get("kbps")
        if kbps is None:
            continue
        try:
            if float(kbps) < lim:
                out.append(n)
        except (TypeError, ValueError):
            continue
    return out


def is_filler_node(node: dict, results: dict, *,
                   max_latency_ms: int | None = None,
                   max_bytes: int | None = None) -> bool:
    """「慢且弱」的填充节点判定（纯函数，任务#126）。

    实证依据（2026-11-05 18:51 那轮发布 36 个，用户 FlClash 超时 6~10 个）：
      * 拉满 SPEED_MAX_BYTES(4MB) 上限的 20 个 → 全部可用；
      * 「延迟 >1500ms 且 最好一源 <1MB」7 个 → 与用户报的超时数几乎一一对应；
      * 反例必须记住：HK 829KB/561ms、A🟢HK 763KB/628ms 在客户端正常。
        所以判据是「慢」**且**「弱」，单看任一项都会误杀。

    为什么弱流量节点会在客户端超时：128KB 只证明握手成功、首包能回，
    不证明能持续转发；客户端一次性测全部节点时，这类节点第二个请求就没响应。
    """
    if max_latency_ms is None:
        max_latency_ms = getattr(config, "FILLER_MAX_LATENCY_MS", 1500)
    if max_bytes is None:
        max_bytes = getattr(config, "FILLER_MAX_BYTES", 1024 * 1024)
    res = results.get(node.get("probe_name"), {}) or {}
    lat = res.get("latency_ms") or 99999
    if lat <= max_latency_ms:
        return False                      # 延迟够低，弱一点也能用（HK 829KB 就是例证）
    nb, _bps = best_source_flow(res.get("real_traffic") or {})
    return nb < max_bytes


def select_usable_promotions(degraded: list[dict], results: dict,
                             cap: int | None = None) -> list[dict]:
    """可用档提级：有真实流量、且不慢到不可用 → 并入主资产（纯函数，任务#123）。

    与 6.6「AI 慢档提级」的区别：那是**AI 干净但速度弱**才放行；本函数只管
    **速度够但未达快档**（768KB/128KB/s）的节点——它们此前一律进第二资产，
    用户得手动去翻才能用上。两个条件：
      1. 延迟 ≤ 主资产延迟线（与快档同一把尺，不搞双标）；
      2. 最好那一源 bytes ≥ USABLE_MIN_BYTES 且 bps ≥ USABLE_MIN_BPS。
    被提级的节点会带 `_usable_tier` 标记并在发布名后加 `·慢`。
    """
    if not config.USABLE_TIER_ENABLED:
        return []
    if cap is None:
        cap = getattr(config, "USABLE_MAX_LATENCY_MS", CN_MAX_PUBLISH_LATENCY_MS)
    out: list[dict] = []
    for n in degraded:
        res = results.get(n["probe_name"], {})
        if (res.get("latency_ms") or 99999) > cap:
            continue
        rt = res.get("real_traffic") or {}
        nb, nbps = best_source_flow(rt)
        if nb >= config.USABLE_MIN_BYTES and nbps >= config.USABLE_MIN_BPS:
            # 打标与改名都在这里做（而非调用方）：输出层 build_verified_config
            # 取的是 n["proxy"]["name"]，只改 n["name"] 不会出现在订阅里
            # （2026-11-05 实测：13 个 via=usable_slow 的节点名字一个 ·慢 都没有）。
            # 指纹忽略 name，改它不影响去重与 carryover 身份。
            n["_usable_tier"] = True
            if not str(n.get("name", "")).endswith(USABLE_NAME_SUFFIX):
                n["name"] = f"{n['name']}{USABLE_NAME_SUFFIX}"
                if isinstance(n.get("proxy"), dict):
                    n["proxy"] = dict(n["proxy"], name=n["name"])
            out.append(n)
    return out


def verified_rank(n: dict, results: dict, learning: dict | None = None) -> tuple:
    """验证集排序键：AI 可用性 > 长寿实证 > 用户实测 > vantage > 速度惩罚 > 延迟。

    2026-10-20 起 AI 可达性占首位——订阅顺序即用户可见性顺序，用户核心
    诉求是「可用于 AI 连接的纯净节点」；非 AI 节点不设硬闸门、仅沉底。
    2026-10-28 #111：次级判据升级为长寿档（历史实测反哺）。
    2026-10-29 #113/#114：接入用户本地实测回灌（最高权重），并把「沙箱实测
    速度」从正向加分改为**超高速惩罚**——实测证据显示沙箱速度与本地存活反向。
    """
    if learning is None:
        learning = load_learning()
    r = results.get(n["probe_name"], {})
    ai = r.get("ai") or {}
    if ai.get("ai_api"):
        ai_tier = 0        # API 层未被封锁：配密钥即可用
    elif ai.get("ai_reachable"):
        ai_tier = 1        # 至少一个 AI 域有响应
    else:
        ai_tier = 2        # 未探测到或无响应（含探测超预算无数据）
    uv = user_verdict(n, learning)
    uv_tier = 0 if uv == "alive" else (1 if uv == "dead" else 2)
    lon = longevity_tier(n, learning)
    kbps = (r.get("real_traffic", {}).get("bytes") or 0) / 8 / 1024
    if kbps >= config.SPEED_PENALTY_START_KBPS:
        span = max(1.0, config.SPEED_PENALTY_MAX_KBPS - config.SPEED_PENALTY_START_KBPS)
        speed_pen = int(min(1.0, (kbps - config.SPEED_PENALTY_START_KBPS) / span) * 100)
    else:
        speed_pen = 0
    # 任务#136：目标直测模式没有 real_traffic.bytes，改用本机实测 kbps 排序，
    # 让订阅列表开头就是**实测最快**的节点（此前同档位内近似随机）。
    _kbps = r.get("kbps")
    _speed_key = (int(float(_kbps) * 1024) if _kbps is not None
                  else int(r.get("real_traffic", {}).get("bytes") or 0))
    # TTFB 优先于吞吐（任务#137）：用户点开时的第一感受是「多久有反应」。
    # 实测同一批节点里存在「吞吐还行但 TTFB 7 秒」的，那类排后面没有意义。
    _ttfb_map = (r.get("real_traffic") or {}).get("ttfb") or {}
    _ttfbs = [v for v in _ttfb_map.values() if v]
    _ttfb = min(_ttfbs) if _ttfbs else 10 ** 6
    # TTFB 优先于吞吐（任务#137）：用户点开时的第一感受是「多久有反应」。
    # 实测同一批节点里存在「吞吐还行但 TTFB 7 秒」的，那类排后面没有意义。
    _ttfb_map = (r.get("real_traffic") or {}).get("ttfb") or {}
    _ttfbs = [v for v in _ttfb_map.values() if v]
    _ttfb = min(_ttfbs) if _ttfbs else 10 ** 6
    return (ai_tier,
            lon,
            uv_tier,
            # 再次级判据（2026-10-24 任务#96）：双 vantage 强者 >
            # carryover 复测存活 > 仅本轮新通过。
            # 注意 final 此时已被 main() 在通过后统一置 True，不再区分。
            0 if (n["us_ok"] and n["final"])
            else (1 if n.get("origin") == "carryover" else 2),
            _ttfb,
            _ttfb,
            speed_pen,
            # 同档位内以实测速度降序（任务#136：有本机 kbps 就用它，否则退回字节数）
            -_speed_key,
            r.get("latency_ms") if r.get("latency_ms") is not None else 99999)


# ---------------------------------------------------------------- 输出构建
def _truthy(v) -> bool:
    return str(v).lower() in ("1", "true", "yes", "on")


def _unique_names(proxies: list[dict]) -> list[str]:
    """给节点列表分配全局唯一 name（mihomo/clash 硬性要求），返回与 proxies 对齐的名称。

    订阅源常见同名节点（尤其带 `#2` 后缀者），直接写入会让客户端/拨测端报
    duplicate name 整体拒绝加载（2026-10-16 教训）。用「已用名集合 + 递增加后缀」
    保证唯一，不改节点身份。
    """
    used: set[str] = set()
    out: list[str] = []
    for p in proxies:
        base = str(p.get("name") or "node")
        name = base
        if name in used:
            i = 2
            while f"{base}#{i}" in used:
                i += 1
            name = f"{base}#{i}"
        used.add(name)
        out.append(name)
    return out


def build_verified_config(nodes: list[dict], results: dict | None = None) -> dict:
    """验证集 clash 配置：全量节点进自动组，按地区分组，量纲与客户端对齐。

    2026-11-21 重构（用户「一个简单项目反复搞不好」后推倒重来）。旧实现的四个
    结构性缺陷，每一个都在把可用节点变相删掉：

    1. **url-test 用 gstatic 测速**：本地判据已改推特，但下发给客户端的组仍用
       http://gstatic/generate_204 —— 客户端因此会把「Google 通、推特不通」的
       节点选成最快，用户开推特就超时。判据尺子必须两侧同源。
    2. **insecure 节点被隔离进 select 组**：8 个发布节点里 4 个带
       skip-cert-verify（vless 自签很常见），全被塞进「⚠️ 高风险」select 组，
       而「♻️ 自动选择」url-test 只剩 4 个成员。用户挂自动选择时，等于一半
       节点不存在。现改为：全部节点进自动组，insecure 仅保留一个可选组做提醒。
    3. **缺 unified-delay**：客户端与服务端延迟读数差 2.5~12 倍，任何跨端对照
       都是错位的。
    4. **tolerance=50**：跨境延迟天然抖动 30~80ms，50ms 容差导致出口频繁乒乓，
       每切一次拆一次 TCP/TLS 会话、出口 IP 跳变，体感就是「时快时慢」。
       社区 2026 共识取 150。

    另外「🤖 AI 可用」「✅ 本地实测」子集组不再插到「节点选择」首位——旧写法
    会把默认出口锁死在少数几个节点上，用户以为整个订阅只有这几个能用。
    """
    proxies = [dict(n["proxy"]) for n in nodes]
    names = _unique_names(proxies)  # 先统一分配唯一名，再回填 proxy.name 供分组引用
    for p, nm in zip(proxies, names):
        p["name"] = nm

    all_names = [p["name"] for p in proxies]
    # 判据端点与本地实测同源（推特）。取不到推特配置时回退 PROBE_URL，但绝不
    # 静默用 gstatic——那正是客户端选错节点的根源。
    probe_url = getattr(config, "TWITTER_PROBE_URL", None) or config.PROBE_URL
    ut = {"type": "url-test", "url": probe_url, "interval": 300,
          "tolerance": 150, "lazy": True}

    # 地区分组：全部节点参与（含 insecure），每组 ≥2 个才有意义。
    region_groups: list[dict] = []
    if classify_proxy is not None:
        regions: dict[str, list[str]] = {}
        for p in proxies:
            regions.setdefault(classify_proxy(str(p.get("name", ""))), []).append(p["name"])
        for region, rnames in sorted(regions.items(), key=lambda kv: -len(kv[1])):
            if len(rnames) >= 2:
                g = {"name": f"{region} ⚡", **ut, "proxies": rnames}
                region_groups.append(g)

    # 子集组：只作参考，不置顶、不抢默认出口
    subset_groups: list[dict] = []
    if results:
        # 2026-11-27：AI 组只收真正「能打开」的节点。旧实现用 ai_reachable
        # （任何 AI 域有响应即真，包括 403），结果 4 个带 `·无AI` 的节点也被
        # 放进「🤖 AI 可用」组——用户点开 ChatGPT 网页照样失败。synth_ai_from_targets
        # 把 target_test 的 ai_ok 映射到 ai.ai_api，ai_api 才是「真能开」；
        # 未测到的节点不冒充 AI 可用，_ai_web_blocked 双重兜底。
        ai_names = [nm for n, nm in zip(nodes, names)
                    if (((results.get(n.get("probe_name", ""), {}) or {})
                         .get("ai") or {}).get("ai_api"))
                    and not n.get("_ai_web_blocked")]
        if len(ai_names) >= 2:
            subset_groups.append({"name": "🤖 AI 可用", **ut, "proxies": ai_names})
    uv_names = [nm for n, nm in zip(nodes, names) if n.get("_user_verified")]
    if len(uv_names) >= 2:
        subset_groups.append({"name": "✅ 本地实测", **ut, "proxies": uv_names})

    insecure_names = [p["name"] for p in proxies if _truthy(p.get("skip-cert-verify"))]

    groups: list[dict] = [
        {"name": "🚀 节点选择", "type": "select",
         "proxies": ["⚡ 自动最快"] + [g["name"] for g in region_groups]
                    + [g["name"] for g in subset_groups] + all_names + ["DIRECT"]},
        {"name": "⚡ 自动最快", **ut, "proxies": all_names},
        *region_groups,
        *subset_groups,
    ]
    if insecure_names:
        # 仅作提醒/手动挑选用；这些节点已在自动组内正常参与测速
        groups.append({"name": config.INSECURE_GROUP, "type": "select",
                       "proxies": insecure_names})

    return {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        # 与客户端默认一致：延迟只算 TCP+TLS 建连，不把 HTTP 处理计入
        "unified-delay": True,
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": ["GEOIP,CN,DIRECT", "MATCH,🚀 节点选择"],
    }


def write_verified_outputs(nodes: list[dict], workdir: str,
                           results: dict | None = None) -> dict[str, str]:
    paths = {}
    cfg = build_verified_config(nodes, results)
    clash_path = os.path.join(workdir, VERIFIED_FILE["clash"])
    with open(clash_path, "w", encoding="utf-8") as f:
        yaml.dump(cfg, f, allow_unicode=True, sort_keys=False)
    paths["clash"] = clash_path
    if write_outputs is not None:
        proxies = [dict(n["proxy"]) for n in nodes]
        write_outputs(proxies, namer=lambda b: os.path.join(
            workdir, VERIFIED_FILE[ASSET_FORMAT_REV.get(b, b)]))
        for fmt, fname in VERIFIED_FILE.items():
            if fmt != "clash":
                paths[fmt] = os.path.join(workdir, fname)
    return paths


# ---------------------------------------------------------------- 主流程
def migrate_legacy_workdir(workdir: str) -> list[str]:
    """把旧临时目录里的可用状态搬到新的持久工作目录（任务#135）。

    只**复制**不移动：旧目录可能还被运行中的轮次占用。已存在的目标文件不覆盖
    （新目录的结论比旧目录新）。
    """
    legacy = os.path.join(tempfile.gettempdir(), "cn_probe")
    if os.path.abspath(workdir) == os.path.abspath(legacy):
        return []
    if not os.path.isdir(legacy):
        return []
    moved: list[str] = []
    for name in ("mihomo.exe", "mihomo", "node_library.json",
                 "user_verified_pool.json", "verification_report.json",
                 "prev_verification_report.json", "round_guard.json",
                 "local_round.log", "pending_live.json"):
        src = os.path.join(legacy, name)
        dst = os.path.join(workdir, name)
        if not os.path.exists(src) or os.path.exists(dst):
            continue
        try:
            shutil.copy2(src, dst)
            moved.append(name)
        except OSError:
            continue
    return moved


def default_workdir() -> str:
    """工作目录默认值（任务#121 跨平台）。

    沙箱沿用 /tmp/cn_probe（历史日志、检查点、节点库都在那儿，不能改）；
    Windows 本机没有 /tmp，改用系统临时目录，避免在盘根写 D:/tmp 这种
    半吊子路径。两处都可用 CN_PROBE_WORKDIR 覆盖。
    """
    env = os.environ.get("CN_PROBE_WORKDIR")
    if env:
        return env
    if os.name == "nt":
        # 不能放 %TEMP%（任务#135）：Windows 磁盘清理/存储感知会整目录删掉，
        # 后果是 mihomo 二进制要重下（约 10 分钟）、报告丢失（守护判龄期
        # 999h）、历史日志归零。实测 2026-11-19 就是这么把订阅停更的。
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "proxysub")
    return "/tmp/cn_probe"


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="中国出口节点实测（沙箱侧 / 本机家宽侧）")
    ap.add_argument("--tag", default=default_tag())
    ap.add_argument("--workdir", default=default_workdir())
    ap.add_argument("--max-wait", type=int, default=PENDING_POLL_WINDOW_MIN,
                    help="轮次闸门最长等待分钟（受任务 1800s 超时约束，默认 20）")
    ap.add_argument("--budget", type=int, default=TASK_BUDGET_S,
                    help="总时间预算秒数（默认 1800，对齐定时任务超时；"
                         "手动跑大可放宽，测试集按剩余预算裁剪）")
    ap.add_argument("--dry-run", action="store_true", help="不发布，仅本地验证")
    ap.add_argument("--trial", action="store_true",
                    help="试验轮：照常运行，但源流水账标记为不合格，不参与淘汰判据")
    return ap


def main() -> int:
    args = build_parser().parse_args()
    ROUND_META["trial"] = bool(getattr(args, "trial", False) or getattr(args, "dry_run", False))

    tag = args.tag
    workdir = args.workdir
    os.makedirs(workdir, exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc)
    round_id = stamp.strftime("%Y%m%dT%H%MZ")
    t0 = time.time()  # 预算起点：轮询/拨测/发布全程计时

    # 0) 单实例锁：任务重试/调度重叠时防止两个探针并发发布
    # 锁文件用 "a+" 打开——绝不能用 "w"：那会在取锁失败前先截断文件，把正在
    # 持锁那个进程的身份信息冲掉，事后无从回答「谁在持锁」。
    lock_path = os.path.join(workdir, "cn_probe.lock")
    lock_fd = open(lock_path, "a+", encoding="utf-8")
    if not xlock.supported():  # pragma: no cover - 极简环境
        log("警告: 本平台无可用文件锁，单实例保护失效（不会并发发布，但请勿并发启动）")
    elif not xlock.acquire(lock_fd):
        holder = ""
        try:
            lock_fd.seek(0)
            holder = lock_fd.read().strip()
        except (OSError, ValueError):
            pass
        log("另一实例正在运行（单实例锁），退出"
            + (f"；持锁者: {holder}" if holder else "；锁文件无持有者信息"))
        return 0
    # 持锁者身份落盘（任务#120）：守护与排障需要回答「谁在持锁、哪一轮、何时
    # 开始」。此前锁文件恒空，只能靠 pgrep 猜——而 pgrep -f 既会自匹配调用方
    # 命令行，也把沙箱冻结（SIGSTOP）的进程算作「在跑」，两种误判都发生过。
    try:
        lock_fd.seek(0)
        lock_fd.truncate()
        lock_fd.write(f"pid={os.getpid()} round={round_id} "
                      f"started={stamp.strftime('%Y-%m-%dT%H:%M:%SZ')}\n")
        lock_fd.flush()
    except (OSError, ValueError):
        pass

    # 0.5) 鉴权自检（grok 2.3）：GH_TOKEN 失效则立即退出，避免空转 20 分钟
    if not auth_selfcheck(required=not args.dry_run):
        return 3

    # 1) 自检：沙箱自身网络
    if not sandbox_selfcheck():
        log("熔断: 沙箱自身网络不可用（直连探测失败），中止——避免把自身故障"
            "误判为节点全失效")
        return 2
    log("自检通过: 沙箱直连可用")

    # 2) 交接文档 + 轮次闸门
    pend_path = os.path.join(workdir, config.PENDING_PROBE_FILE)
    rescue_path = os.path.join(workdir, config.PENDING_RESCUE_FILE)
    # 上轮报告 -> 已测轮次。首轮/报告缺失时 last_round=None：任何现有
    # 文档都算新轮次（修掉早期「首轮文档陈旧即空转」的死角）。
    last_round = None
    prev_report = os.path.join(workdir, "prev_verification_report.json")
    if gh_download(tag, config.VERIFICATION_REPORT_FILE, prev_report):
        try:
            with open(prev_report, encoding="utf-8") as f:
                last_round = json.load(f).get("tested_round") or None
        except Exception:
            last_round = None
    else:
        log("未找到上轮 verification_report.json（首轮或 CI 未发布）")

    fresh = False
    # 提前取资产列表：轮询跳过与后面的 carryover 选择共用（少一次 API 往返）。
    assets = release_assets(tag)
    doc_round = doc_round_id(pend_path) if gh_download(
        tag, config.PENDING_PROBE_FILE, pend_path) else None
    seen_path = os.path.join(workdir, "ci_pending_seen.json")
    # 命名必须与轮次起点的 stamp（datetime，3986 行）区分开。2026-11-30 23:00
    # 轮事故：旧代码把交接文档时间戳也赋给 stamp，报告构建时 stamp.strftime
    # 直接 AttributeError——整轮 25 分钟实测全部作废，且发布没跑。测试抓不到
    # （main() 报告段没有端到端用例），只能靠命名隔离。
    doc_stamp = pending_asset_stamp(assets, config.PENDING_PROBE_FILE)
    if gate_decision(doc_round, last_round) == "test":
        fresh = True
    else:
        why = "交接文档缺失" if doc_round is None else f"轮次 {doc_round} 已测过"
        seen = None
        try:
            with open(seen_path, encoding="utf-8") as f:
                seen = json.load(f)
        except (OSError, ValueError):
            seen = None
        wait_min = args.max_wait
        if pending_unchanged(seen, doc_round, doc_stamp):
            wait_min = 0
            log(f"{why}；交接文档自上次轮次未变化，跳过轮询等待"
                f"（原为 {args.max_wait} 分钟）")
        else:
            log(f"{why}，轮询等待 CI 新轮次至多 {wait_min} 分钟…")
        deadline = time.time() + wait_min * 60
        waited = 0
        while time.time() < deadline:
            time.sleep(60)
            waited += 1
            if gh_download(tag, config.PENDING_PROBE_FILE, pend_path):
                doc_round = doc_round_id(pend_path)
                if gate_decision(doc_round, last_round) == "test":
                    fresh = True
                    assets = release_assets(tag)
                    doc_stamp = pending_asset_stamp(assets, config.PENDING_PROBE_FILE)
                    break
            if waited % 5 == 0:
                log(f"仍在等待 CI 新轮次交接文档"
                    f"（已等 {waited}/{wait_min} 分钟）")
    # 记录本次看到的交接版本：下一轮同 round/同 updatedAt 就不再空等。
    if doc_round and doc_stamp:
        try:
            with open(seen_path, "w", encoding="utf-8") as f:
                json.dump({"round": doc_round, "updated_at": doc_stamp}, f)
        except OSError:
            pass
    if fresh:
        if gh_download(tag, config.PENDING_RESCUE_FILE, rescue_path):
            log(f"交接文档轮次 {doc_round} 待测，进入实测")
        else:
            log(f"警告: 交接文档轮次 {doc_round} 已检出，但 rescue 文档下载失败，"
                "本轮仅测 pending + carryover（rescue 顺延至下次实测）")
    else:
        # 任务#106（2026-10-24）：轮次闸门挡的是「同一 round_id 文档二次整测」，
        # 不代表池里没有未测节点——上轮 cap_test_set 裁剪后尾部大量节点从未
        # 进过实测（如 09:05 轮 815 个 pending 只测了样本）。下载当前/残留
        # 交接文档补测未测尾部（dedup 中 carryover 优先，已发布节点不受影响），
        # 避免把 pass_rate=1.0 的零信息轮写进源级与协议级实证。
        got = gh_download(tag, config.PENDING_PROBE_FILE, pend_path)
        if got:
            gh_download(tag, config.PENDING_RESCUE_FILE, rescue_path)
            log("无新轮次（同 round_id 已消费）：本轮 = carryover + 当前交接文档未测尾部")
        else:
            log("无新轮次且交接文档下载失败：本轮仅测 carryover")

    # 3) 测试集 = carryover ∪ pending ∪ rescue
    # assets 已在轮次闸门前取过；为空才走下面的上轮报告反推兜底。
    if not assets:
        # 兜底（任务#121）：匿名 API 限流（60 次/小时，共享出口 IP 实测打满）
        # 或 gh 挂起时，资产列表会拿到空——carryover 随之全丢，只能测候选集，
        # 发布集立刻塌成个位数。上一轮报告里本来就记着发布过的资产名
        # （main_assets / degraded_asset），据此反推即可，无需再打一次 API。
        assets = _assets_from_prev_report(prev_report)
        if assets:
            log(f"警告: release 资产列表获取失败，改用上轮报告的 main_assets "
                f"反推（{len(assets)} 个资产名），carryover 不受影响")
    main_clash = next((a["name"] for a in assets if ASSET_RE.match(a.get("name", ""))
                       and a["name"].endswith("_c.yaml")), None)
    carry = load_carryover(os.path.join(workdir, "main_clash.yaml")) if (
        main_clash and gh_download(tag, main_clash, os.path.join(workdir, "main_clash.yaml"))
    ) else []
    # 慢档回炉（2026-10-28）：第二资产节点并入复测集，给「AI 慢档提级」
    # 供给证据（此前降级即沉没，永远无 AI 数据）。fingerprint 去重防重复测。
    carry += load_slow_carryover(
        workdir, exclude_fps={n["fp"] for n in carry})
    # 节点库复测（任务#117）：把「历史通过过、但已滑出最近两轮资产」的节点
    # 捞回复测集。这是打破「通过少 → carryover 少 → 下轮更少」恶性循环的关键。
    # 任务#119：节点库持久化。原实现只写 /tmp/cn_probe，沙箱重启或目录清理
    # 即全部失忆，#117 建的跨轮节点库等于没有持久化。本地缺失时先从
    # release 恢复，发布后再回传（见 8.6）。
    if (config.NODE_LIBRARY_PERSIST
            and not os.path.exists(_lib_path(workdir))
            and gh_download(tag, config.NODE_LIBRARY_FILE, _lib_path(workdir))):
        log("节点库: 从 release 恢复（本地缺失）")
    carry += load_node_library(
        workdir, exclude_fps={n["fp"] for n in carry})
    # 任务#106：非 fresh 轮也加载交接文档（当前/残留）——闸门只挡「同轮
    # 二次整测」的 fresh 标记，未测尾部照常并入（dedup 保 carryover 优先）。
    # 下载失败的 fresh 轮 pend_path 不存在，加载自然为空，与原行为一致。
    pend = load_doc_nodes(pend_path, "pending") if (
        fresh or os.path.exists(pend_path)) else []
    # 候选来源（任务#140）：**CI 池子优先，本机自抓只作降级**。
    #
    # 原实现直接在本机抓订阅源，理由是 CI 快照太旧（3~6h）。方向没错，位置
    # 错了：本机抓 raw.githubusercontent 十次有两三次失败（实测同一 URL 3 次
    # 只成功 1 次），于是「源没内容」与「源我这边连不上」不可区分，源的可达
    # 性判断被 GFW 噪声污染。现在抓取与初选放在 CI（每 20 分钟重建池子），
    # 本机只消费，并且只负责「从我这里能不能用」这一件事。
    _pool = load_ci_pool(workdir, tag, round_id=time.strftime("%Y%m%dT%H"))
    if _pool:
        ROUND_META["testset"] = "ci_pool"
        _old = len(pend)
        pend = _pool
        if _old:
            log(f"测试集来源: CI 候选池 {len(_pool)} 个（丢弃交接快照 {_old} 个）")
        # 2026-11-20 修复：实时抓取与 CI 池**合并而非二选一**。
        # 旧实现只要拿到 CI 池就 `pend = _pool`，本机实时抓取的 1198 个新节点
        # （含今早新增的 Au1rxx/bily1258/yy1588133 等非欧源）整轮被丢弃——
        # 池子按历史产出率取样又把这批新源饿死，于是"增量"永远进不了测试集。
        # 合并后两个通道的节点一起参与取样，新源因 t=0 拿满 min_per 保底。
        if getattr(config, "LIVE_MERGE_WITH_POOL", True):
            _live = fetch_live_pool(workdir)
            if _live:
                _have = {n["fp"] for n in pend}
                _added = [n for n in _live if n["fp"] not in _have]
                pend = pend + _added
                log(f"候选合并: CI 池 {len(_pool)} + 实时增量 {len(_added)}"
                    f"（实时抓取 {len(_live)}，去重 {len(_live) - len(_added)}）")
        # 名额倾斜：各源本机产出率差两个数量级，均匀抽样等于把预算浪费在
        # 几乎不出节点的源上。产量数据来自 source_yield.json（本机实测口径）。
        _yields = load_source_yield(workdir)
        # 已证零产源（source_ledger：连续 6 个合格轮 0 通过、累计 tested≥150）
        # 只留探针名额。只对**当前候选池里真实存在**的源生效，日志才准确。
        _pool_srcs = {canon_src(n.get("src")) for n in pend}
        _dead = {d["src"] for d in source_retire_candidates(workdir)} & _pool_srcs
        if _dead:
            log(f"零产源限流: {len(_dead)} 个源（连续 6 个合格轮 0 通过）"
                f"各留 {DEAD_SRC_FLOOR} 个探针名额，其余预算给有产出的源："
                + ", ".join(sorted(_dead)))
        _n0 = len(pend)
        pend = pool_sample(pend, getattr(config, "POOL_SAMPLE_N", 1400),
                           _yields, round_id=time.strftime("%Y%m%dT%H"),
                           dead_srcs=_dead)
        if len(pend) < _n0:
            log(f"点名取样: 合并候选 {_n0} → {len(pend)} 个"
                f"（按逐源历史产出率分配名额，单源上限 45%，新源有保底）")
    elif getattr(config, "LIVE_FETCH_ENABLED", True):
        log("警告: 未取得 CI 候选池，降级为本机自抓——此时候选受本机网络影响，"
            "本轮源可达性数据不可用于源评估")
        ROUND_META["testset"] = "live_only"
        _live = fetch_live_pool(workdir)
        if _live:
            _old = len(pend)
            pend = _live
            log(f"测试集来源: 本机自抓 {len(_live)} 个（丢弃快照 {_old} 个）")
    resc = load_doc_nodes(rescue_path, "rescue") if (
        fresh or os.path.exists(rescue_path)) else []
    # 用户池复测（任务#122）：同 vantage 或证据过期的池节点，必须走本轮实测，
    # 不再「免测直发」。learning 提前加载（原本在 6) 合并段才读，纯文件读取，
    # 提前一次即可，避免二次读盘）。
    learning = load_learning()
    pool_all = load_user_pool(workdir, tag, learning)
    _same_vantage = VANTAGE_LABEL.startswith("cn-home")
    pool_require, pool_exempt = split_user_pool(pool_all, same_vantage=_same_vantage)
    if pool_require:
        log(f"用户池: {len(pool_require)} 个需本轮复测"
            f"（{'同 vantage' if _same_vantage else '证据过期'}），"
            f"{len(pool_exempt)} 个可豁免直发")
    # 去重优先级（2026-10-24 任务#99）：carryover 最先——上一轮已发布节点若
    # 与本轮 pending 重复，必须保留 carryover 身份（cap_test_set 中不裁剪、
    # 永远进测试集）。旧顺序 pending 在前，会把已发布节点改标成 pending，
    # 一旦时间预算吃紧被裁剪，好节点就「静默消失」（2026-10-24 实测：
    # 上一轮 50 个发布节点仅 37 个以 carryover 身份进入测试集）。
    # 代价：这批节点的 src 归属让位给滚动保障（分源统计少计十余条，可接受）。
    nodes = dedup_nodes([("carryover", carry), ("user_pool", pool_require),
                         ("pending", pend), ("rescue", resc)])
    if not nodes:
        log("无任何可测节点（无待测文档且主资产为空），退出")
        return 4
    # 3.35) 策略预过滤（2026-11-30）：pending/rescue 里已被 BLOCK_REGIONS /
    # BLOCK_PROVIDER_KEYS 判死的节点不再占用拨测预算。实测基线（11-30 晚轮）：
    # 一轮挡下约 100 个 pending/rescue，其中 88 个是 provider459 的死指纹，
    # 它们过去每轮都白白过一遍 delay 初筛。carryover 在加载时已过滤，
    # user_pool 是用户地面真相不预过滤；发布侧仍按同一策略做最后兜底。
    _pre_blocked = [n for n in nodes
                    if n.get("origin") in ("pending", "rescue")
                    and node_block_reason_of(n)]
    ROUND_META["policy_stats"] = policy_canary_stats(
        [n for n in nodes if n.get("origin") in ("pending", "rescue")])
    log_policy_canary(ROUND_META["policy_stats"], "候选集")
    if _pre_blocked:
        _pre_ids = set(map(id, _pre_blocked))
        nodes = [n for n in nodes if id(n) not in _pre_ids]
        _reasons = counts_by(_pre_blocked, node_block_reason_of)
        log(f"策略预过滤: {len(_pre_blocked)} 个待测/救援节点被屏蔽"
            f"（{dict(_reasons)}），不占拨测预算")
    if not nodes:
        log("无任何可测节点（全部被策略屏蔽），退出")
        return 4
    # 3.4) 初筛物理多样性去重（任务#138）：只作用于 pending。
    # carryover/user_pool 是订阅生命线与地面真相，必须原样进测试集；
    # pending 是新血，重复身份（同机器/同机房）不该占测试名额。
    # 事故：发布 36 个只有 17 台唯一服务器、22 个意大利、25 个 ss:19999。
    _pend = [n for n in nodes if n.get("origin") == "pending"]
    if _pend:
        _others = [n for n in nodes if n.get("origin") != "pending"]
        _kept, _st = dedupe_physical(_pend)
        if _st["kept"] < _st["in"]:
            log(f"初筛物理去重: pending {_st['in']} → {_st['kept']}"
                f"（同机超限 {_st['drop_server']}，同/24超限 {_st['drop_c24']}；"
                f"剩 {_st['uniq_server']} 个主机 / {_st['uniq_c24']} 个网段）")
        nodes = _others + _kept
    # 3.5) 截止时间感知上限：轮询等待已耗时，按剩余预算裁剪，
    # 保证 TASK_BUDGET_S 内完成发布（裁剪序：rescue→pending，
    # carryover 不裁；未测节点由 CI 下轮文档自然再现，不丢失）。
    budget = args.budget - PUBLISH_RESERVE_S - (time.time() - t0)
    nodes, dropped = cap_test_set(nodes, budget)
    if dropped:
        log(f"时间预算约束：裁剪 {dropped} 个节点"
            f"（剩余预算 {int(budget)}s，~{int(budget / PER_NODE_S)} 个名额），"
            f"未测节点顺延至 CI 后续轮次，不丢失")
    n_pend = sum(1 for n in nodes if n.get("origin") == "pending")
    n_resc = sum(1 for n in nodes if n.get("origin") == "rescue")
    n_carry = sum(1 for n in nodes if n.get("origin") == "carryover")
    n_pool = sum(1 for n in nodes if n.get("origin") == "user_pool")
    log(f"测试集: {len(nodes)}（pending {n_pend} / rescue {n_resc} / "
        f"carryover {n_carry} / 用户池复测 {n_pool}）")

    # 4) mihomo 拨测
    ckpt: ProbeCheckpoint | None = None  # 断点续跑检查点（任务#120），见 4.0
    mihomo = ensure_mihomo(workdir)
    if not mihomo:
        log("熔断: mihomo 不可用，不发布")
        return 3
    mixed_port, api_port = free_port(7897), free_port(9097)
    probe_names = [n["probe_name"] for n in nodes]
    cfg = {
        "mixed-port": mixed_port,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        # 2026-11-21 实证：不开 unified-delay 时 mihomo 的 delay 把 TLS 握手等
        # 开销一并计入，同一批节点数值虚高 2.5~12 倍（中位 5.58x，4253ms→356ms）。
        # 新版客户端默认开启，服务端不开启就等于用两把不同刻度的尺子做筛选决策。
        "unified-delay": True,
        "external-controller": f"127.0.0.1:{api_port}",
        "proxies": [dict(n["proxy"], name=n["probe_name"]) for n in nodes],
        "proxy-groups": [{"name": "PROBE", "type": "select",
                          "proxies": probe_names + ["DIRECT"]}],
        "rules": ["MATCH,PROBE"],
    }
    cfg_path = os.path.join(workdir, "probe_config.yaml")
    # 启动前实跑 `mihomo -t`：一个格式非法的节点会让整份配置加载失败、
    # 整轮熔断（任务#138 实测：817 个节点因 1 个 short-id 全废）。
    _pruned = prune_invalid_cfg(mihomo, workdir, cfg, cfg_path)
    if _pruned:
        _bad_names = {s.split("（")[0] for s in _pruned}
        _before = len(nodes)
        nodes = [n for n in nodes if n["probe_name"] not in _bad_names]
        probe_names = [n["probe_name"] for n in nodes]
        log(f"配置预检: 剔除 {len(_pruned)} 个非法节点，"
            f"测试集 {_before} → {len(nodes)}（剔除的不计入通过率分母）")
        if not nodes:
            log("熔断: 配置预检后无可用节点，不发布")
            return 3
    # mihomo 日志落盘（不再吞 stderr）：控制器未就绪时可读尾部定位真正原因
    # （常见为配置非法，如节点名重复），而不是黑盒"控制器未就绪"。
    mihomo_log = os.path.join(workdir, "mihomo.log")
    with open(mihomo_log, "w", encoding="utf-8") as mlog:
        proc = subprocess.Popen([mihomo, "-d", workdir, "-f", cfg_path],
                                stdout=mlog, stderr=subprocess.STDOUT)
    try:
        if not wait_controller(api_port):
            try:
                with open(mihomo_log, encoding="utf-8") as f:
                    tail = "".join(list(f)[-25:])
            except Exception:
                tail = "(日志读取失败)"
            log("熔断: mihomo 控制器未就绪，不发布。mihomo 尾部日志:\n" + tail)
            return 3
        log(f"mihomo 就绪（mixed {mixed_port} / api {api_port}），开始拨测 "
            f"{len(nodes)} 个节点…")
        try:
            t0 = time.time()
            results: dict[str, dict] = {}
            # 4.0) 断点续跑（任务#120）：被休眠打断的轮次，重启后复用已测结论。
            # 签名只由测试集节点名集合决定——同一批节点才复用；重跑时 mihomo
            # 端口是新分配的，故复用的是「判定结论」而非连接，没有脏状态风险。
            ckpt = ProbeCheckpoint(workdir, checkpoint_signature(probe_names), round_id)
            ck_delay, ck_real, ck_results = ckpt.load()
            if ck_results:
                results.update(ck_results)
                log(f"断点续跑: 复用上轮已测 {len(ck_delay)} 个节点的初筛结论"
                    f"（其中 {len(ck_real)} 个已出终筛结论），本轮只补测剩余节点")
            # 4.1) 初筛：mihomo delay API（快速排除完全不可达节点）
            todo_delay = [n for n in nodes if n["probe_name"] not in ck_delay]
            # 直测模式下初筛只做「探活」（任务#133）：
            #  * delay_test 失败会自动重试（5s→8s），死节点要占 13s——这是
            #    「单轮只能测 350 个」的隐藏成本；探活用 delay_once 单次 5s；
            #  * 并发 16→24：初筛不再承担延迟判据（延迟改由分片补测），
            #    只判通不通，可以更激进。
            _live = bool(getattr(config, "TARGET_TEST_ENABLED", False))
            _dly_fn = delay_once if _live else delay_test
            _dly_workers = (int(getattr(config, "LIVENESS_CONCURRENCY", 24))
                            if _live else DELAY_CONCURRENCY)
            _dly_ms = int(getattr(config, "LIVENESS_TIMEOUT_MS", 5000))
            if todo_delay:
                with ThreadPoolExecutor(max_workers=_dly_workers) as ex:
                    if _live:
                        futs = {ex.submit(delay_once, api_port, n["probe_name"], _dly_ms):
                                n["probe_name"] for n in todo_delay}
                    else:
                        futs = {ex.submit(_dly_fn, api_port, n["probe_name"]):
                                n["probe_name"] for n in todo_delay}
                    for fut in futs:
                        name = futs[fut]
                        try:
                            res = fut.result()
                        except Exception:
                            res = {"ok": False, "latency_ms": None}
                        results[name] = res
                        # 初筛是耗时大头，逐节点落盘——被杀的轮次下次直接跳过
                        ckpt.mark_delay(name, res)
            ckpt.flush(force=True)
            delay_passed = [n for n in nodes if results.get(n["probe_name"], {}).get("ok")]
            log(f"delay 初筛通过: {len(delay_passed)}/{len(nodes)}（{time.time() - t0:.0f}s）")
            # 4.14) 串行前按端点预去重（2026-11-30）：最终发布去重本来只留
            # 一个 server:port，重复别名做 3 次稳定性采样是纯浪费。
            if delay_passed and getattr(config, "PREDEDUP_DELAY_PASSED", True):
                delay_passed, _dup = dedupe_delay_passed(delay_passed, results)
                if _dup:
                    log(f"端点预去重: 去掉 {_dup} 个同 server:port 别名"
                        f"（保留 delay 最低者），串行复测剩 {len(delay_passed)}")

            # 4.15) 延迟串行复测（任务#127）：初筛并发 16 会虚高 RTT，而后续
            # 所有延迟判据（3000ms 降级 / 1500ms 填充剔除 / 报告）都吃这个数。
            # 初筛只负责「通不通」，真实延迟由串行复测给出。
            # 2026-11-20 推特判据：Google-only 模式下也必须做稳定性复测。
            # 旧实现用 `not TARGET_TEST_ENABLED` 短路，而该开关恒为 True，
            # 导致复测从不执行；叠加 SAMPLES=1/MIN_PASS=1（等于不采样），
            # 单次碰巧成功的节点大量混入——正是用户手机端超时的根因。
            # 推特判据下改为只看 SERIAL_LATENCY_RECHECK 开关。
            if (delay_passed and getattr(config, "SERIAL_LATENCY_RECHECK", True)):
                _t = time.time()
                _k = int(getattr(config, "SERIAL_LATENCY_SHARDS", 1))
                _r = None
                if _k > 1 and len(delay_passed) >= _k * 2:
                    _r = serial_latency_recheck_sharded(
                        delay_passed, results, workdir, k=_k, log=log)
                if _r is None:
                    _r = serial_latency_recheck(api_port, delay_passed, results)
                if _r["unstable"]:
                    _bad = {k for k in _r["unstable"]}
                    delay_passed = [n for n in delay_passed
                                    if n["probe_name"] not in _bad]
                    for _k in _bad:
                        results[_k]["ok"] = False
                        results[_k]["unstable"] = True
                log(f"延迟串行复测: {_r['checked']} 个节点，{_r['fixed']} 个 RTT 被修正，"
                    f"{len(_r['unstable'])} 个因多次采样不达标被剔除"
                    f"（采样 {getattr(config, 'SERIAL_LATENCY_SAMPLES', 5)} 次，"
                    f"要求 ≥{getattr(config, 'SERIAL_LATENCY_MIN_PASS', 4)} 次成功；"
                    f"耗时 {time.time() - _t:.0f}s）")

            # 4.2) 终筛：目标直测（ChatGPT / Claude / YouTube）或真实流量测速。
            # 任务#132：用户明确要求「别再搞多指标，直接打我要用的站」。
            # 代理指标曾两次与真实用途背离（测速域名落进免流白名单、AI API
            # 可达而 chatgpt 网页 403），故默认走目标直测。
            _google_only = bool(getattr(config, "GOOGLE_ONLY_GATE", True))
            if _google_only and delay_passed:
                # 原始设计：delay 初筛（Google generate_204）连通即通过。
                # 不叠加三站直测 / 真实流量测速——那些是任务#132 后我自己加的，
                # 实测把 104 个能连 Google 的节点砍到 17 个，是产出归零主因。
                log(f"Google-only 判据: 初筛连通 {len(delay_passed)} 个即视为通过，"
                    f"跳过三站/吞吐/延迟终筛（设计判据：能连 Google 即可）")
            elif delay_passed:
                t1 = time.time()
                todo_real = [n for n in delay_passed if n["probe_name"] not in ck_real]
                if todo_real and getattr(config, "TARGET_TEST_ENABLED", False):
                    # 分片并行 + 复测确认（任务#133）：解决「选组竞态」与
                    # 「单次采样」两个已实证的错判来源。
                    _tr = run_target_phase(todo_real, workdir, api_port, mixed_port, log)
                    for _nm, _rt in _tr.items():
                        results.setdefault(_nm, {})
                        if _rt.get("latency_ms"):
                            results[_nm]["latency_ms"] = _rt["latency_ms"]
                        if _rt.get("kbps") is not None:
                            results[_nm]["kbps"] = _rt["kbps"]
                        if not _rt.get("ok") and getattr(config, "TARGET_GATE_HARD", True):
                            results[_nm]["ok"] = False
                        results[_nm]["target_hit"] = bool(_rt.get("ok"))
                        results[_nm]["real_traffic"] = dict(_rt, ok=True) if not getattr(config, "TARGET_GATE_HARD", True) else _rt
                        if _rt.get("targets") is not None:
                            results[_nm]["codes"] = dict(_rt.get("targets") or {})
                            results[_nm]["ai_ok"] = bool(_rt.get("ai_ok"))
                        ckpt.mark_real(_nm, results[_nm])
                    ckpt.flush(force=True)
                elif todo_real:
                    _final_fn = real_traffic_test
                    _workers = (TARGET_TEST_CONCURRENCY
                                if _final_fn is target_test else REAL_TRAFFIC_CONCURRENCY)
                    with ThreadPoolExecutor(max_workers=_workers) as ex:
                        futs = {ex.submit(_final_fn, api_port, mixed_port,
                                          n["probe_name"]): n["probe_name"]
                                for n in todo_real}
                        for fut in futs:
                            name = futs[fut]
                            try:
                                rt = fut.result()
                            except Exception:
                                rt = {"ok": False}
                            # 真实流量失败则把该节点最终标记为不通过
                            if not rt.get("ok"):
                                results[name]["ok"] = False
                            results[name]["real_traffic"] = rt
                            if rt.get("targets") is not None:
                                results[name]["codes"] = dict(rt.get("targets") or {})
                                if rt.get("ai_ok"):
                                    results[name]["ai_ok"] = True
                            ckpt.mark_real(name, results[name])
                    ckpt.flush(force=True)
                if len(todo_real) < len(delay_passed):
                    log(f"断点续跑: 终筛复用 {len(delay_passed) - len(todo_real)} 个结论，"
                        f"补测 {len(todo_real)} 个")
                real_passed = [n for n in delay_passed
                               if results.get(n["probe_name"], {}).get("ok")]
                _label = ("目标直测（ChatGPT/Claude/YouTube）"
                          if getattr(config, "TARGET_TEST_ENABLED", False)
                          else "真实流量终筛")
                log(f"{_label}通过: {len(real_passed)}/{len(delay_passed)}"
                    f"（{time.time() - t1:.0f}s）")
                # 不稳定计数（2026-10-26）：首轮达标、复测不达标的「先快后断」
                # 节点——它们正是「沙箱测着像活的、用户用着全死」的主因，
                # 单独计数便于每轮审计这道闸门是否在起作用。
                n_unstable = sum(
                    1 for n in delay_passed
                    if (results.get(n["probe_name"], {}).get("real_traffic") or {})
                    .get("unstable"))
                if n_unstable:
                    log(f"稳定性剔除: {n_unstable} 个节点首轮达标但复测不达标"
                        f"（先快后断），降级第二资产")
            # 慢档收集（任务#97）：快档不足但有真实流量的节点 → 第二资产
            degraded = [n for n in delay_passed
                        if results.get(n["probe_name"], {}).get("real_traffic", {})
                        .get("degraded")]
            log(f"拨测完成: 最终通过 {sum(1 for r in results.values() if r['ok'])}/{len(nodes)}"
                f"（{time.time() - t0:.0f}s）")

            # 5) 证据收集（出口 IP/地区 + AI 可达性，单次切组 8 路并行，
            #    2026-10-21 任务#91 合并）。仅通过节点；限量 + 限时，
            #    证据仅留痕、不构成闸门。
            passed = [n for n in nodes if results.get(n["probe_name"], {}).get("ok")]
            # final 置位（2026-10-24 任务#96）：实测通过才算 final=True。
            # 继承自 CI 文档/上一轮发布集的 final 标记在进入本轮后一律作废，
            # 报告 nodes[].final 从此严格等于「本轮实测通过」。
            #
            # 修复（2026-11-04 任务#118）：上方注释是承诺，实现却没兑现——
            # 只置 True 不置 False，从 CI pending_probe.json 继承来的 final=True
            # 原样带进报告。实证本轮 311 条记录里 88 个「未测节点」
            # （cn={"ok":false,"latency_ms":null}）被标 final=True，而真正通过
            # 的 4 个是 final=False——报告字段语义整个反了，任何按 final 做的
            # 统计（含 dashboard、历史复盘）都会把死节点算成可用节点。
            mark_final_flags(nodes, passed)
            # 证据收集范围（2026-10-28 修复）：旧实现仅覆盖快档通过者，
            # degraded 节点永远没有 AI 证据 → 6.6「AI 慢档提级」空转
            # （实证：6 个存活的 carryover 慢档节点无一被 AI 探测，AI 可用
            # 节点滞留第二资产）。现追加慢档节点（carryover 优先），共用时间
            # 预算；出口证据（geo）仍只统计快档通过者，口径不变。
            _deg_ev = sorted(
                degraded,
                key=lambda n: 0 if n.get("origin") == "carryover" else 1)
            if getattr(config, "TARGET_TEST_ENABLED", False):
                # 直测模式跳过证据采集（任务#133）：它要串行跑满 GEO+AI 八个
                # 目标，上一轮吃掉 361s/660s（55% 时长），却对发布决策零贡献
                # ——codes 已由 target_test 给出。跳过它换来「整池可测」，
                # AI 口径用实测的 chatgpt/claude 结果合成，报告不断裂。
                synth_ai_from_targets(passed, results)
                ev_nodes = []
                log("证据采集: 直测模式已跳过（GEO+AI 八目标串行占总时长 55%，"
                    "对决策无贡献）；AI 口径改由 chatgpt/claude 实测合成")
            else:
                ev_nodes = passed[:GEO_MAX_NODES] + _deg_ev
            # 动态证据预算（2026-10-24 任务#98；2026-11-05 任务#123 修正分母）：
            # 旧实现按 len(passed) 算，而真正要探的是 ev_nodes（passed + 慢档）。
            # 可用档提级上线后慢档也进主资产，分母算漏导致实测「27 个待探只探
            # 了 17 个、跳过 10 个」——没有 AI 证据的节点按「未知」沉底，
            # AI 纯净节点被埋。单节点 ≈8s，取 12s 留余量；上限抬到 480s
            # （本轮总时长仍 <900s，远低于 1800s 预算）。
            ev_budget = min(480, max(EVIDENCE_BUDGET_S, len(ev_nodes) * 12))
            ev_deadline = time.time() + ev_budget
            n_geo = 0
            for i, n in enumerate(ev_nodes):
                if time.time() > ev_deadline:
                    log(f"证据收集达到时间预算 {ev_budget}s，跳过剩余 "
                        f"{len(ev_nodes) - i} 个节点（证据仅留痕，不构成闸门）")
                    break
                try:
                    ev = node_evidence(api_port, mixed_port, n["probe_name"])
                except Exception as e:
                    log(f"证据收集异常（节点 {n['probe_name']}，已跳过）："
                        f"{type(e).__name__}: {e}")
                    ev = {}
                # 真实站点状态码必须落进 results，否则 6.69 可用性闸门拿不到证据
                # （2026-11-07 实测踩坑：闸门读 results[name]["codes"]，而这里只
                #  合并了 geo/ai，导致闸门永远判「无证据」→ 一个都没拦）。
                if ev.get("codes"):
                    results[n["probe_name"]]["codes"] = ev["codes"]
                # 真实站点状态码必须落进 results，否则 6.69 可用性闸门拿不到证据
                # （2026-11-07 实测踩坑：闸门读 results[name]["codes"]，而这里只
                #  合并了 geo/ai，导致闸门永远判「无证据」→ 一个都没拦）。
                if ev.get("codes"):
                    results[n["probe_name"]]["codes"] = ev["codes"]
                if ev.get("geo"):
                    results[n["probe_name"]].update(ev["geo"])
                    n_geo += 1
                if ev.get("ai"):
                    results[n["probe_name"]]["ai"] = ev["ai"]
            n_ai = sum(1 for n in passed
                       if results[n["probe_name"]].get("ai", {}).get("ai_reachable"))
            n_api = sum(1 for n in passed
                        if results[n["probe_name"]].get("ai", {}).get("ai_api"))
            log(f"证据收集完成: 出口证据 {n_geo}/{len(passed)}，"
                f"AI 任一可达 {n_ai}/{len(passed)}，API 层可用 {n_api}/{len(passed)}"
                f"（{ev_budget - max(0, ev_deadline - time.time()):.0f}s）")
            if _deg_ev:
                _d_ai = sum(1 for n in _deg_ev
                            if results[n["probe_name"]].get("ai", {}).get("ai_reachable"))
                _d_api = sum(1 for n in _deg_ev
                             if results[n["probe_name"]].get("ai", {}).get("ai_api"))
                log(f"慢档证据: 探测 {len(_deg_ev)}，AI 可达 {_d_ai}，"
                    f"API 层可用 {_d_api}（可达者将由 AI 慢档提级升入主资产）")
        except Exception as e:
            log(f"熔断: 拨测过程异常（{type(e).__name__}: {e}），不发布")
            return 3
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()

    # 6) 合并：通过即留、败即汰（自清洁）；AI 可用优先 + 长寿实证 + 双 vantage
    # learning 已在 3) 测试集段加载（任务#122 提前，供池节点判定使用）
    verified = sorted(passed, key=lambda n: verified_rank(n, results, learning))

    # 6.05) 高延迟降级（2026-10-24）：初筛 RTT 超上限的通过节点降级第二资产。
    # 沙箱「能通」≠ 本地可用——延迟 2.5s+ 的节点用户点开即弃。置于此处：
    # 早于波动带判定（降级者计入缺口）与 AI 慢档提级（AI 可达者仍可回升）。
    # 任务#132：直测模式下延迟不再是判据（目标站能开就是能用），只保留一个
    # 很宽的粗筛，避免把「能开 ChatGPT 但 RTT 2s」的节点误降级。
    _lat_cap = (int(getattr(config, "TARGET_LATENCY_MAX_MS", 1500))
                if getattr(config, "TARGET_TEST_ENABLED", False)
                else CN_MAX_PUBLISH_LATENCY_MS)
    _slow = [] if not getattr(config, "LEGACY_STRICT_GATES", False) else [
        n for n in verified
        if (results.get(n["probe_name"], {}).get("latency_ms") or 99999)
        > _lat_cap]
    if _slow:
        verified = [n for n in verified if n not in _slow]
        degraded = degraded + _slow
        log(f"高延迟降级: {len(_slow)} 个节点 RTT > {_lat_cap}ms，"
            f"降级第二资产（AI 可达者可提级回升）")

    # 6.5) 纯 carryover 轮次「保留已发布集」修复（2026-10-17，服务「固化闭环」）：
    # 当本轮没有新 CI 待测文档（n_pend==0 且 n_resc==0，测试集全为 carryover），
    # 且缺口在波动带内，则不触发「真实退化自清洁」，但主资产只发复测存活者。
    # 2026-10-24 改判：旧逻辑把重测已死的节点也整集保留（本轮实证 5/30 复测
    # 失败仍发布），用户本地实测「能用节点不到 3 个」的直接元凶。防侵蚀诉求
    # 改由「失败者降级第二资产保留身份，后续轮复测存活可回升」承接。
    if (n_pend == 0 and n_resc == 0 and n_carry > 0
            and len(verified) >= config.VERIFICATION_MIN_PASSED
            and (n_carry - len(verified)) <= CARRYOVER_FLUCTUATION_BAND):
        _failed_carry = [n for n in carry if n not in verified]
        if _failed_carry:
            degraded = degraded + _failed_carry
        log(f"纯 carryover 轮次：重测通过 {len(verified)}/{n_carry}，缺口 "
            f"{n_carry - len(verified)} ≤ 波动带 {CARRYOVER_FLUCTUATION_BAND}；"
            f"主资产只发复测存活者，{len(_failed_carry)} 个失败者降级第二资产"
            f"（不随单快照波动侵蚀身份，也不占主资产）")

    # 6.6) AI 慢档提级（2026-10-24，用户硬性诉求「无论如何保证 AI 可用节点」）：
    # 快档不足但 AI 可达的慢档节点升入主资产。依据：AI 聊天/API 流量极小
    # （单条消息几 KB），32KB/s（≈4KB/s 起步）远够 chatgpt/claude 网页与
    # API 使用——「下载速度」闸门对 AI 场景过严，导致 AI 可用节点被误汰。
    # 置于 6.5 之后：纯 carryover 轮的整集保留不冲掉提级结果。
    # 任务#112（2026-10-28）：提级须守延迟上限——本轮实证 6.9s 的节点靠 AI
    # 提级混进主资产，用户本地「点开即弃」。AI 可用 ≠ 本地能用：延迟超
    # AI_PROMOTE_MAX_LATENCY_MS 的节点留在第二资产，下轮回炉（慢档回炉机制）。
    # 任务#116（2026-11-04）两处收紧，皆有实证：
    # (a) 延迟线取严：提级上限必须 ≤ 主资产闸门，否则 6.05 降级→6.6 提回，
    #     同轮内自相矛盾（实测 4 个 2646~3030ms 节点因此发布，用户端全超时）。
    # (b) 信号取强：ai_reachable 只要有任何 HTTP 响应（含 403/Cloudflare 拦截）
    #     即为真，14 个发布节点 chatgpt/claude 全 403 却都被判「AI 可用」；
    #     改用 ai_api（openai_api != 403，即 401/200）——Cloudflare 放行到 API 层，
    #     才是「IP 干净、真能调 AI」的可靠判据。
    _promote_cap = min(config.AI_PROMOTE_MAX_LATENCY_MS, CN_MAX_PUBLISH_LATENCY_MS)
    ai_slow, _ai_slow_rejected = select_ai_promotions(degraded, results, _promote_cap)
    if ai_slow:
        log(f"AI 慢档提级: {len(ai_slow)} 个 AI 干净（openai_api 放行）的慢档节点并入主资产"
            + (f"（另有 {_ai_slow_rejected} 个超延迟上限 {_promote_cap}ms 留守第二资产）"
               if _ai_slow_rejected else ""))
        verified = sorted(verified + ai_slow,
                          key=lambda n: verified_rank(n, results, learning))
        degraded = [n for n in degraded if n not in ai_slow]

    # 6.65) 可用档提级（任务#123，2026-11-05）：用户诉求「数量优先」的主力阀门。
    # 与 6.6 的分工：6.6 救「AI 干净但速度弱」；这里救「速度够但未达快档」——
    # 实证一轮 29 个初筛通过里 24 个属于后者，此前全部沉在第二资产。
    # 名称加 `·慢` 后缀：用户一眼能分辨，客户端 url-test 也会把快的排前面，
    # 不必牺牲透明度换数量。
    _usable = select_usable_promotions(degraded, results)
    if _usable:                      # 打标/改名已在 select_usable_promotions 内完成
        verified = sorted(verified + _usable,
                          key=lambda n: verified_rank(n, results, learning))
        _kept = {id(n) for n in _usable}
        degraded = [n for n in degraded if id(n) not in _kept]
        log(f"可用档提级: {len(_usable)} 个「有真实流量但未达快档」的节点并入主资产"
            f"（名字带 {USABLE_NAME_SUFFIX} 后缀；门槛 "
            f"≥{config.USABLE_MIN_BYTES // 1024}KB 且 ≥{config.USABLE_MIN_BPS // 1024}KB/s，"
            f"延迟 ≤{getattr(config, 'USABLE_MAX_LATENCY_MS', CN_MAX_PUBLISH_LATENCY_MS)}ms）")

    # 6.67) 吞吐闸门（任务#136，2026-11-19）：能连但不动 = 不可用。
    # 实测 32 个已发布节点：英国 781ms/21KB/s、加拿大 1057ms/0KB/s 这类节点
    # 能过延迟与目标站两道闸（首包有响应），客户端体验却是"一直转圈"。
    # 门槛 64KB/s：够网页与文本 AI，不够视频——不够的退回第二资产（不删）。
    _min_kbps = float(getattr(config, "MIN_PUBLISH_KBPS", 64))
    _thin = ([] if not getattr(config, "LEGACY_STRICT_GATES", False)
             else select_thin_nodes(verified, results, _min_kbps))
    if _thin:
        verified = [n for n in verified if n not in _thin]
        degraded = degraded + _thin
        log(f"吞吐闸门: {len(_thin)} 个节点实测速率 <{_min_kbps:.0f}KB/s"
            f"（能连但几乎不动），退回第二资产")

    # 6.68) 填充节点剔除（任务#126，2026-11-05）：所有提级动作之后的终审。
    # 放在这里而不是各个提级函数里，是因为 6.6 / 6.65 都会把慢档拉进主资产，
    # 逐处加条件容易漏；一处终审，规则只有一份。
    _filler = ([n for n in verified if is_filler_node(n, results)]
               if getattr(config, "FILLER_ENABLED", True) else [])
    if _filler:
        verified = [n for n in verified if n not in _filler]
        degraded = degraded + _filler
        log(f"填充节点剔除: {len(_filler)} 个「延迟 >"
            f"{getattr(config, 'FILLER_MAX_LATENCY_MS', 1500)}ms 且流量 <"
            f"{getattr(config, 'FILLER_MAX_BYTES', 1048576) // 1024}KB」的节点退回第二资产"
            f"（这类节点在客户端一次性测全部时会超时；延迟低的小节点不受影响）")

    # 6.69) 真实站点可用性闸门（任务#131，2026-11-06）：发布前置条件。
    # 背景见 config.USABILITY_ENABLED 注释——免流节点能过测速域名却上不了网。
    # 无证据的节点不判（不拿缺失当不合格），只在日志里计数。
    if (verified and getattr(config, "USABILITY_ENABLED", True)
            and not getattr(config, "TARGET_TEST_ENABLED", False)):
        _ux_ok, _ux_bad, _ux_unknown = [], [], 0
        for n in verified:
            codes = (results.get(n["probe_name"]) or {}).get("codes") or {}
            if not codes:
                _ux_unknown += 1
                _ux_ok.append(n)
                continue
            _ok, _why = usability_verdict(codes)
            if _ok:
                _ux_ok.append(n)
            else:
                n["_usability_fail"] = _why
                _ux_bad.append(n)
        if _ux_bad:
            verified = _ux_ok
            degraded = degraded + _ux_bad
            log(f"可用性闸门: {len(_ux_bad)} 个节点「测速能通但真实站点不通」"
                f"（google/youtube/github/chatgpt ≥2 未达成，免流白名单特征）→ 退回第二资产"
                + (f"；{_ux_unknown} 个无证据保留" if _ux_unknown else ""))

    # 6.69b) 集中度上限（任务#131）：同一 server 超过 MAX_NODES_PER_SERVER 的退回
    if verified and getattr(config, "LEGACY_STRICT_GATES", False):
        _dkept, _ddrop = apply_diversity_cap(
            verified, getattr(config, "MAX_NODES_PER_SERVER", 3))
        if _ddrop:
            verified = _dkept
            degraded = degraded + _ddrop
            _reg = counts_by(_ddrop, lambda n: region_of(n.get("name", "")))
            _fam = counts_by(_ddrop, lambda n: family_of(n.get("name", "")))
            _pk = counts_by(_ddrop, lambda n: provider_key(n.get("proxy") or {}) or "-")
            _net = counts_by(_ddrop,
                             lambda n: _c24_of(str((n.get("proxy") or {}).get("server") or "").lower()) or "-")
            log(f"集中度上限: {len(_ddrop)} 个节点退回第二资产"
                f"（server ≤{getattr(config, 'MAX_NODES_PER_SERVER', 3)} / "
                f"地区 ≤{getattr(config, 'MAX_NODES_PER_REGION', 6)} / "
                f"家族 ≤{getattr(config, 'MAX_NODES_PER_FAMILY', 4)} / "
                f"供应商 ≤{getattr(config, 'MAX_NODES_PER_PROVIDER', 4)} / "
                f"/24 ≤{getattr(config, 'MAX_NODES_PER_C24_FINAL', 4)}）；"
                f"被压掉的地区 {dict(_reg)}，供应商指纹 {dict(list(_pk.items())[:4])}，"
                f"网段 {dict(list(_net.items())[:4])}")

    # 6.69c) AI 网页可用性标注（任务#131 续）：chatgpt.com 403 的节点加 ·无AI。
    # 不剔除——免费池里 AI 网页干净的本就稀少，全剔会让订阅归零；
    # 但必须让用户一眼分辨「能上网」与「能开 ChatGPT」，这是两件事。
    _ai_blocked = 0
    for n in verified:
        # 2026-11-24：库/上游带回的旧标注先清掉，按本轮实测重打（实证 37 个里 33 个
        # 带 ·无AI，本轮实际只判了 3 个——其余是 carryover 名字里残留的历史标记）
        _clean = str(n.get("name", "")).replace(config.AI_WEB_MARK, "")
        if _clean != n.get("name"):
            n["name"] = _clean
            if isinstance(n.get("proxy"), dict):
                n["proxy"] = dict(n["proxy"], name=_clean)
        ev = results.get(n["probe_name"]) or {}
        codes = ev.get("codes") or {}
        # 2026-11-24 修正：只有「真测过 AI」才打标。GOOGLE_ONLY_GATE 下 target_test
        # 根本不执行，ev 里没有 ai_ok 键，旧逻辑 `not ev.get("ai_ok")` 把 None 当
        # False，导致 108/108 全部被误标 ·无AI（报告 ai.probed=0 可证）。
        if "ai_ok" in ev:
            _blocked = not ev.get("ai_ok")
        elif codes.get("chatgpt") is not None:
            _blocked = codes.get("chatgpt") == 403
        else:
            _blocked = False   # 未测 ≠ 不可用，不打标
        if _blocked:
            n["_ai_web_blocked"] = True
            if not str(n.get("name", "")).endswith(config.AI_WEB_MARK):
                n["name"] = f"{n['name']}{config.AI_WEB_MARK}"
                if isinstance(n.get("proxy"), dict):
                    n["proxy"] = dict(n["proxy"], name=n["name"])
            _ai_blocked += 1
    if _ai_blocked:
        log(f"AI 网页标注: {_ai_blocked} 个节点 chatgpt.com 返回 403"
            f"（API 端点可达但网页被 Cloudflare 拦），名字加 {config.AI_WEB_MARK} 后缀")

    # 6.7) 用户本地实测硬否决（2026-10-29 任务#113）：用户家宽的实测结论是
    # 最终事实——本地连不上的节点，沙箱再快也不该进主资产。置于 AI 提级之后，
    # 防止「AI 可达」把用户已判死的节点复活。
    if config.USER_PROBE_DEAD_BLOCK:
        _udead = [n for n in verified
                  if user_verdict(n, learning) == "dead"]
        if _udead:
            verified = [n for n in verified if n not in _udead]
            degraded = degraded + _udead
            log(f"用户实测否决: {len(_udead)} 个节点在用户本地实测失败，"
                f"已移出主资产（降级第二资产，下轮复测）")

    # 6.8) 用户实测 alive 长效保活（任务#116，2026-11-04）：用户验证过能用的节点，
    # 本轮测速落入慢档（速度抖动）但延迟仍达标时保留主资产。理由：
    #   - 用户本地实测是地面真相，沙箱测速只反映「腾讯云上海这一跳」；
    #   - 延迟达标 = 链路还活着，速度波动不足以判定「不能用」；
    #   - 48h 一刀切过期会让一周前验证的节点全部失忆，订阅数量忽多忽少。
    # 防误保：延迟测不出（真死）不保活，仍走第二资产/下轮复测淘汰路径。
    if config.USER_PROBE_ALIVE_KEEP:
        _ukeep = select_alive_keeps(degraded, results, learning)
        if _ukeep:
            verified = sorted(verified + _ukeep,
                              key=lambda n: verified_rank(n, results, learning))
            degraded = [n for n in degraded if n not in _ukeep]
            log(f"用户实测保活: {len(_ukeep)} 个用户验证可用的节点测速落慢档"
                f"但延迟达标（≤{CN_MAX_PUBLISH_LATENCY_MS}ms），保留主资产")

    # 6.9) 用户验证常驻池（任务#119，2026-11-04）：把「用户本地实测 alive 且
    # 完整配置已存档」的节点无条件并入主资产。与 6.8 的区别：6.8 只救得回
    # 本轮 delay 初筛通过、后续落慢档的节点；而实证本轮 310 个候选里 294 个
    # 在 delay 初筛就被淘汰（沙箱路径与家宽不等价），6.8 对它们完全无感。
    # 池内节点不参与沙箱准入判定，也不冒充「本轮实测通过」——报告里单独标注
    # via=user_verified，用户可自行区分两类证据。dead 硬否决与 30 天退役仍在。
    # 只有「豁免组」直接并入；需复测的池节点已随测试集跑完，通过者此刻就在
    # verified 里（origin=user_pool，final=True），不再重复并入。
    pool_nodes = pool_exempt
    _req_pass = [n for n in pool_require
                 if results.get(n["probe_name"], {}).get("ok")]
    if pool_require:
        log(f"用户池复测结果: {len(_req_pass)}/{len(pool_require)} 通过"
            f"（未通过者不发布——它们此前是靠免测特权留在订阅里的）")
    pool_add: list[dict] = []
    if pool_nodes:
        have = {n["fp"] for n in verified} | {n["fp"] for n in degraded}
        pool_add = [n for n in pool_nodes if n["fp"] not in have]
        if pool_add:
            verified = sorted(verified + pool_add,
                              key=lambda n: verified_rank(n, results, learning))
            stale = sum(1 for n in pool_add if n["_user_stale"])
            dup = len(pool_nodes) - len(pool_add)
            log(f"用户验证常驻池: {len(pool_add)} 个本地实测 alive 节点并入主资产"
                f"（不依赖沙箱复测）"
                + (f"，其中 {stale} 个证据已超 "
                   f"{config.USER_POOL_STALE_S // 86400} 天建议复验" if stale else "")
                + (f"；另有 {dup} 个已在本轮发布/降级集内，去重未重复计入" if dup else ""))
        else:
            log(f"用户验证常驻池: {len(pool_nodes)} 个节点均已在本轮发布集内")
    else:
        log("用户验证常驻池: 无可用记录")

    # 6.69a) 硬闸门统一后置（2026-11-27）：端点去重 / 同机上限 / 高风险协议 /
    # skip-cert 安全闸门必须在**所有节点来源合并之后**执行——包括 6.8 的用户实测
    # 保活节点和 6.9 的用户常驻池。旧顺序在用户池并入之前就跑这些闸门，用户池
    # 里的 skip-cert 节点会绕过安全闸门直接发布（现网 user_pool=0 暂未触发，
    # 但这是结构性漏洞）。后置后，下面的 carryover 配额看到的是全部硬闸门之后
    # 的真正存活集。
    if getattr(config, "DEDUP_ENDPOINT", False):
        _seen, _dup = set(), []
        for n in list(verified):
            _p = n.get("proxy") or {}
            _k = (str(_p.get("server", "")).lower(), str(_p.get("port", "")))
            if _k in _seen:
                _dup.append(n)
            else:
                _seen.add(_k)
        if _dup:
            verified = [n for n in verified if n not in _dup]
            log(f"端点去重: {len(_dup)} 个同 server:port 的换名副本移除")
    _cap_srv = int(getattr(config, "PUBLISH_PER_SERVER", 2))
    if _cap_srv:
        _cnt, _over = {}, []
        for n in verified:
            _sv = str((n.get("proxy") or {}).get("server", "")).lower()
            _cnt[_sv] = _cnt.get(_sv, 0) + 1
            if _cnt[_sv] > _cap_srv:
                _over.append(n)
        if _over:
            verified = [n for n in verified if n not in _over]
            degraded = degraded + _over
            log(f"同机上限: {len(_over)} 个节点超出每台 ≤{_cap_srv}，退第二资产")
    if getattr(config, "RISKY_REQUIRE_CARRYOVER", False):
        def _risky(n):
            p = n.get("proxy") or {}
            return (str(p.get("client-fingerprint", "")).lower() == "unsafe"
                    or (p.get("type") == "vless" and p.get("network") == "xhttp"))
        _rk = [n for n in verified if _risky(n) and n.get("origin") != "carryover"]
        if _rk:
            verified = [n for n in verified if n not in _rk]
            degraded = degraded + _rk
            log(f"高风险协议: {len(_rk)} 个 unsafe 指纹 / vless-xhttp 新节点首轮不进主资产（需跨轮复测）")
    # 6.69b) 安全闸门（2026-11-24）：跳过证书校验的节点不进主资产
    if getattr(config, "DROP_INSECURE_NODES", False):
        def _insec(n):
            v = (n.get("proxy") or {}).get("skip-cert-verify")
            return v is True or str(v).lower() in ("true", "1", "yes")
        _ins = [n for n in verified if _insec(n)]
        if _ins:
            verified = [n for n in verified if not _insec(n)]
            degraded = degraded + _ins
            log(f"安全闸门: {len(_ins)} 个 skip-cert-verify 节点移出主资产（可被中间人截获）")
    log("生效闸门: " + " / ".join(f"{k}={getattr(config, k, None)}" for k in (
        "GOOGLE_ONLY_GATE", "TARGET_TEST_ENABLED", "SERIAL_LATENCY_RECHECK",
        "CLIENT_GRADE_ENABLED", "DROP_INSECURE_NODES", "NODE_LIBRARY_PER_SERVER",
        "TARGET_GATE_HARD", "LEGACY_STRICT_GATES", "PUBLISH_PER_SERVER",
        "PHYSICAL_CAP_ENABLED")))

    # 6.69d) 策略屏蔽（用户 2026-11-20；2026-11-30 叠加物理指纹）
    # 与 Google-only 判据正交：判据回答「能不能连 Google」，屏蔽回答「从哪来」。
    # 实测最近两轮所有 final 的意大利端点都来自同一家机场（provider_key=
    # 459e1353bc6e6063）；该机房还会把端点改名成数字/德国/荷兰，靠 region_of
    # 识别不了。因此这里同时按「名字地区 + 凭据指纹（+可选 /24）」过滤；
    # load_carryover / load_slow_carryover / load_node_library 同一口径，
    # 防止下一轮靠滚动携带或回炉复测把屏蔽节点带回来。
    _blocked = [n for n in verified if node_block_reason_of(n)]
    if _blocked:
        _blocked_set = set(map(id, _blocked))
        verified = [n for n in verified if id(n) not in _blocked_set]
        degraded = degraded + _blocked
        _why = counts_by(_blocked, node_block_reason_of)
        log(f"策略屏蔽: {len(_blocked)} 个节点被移除（{dict(_why)}）"
            f" → 退回第二资产，不删除")

    # 6.69d2) 物理指纹上限（2026-11-30）：与 LEGACY_STRICT_GATES 解耦，默认常开。
    # 必须在 region/skip-cert 等硬门之后（否则被筛掉的节点会白占配额），
    # 且必须在 carryover 配额之前（配额应看到真实存活集）。
    # user_pool 豁免（2026-11-30 复核）：用户自备节点是地面真相，数量本来就
    # 少，不该被供应商上限剪掉，也不该消耗上限名额——先摘出来，上限只在
    # 其余（CI/池/库来源）节点上计算，再把豁免者接回。
    if verified and getattr(config, "PHYSICAL_CAP_ENABLED", False):
        _exempt = [n for n in verified if n.get("origin") == "user_pool"]
        _capped_in = [n for n in verified if n.get("origin") != "user_pool"]
        _pkept, _pkdrop = apply_physical_cap(_capped_in)
        if _exempt:
            _pkept = _pkept + _exempt
        if _pkdrop:
            verified = _pkept
            degraded = degraded + _pkdrop
            _pk = counts_by(_pkdrop,
                            lambda n: provider_key(n.get("proxy") or {}) or "-")
            _pnet = counts_by(
                _pkdrop,
                lambda n: _c24_of(str((n.get("proxy") or {}).get("server") or "")
                                  .lower()) or "-")
            log(f"物理指纹上限: {len(_pkdrop)} 个节点退回第二资产"
                f"（供应商 ≤{getattr(config, 'MAX_NODES_PER_PROVIDER', 4)} / "
                f"/24 ≤{getattr(config, 'MAX_NODES_PER_C24_FINAL', 4)}）；"
                f"供应商 {dict(list(_pk.items())[:4])}，网段 {dict(list(_pnet.items())[:4])}")

    # 6.69f) 库节点配额（必须在**所有硬性排除之后**执行）
    #
    # 2026-11-27 修复：旧顺序是「配额 → skip-cert → 意大利」，于是配额先把
    # 排名最高的 carryover 留下、把中段的干净历史节点挤进第二资产；随后
    # skip-cert / 意大利又把留下的高排名节点删掉。结果本轮 43 个 carryover
    # → 配额留 20 → 证书删 11 → 意大利删 9，最终只发布 1 个 carryover；
    # 而 14 个「非意大利、不跳证书、历史通过 2–20 次」的节点早已被配额丢掉。
    # 这是纯顺序问题，不放松任何安全/多样性政策。改动后配额看到的是硬闸门
    # 之后的存活集，只会为真正能发布的节点保留名额。
    _co = [n for n in verified if n.get("origin") == "carryover"]
    _cap = max(int(getattr(config, "CARRYOVER_CAP_MIN", 20)), len(verified) - len(_co))
    if len(_co) > _cap:
        _ex = _co[_cap:]
        verified = [n for n in verified if n not in _ex]
        degraded = degraded + _ex
        log(f"库节点配额: carryover {len(_co)} 超上限 {_cap}，{len(_ex)} 个退第二资产")

    # 6.69e) 客户端同款终验（2026-11-21）：用户两次反馈「手机端大量超时」。
    # 初筛 16 路并发 + delay_test 5s→8s 重试，会把「8 秒内碰巧返回一次」算作连通；
    # 手机 FlClash url-test 是低并发、短超时，两者不同构。此处对发布候选再做一层
    # 同构验证：低并发 4、每轮 5s、多轮全通过、中位延迟 ≤ 2500ms 才发。
    # **不新增判据维度**——端点仍是推特主判据，只把「能连一次」升级为「稳定不卡」。
    if verified and getattr(config, "CLIENT_GRADE_ENABLED", False):
        _cg_kept, _cg_verd = client_grade_verify(verified, workdir)
        if len(_cg_kept) < len(verified):
            _cg_keep_fps = {n["fp"] for n in _cg_kept}
            _cg_drop = [n for n in verified if n["fp"] not in _cg_keep_fps]
            degraded = degraded + _cg_drop
            verified = _cg_kept
        for n in verified:
            _v = _cg_verd.get(n["fp"]) or {}
            if _v.get("median_ms"):
                _r = results.setdefault(n["probe_name"], {})
                _r["client_grade_ms"] = _v["median_ms"]
                _r["client_grade_passed"] = _v.get("passed")
                _r["client_grade_rounds"] = len(_v.get("rounds") or [])

    # 发布集最终构成（必须在客户端终验之后统计）：旧代码在地区屏蔽/配额之前
    # 统计 by_origin，日志因此出现过「验证集 12 个（pending 13 / carryover 10）」
    # 的自相矛盾输出（2026-11-27 实测）。
    by_origin = {o: sum(1 for n in verified if n["origin"] == o)
                 for o in ("pending", "rescue", "carryover", "user_pool")}

    # 分源仅统计带 src 的节点（carryover 等无源节点不归任何源，避免产生 "?" 伪源
    # 污染源级评分）；分协议仍覆盖全部节点。
    # 分源行带 AI 证据三口径（任务#92）：ai_tested/ai_reachable/ai_api，
    # 供 CI 侧计算分源 AI 效率（有效性反哺，见 _agg_source_ai）。
    src_nodes = [n for n in nodes if n.get("src")]
    src_verified = [n for n in verified if n.get("src")]
    by_source = _agg_source_ai(src_nodes, src_verified, results)
    # 分协议带置信区间（P2-a）：小样本协议（anytls/hysteria 等）的通过率必须配
    # 95% Wilson 区间与 sample_ok 标记，避免"看单轮数字就加权"（2026-10-15 教训）。
    by_protocol = _agg_two(nodes, verified,
                           key_fn=lambda n: str(n["proxy"].get("type", "?")),
                           with_ci=True)
    # AI 可达性统计（2026-10-20）：仅覆盖有 ai 数据的通过节点（探测受预算
    # 约束可能跳过尾部）；ai_reachable/ai_api 判据见 classify_ai。
    ai_probed = [n for n in passed if "ai" in results.get(n["probe_name"], {})]
    ai_reach = [n for n in ai_probed
                if results[n["probe_name"]]["ai"].get("ai_reachable")]
    ai_api_ok = [n for n in ai_probed
                 if results[n["probe_name"]]["ai"].get("ai_api")]
    ai_by_domain = {
        label: sum(1 for n in ai_probed
                   if (results[n["probe_name"]]["ai"].get("codes") or {}).get(label))
        for label in AI_TARGETS
    }
    log(f"验证集: {len(verified)} 个（pending {by_origin['pending']} / "
        f"rescue {by_origin['rescue']} / carryover {by_origin['carryover']} / "
        f"用户池 {by_origin['user_pool']}"
        f"（本轮复测通过 {len(_req_pass)} + 豁免直发 {len(pool_add)}））")
    # 质量熔断（任务#140）：实测同一套代码在 1 小时内产出 12 个 → 6 个，
    # 差别只在延迟降级从 5 个涨到 12 个（中午线路变差）。差轮覆盖好轮，
    # 用户侧就是「刚刷到 12 个能用的，下一轮变 6 个」。
    # 判据用绝对下限：本轮 < QUALITY_FLOOR_NODES 且上一轮更多 → 保留上一轮。
    # 不用比例：上一轮可能是「数量多但质量差」的旧版本，按比例会挡住改进。
    try:
        _prev_path = os.path.join(workdir, "main_clash.yaml")
        _prev_n = len(load_carryover(_prev_path)) if os.path.exists(_prev_path) else 0
    except Exception:
        _prev_n = 0
    _floor = int(getattr(config, "QUALITY_FLOOR_NODES", 8))
    if (getattr(config, "LEGACY_STRICT_GATES", False)
            and verified and _prev_n > len(verified) and len(verified) < _floor):
        log(f"质量熔断: 本轮验证集 {len(verified)} 个 < 下限 {_floor}，"
            f"而上一轮有 {_prev_n} 个；保留上一轮资产，本轮不覆盖")
        return 0
    if getattr(config, "GOOGLE_ONLY_GATE", True) and verified:
        log(f"主判据直通: 本轮 {len(verified)} 个连通节点，跳过质量熔断"
            f"（设计判据：能连 {GENERATE_204} 即发布）")

    if ai_probed:
        log(f"AI 可达性: 探测 {len(ai_probed)} 个，任一可达 {len(ai_reach)}，"
            f"API 层可用 {len(ai_api_ok)}（分域名: "
            + ", ".join(f"{k}={v}" for k, v in ai_by_domain.items()) + "）")

    report = {
        "round_id": round_id,
        "tested_round": resolve_tested_round(doc_round if fresh else None,
                                             last_round),
        "generated_at": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "vantage": VANTAGE_LABEL,
        "exit_ip": _sandbox_ip(),
        # 语义说明（口径修正，2026-10-15）：us_ok 与 cn.ok 是**两次不同测量**，
        # 不可当同一维度的重复观测。二者的探测目标/超时/判定标准均不同：
        #   us_ok  —— CI 美西 Runner 侧 mihomo 完整 HTTPS 拨测，回答「对美西出口
        #             是否可达」；False 不代表节点已死（可能是该方向被墙/QoS）。
        #   cn.ok  —— 本沙箱（中国）侧 mihomo 延迟测试，回答「国内路径是否可用」。
        # 报告观测到的差异（如 us_ok=False 且 cn.ok=True）是**正常现象**，
        # 反映的是路径差异而非数据矛盾。下游判读务必分开使用。
        "dimensions": {
            "us_ok": "美西拨测可达性（CI Runner，完整 HTTPS；False≠节点死亡）",
            "cn_ok": "中国实测可用性（本沙箱，延迟测试）",
            "ai": "AI 服务可达性（本沙箱经节点探测 chatgpt/claude/gemini/"
                  "copilot/openai_api；证据+排序信号，不构成闸门）",
            "user_pool": "用户本地实测 alive 且配置已存档的节点；沙箱与家宽"
                         "路径不等价，故不参与沙箱准入判定，单独标注不改 final 语义",
            "note": "两维度探测目标/判定标准不同，不可互相替代或合并统计；"
                    "counts.passed 为发布集总数（含用户实测保活），"
                    "counts.sandbox_passed 才是本轮沙箱实测通过数",
        },
        "counts": {
            "tested": len(nodes),
            "passed": len(verified),
            # 任务#119：发布集含两类证据，分开计数，避免把「用户实测保活」
            # 误读成「本轮沙箱新测通过」（nodes[].final 只标后者）。
            "sandbox_passed": len(passed),
            "published_sandbox": len(verified) - len(pool_add),
            # 任务#122：池节点拆两口径——本轮实测通过 vs 免测直发。
            # 旧字段 user_pool_kept 保留（CI/dashboard 在读），但语义收窄为
            # 「免测直发数」，另加 retested 供核对「多少是真验过的」。
            "user_pool_kept": len(pool_add),
            "user_pool_retested": len(_req_pass),
            # 慢档统计（任务#97）：快档不足但有真实流量的节点数，仅留痕
            "degraded": len(degraded) + len(ai_slow),
            # AI 慢档提级数（6.6）：已并入主资产
            "ai_slow_promoted": len(ai_slow),
            "by_origin": {"pending": n_pend, "rescue": n_resc,
                          "carryover": n_carry},
            "passed_by_origin": by_origin,
            "by_source": by_source,
            "by_protocol": by_protocol,
            "ai": {
                "probed": len(ai_probed),
                "reachable": len(ai_reach),
                "api_ok": len(ai_api_ok),
                "by_domain": ai_by_domain,
            },
        },
        "nodes": [{
            "fp": n["fp"], "name": n["name"], "origin": n["origin"],
            "final": n["final"], "us_ok": n["us_ok"], "src": n.get("src"),
            "cn": results.get(n["probe_name"], {}),
            "ai": results.get(n["probe_name"], {}).get("ai"),
        } for n in nodes],
        # 任务#119：发布集逐节点列出证据来源，用户可直接核对「哪些是本地
        # 实测验证过的、哪些是沙箱本轮新测的」，不再混在一个数字里。
        "published_nodes": [{
            "name": n["name"],
            "fp": n["fp"],
            "type": n["proxy"].get("type"),
            # 任务#122：池节点分两种证据强度——「本轮刚复测通过」与「7 天前
            # 的用户旧证据免测直发」。旧实现两者都写 user_verified + 旧年龄，
            # 用户核对时无法区分「验过的」和「靠特权留下的」。
            "via": ("usable_slow" if n.get("_usable_tier")
                    else "user_pool_retested"
                    if (n.get("_user_verified") and n.get("final"))
                    else "user_verified" if n.get("_user_verified")
                    else "sandbox_pass"),
            "evidence_age_d": (0.0 if (n.get("_user_verified") and n.get("final"))
                               else round((time.time() - n["_user_ts"]) / 86400, 1)
                               if n.get("_user_ts") else None),
        } for n in verified],
        "user_pool": {
            "total": len(pool_nodes),
            "kept": len(pool_add),
            "stale": sum(1 for n in pool_add if n["_user_stale"]),
            "unrecoverable": _pool_unrecoverable(workdir),
        },
        "published": False,
        # 策略 canary（2026-11-30）：BLOCK_* 在「进测试集之前」的候选面上的
        # 命中数。凭据轮换会让 provider 规则静默失效，这里就是失效的取证点
        # ——连续多轮全 0 时 config.py 的屏蔽规则需要重新评估。
        "policy_stats": {},
    }
    # 继承主资产归属信号（2026-10-17 修复）：从 release 现有 report 读取最近
    # 一次有效发布的时间/通过数。本轮通过数不足时，只要该信号仍新鲜，就保留
    # "实测集在场"信号，避免 CI 误判为"沙箱未产出"而兜底覆盖实测集。
    prev_report = _load_release_report(tag, workdir)
    mp_at = prev_report.get("main_asset_published_at") if prev_report else None
    mp_passed = int((prev_report or {}).get("main_asset_passed", 0) or 0)
    report["main_asset_published_at"] = mp_at
    report["main_asset_passed"] = mp_passed
    # 策略 canary 落报告（2026-11-30）：候选集命中数在 3.35 步已算好；
    # 这里再补一份「本轮最终集合」的命中数（应为 0——发布侧兜底已挡掉），
    # 两份都写，凭据轮换时能立刻看出「候选命中归零 vs 最终命中>0」的差异方向。
    report["policy_stats"] = {
        "candidates": dict(ROUND_META.get("policy_stats") or {}),
        "final": policy_canary_stats(verified),
    }
    if report["policy_stats"]["final"]:
        log(f"警告: 策略屏蔽在最终集合仍有命中 {report['policy_stats']['final']}"
            f"（发布侧兜底漏网？检查 node_block_reason_of 调用点）")
    report_path = os.path.join(workdir, config.VERIFICATION_REPORT_FILE)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)

    # 7) 熔断：空集才不碰主资产（保留上轮验证集/CI 兜底）。
    # 任务#116：原用 VERIFICATION_MIN_PASSED(8) 作闸门，逼着系统靠 AI 提级
    # 凑数（实证 4 个 2646~3030ms 废节点因此进主资产）；改为 ≥1 即发布——
    # 宁发 1 个真能用，不发 12 个凑数，也不保留上一轮的坏节点。
    if len(verified) < config.PUBLISH_MIN_PASSED:
        # 关键修复（2026-10-17）：本轮通过数不足 ≠ "沙箱从未有效产出"。
        # 若 release 上最近有效发布（main_asset_passed≥15）仍新鲜，则保留
        # published=True 信号，CI 据此不兜底，实测集不被候选集覆盖。
        report["published"] = bool(
            prev_report and prev_report.get("published")
            and mp_at and mp_passed >= config.PUBLISH_MIN_PASSED
            and _within_window(mp_at, config.VERIFICATION_MAX_AGE_S))
        log(f"熔断: 通过数 {len(verified)} < 下限 {config.VERIFICATION_MIN_PASSED}，"
            f"不发布主资产（保留上一轮验证集）；继承主资产信号 published="
            f"{report['published']}")
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
        if not args.dry_run:
            _upload_report(tag, report_path)
        return 0

    # 8) 发布验证集到主资产（p_* 随机名，订阅永久地址不变）
    paths = write_verified_outputs(verified, workdir, results)
    asset_by_fmt = {}
    asset_prefix = ""
    for a in assets:
        m = ASSET_RE.match(a.get("name", ""))
        if m:
            asset_by_fmt[ASSET_FORMAT[m.group(1)]] = a["name"]
            # 前缀是 `p_<hex>`，不是 ASSET_RE 的分组（分组是格式代码 c/p/s/v）。
            # 取错分组会把慢档资产命名成 `c_d.yaml`——2026-11-19 实测发生过，
            # 于是订阅里多出一个无意义的垃圾资产。
            _pm = re.match(r"^(p_[0-9a-f]+)_", a.get("name", ""))
            if _pm:
                asset_prefix = asset_prefix or _pm.group(1)
    # 缺的格式按前缀补齐（任务#135）：这是「主资产消失后能自愈」的关键。
    asset_prefix = asset_prefix or ASSET_PREFIX_FALLBACK
    for _fmt, (_code, _ext) in FMT_ASSET.items():
        if _fmt not in asset_by_fmt:
            asset_by_fmt[_fmt] = f"{asset_prefix}_{_code}.{_ext}"
            log(f"提示: {_fmt} 资产在现网缺失，将按确定性名字 "
                f"{asset_by_fmt[_fmt]} 补传")
    log("验证集输出: " + ", ".join(f"{k}={os.path.basename(v)}"
                                    for k, v in paths.items()))
    if args.dry_run:
        log("dry-run: 跳过发布。产物在 " + workdir)
        return 0
    uploaded = []
    for fmt, path in paths.items():
        target = asset_by_fmt.get(fmt)
        if not target:
            log(f"警告: 未找到 {fmt} 对应的主资产名，跳过")
            continue
        # gh release upload 的资产名只能取文件基名（'#' 后缀是显示标签而非
        # 改名），故先复制成目标资产名再传，保证永久订阅地址内容被原地刷新。
        staged = os.path.join(workdir, target)
        if os.path.abspath(path) != os.path.abspath(staged):
            shutil.copyfile(path, staged)
        ok, err = upload_asset_with_retry(tag, staged)
        if ok:
            uploaded.append(target)
        else:
            log(f"警告: 上传 {target} 失败（已重试）: {err}")
    # 8.5) 第二资产（2026-10-24 任务#97）：慢档节点（能连但慢）单独发布，
    # 不稀释主资产——主资产口径不变（全部快档通过），慢档按延迟排序上限
    # 50 个，供用户「主资产连不上时备选」。资产名沿用主资产随机前缀 _d.yaml。
    if degraded:
        deg_sorted = sorted(
            degraded,
            key=lambda n: (results.get(n["probe_name"], {}).get("latency_ms")
                           if results.get(n["probe_name"], {}).get("latency_ms")
                           is not None else 99999))[:50]
        deg_cfg = build_verified_config(deg_sorted, results)
        deg_path = os.path.join(
            workdir, VERIFIED_FILE["clash"].replace(
                "verified_clash", "verified_degraded_clash"))
        with open(deg_path, "w", encoding="utf-8") as f:
            yaml.dump(deg_cfg, f, allow_unicode=True, sort_keys=False)
        deg_name = f"{asset_prefix}_d.yaml"
        staged = os.path.join(workdir, deg_name)
        if os.path.abspath(deg_path) != os.path.abspath(staged):
            shutil.copyfile(deg_path, staged)
        ok, err = upload_asset_with_retry(tag, staged)
        if ok:
            log(f"第二资产已发布: {deg_name}（慢档 {len(deg_sorted)} 个）")
            report["degraded_asset"] = deg_name
            report["degraded_count"] = len(deg_sorted)
        else:
            log(f"警告: 第二资产上传失败（已重试）: {err}")
    # 2026-11-30：这里只记录「上传动作」的结果，**不写成功时间戳**。
    # 旧代码在自校验之前就无条件写 main_asset_published_at=本轮起点，
    # 发布失败（主资产缺失/为空）时 round_guard 也会把该轮当成功：清空
    # fail_streak，并按资产新鲜跳过最多 4h（夜间 +8h）——订阅就停在旧内容
    # 甚至 404 上。成功字段统一由下方自校验之后的 finalize 写入。
    report["published"] = False
    report["main_assets"] = list(uploaded)
    # 任务#116：记录上传失败的格式，便于排查「各格式内容不一致」
    # （实证 clash 502 后停留在上一轮 12 个旧节点，其余格式已是新的 2 个）。
    _want = [asset_by_fmt[f] for f in paths if asset_by_fmt.get(f)]
    report["main_assets_missing"] = [a for a in _want if a not in uploaded]
    # 节点库存档（任务#117）：把本轮通过 + 慢档的完整配置写进库，供后续轮次
    # 跨源复测。没有这层，节点滑出最近两轮资产后配置即永久丢失（实测 781 个
    # 历史通过节点全部失联），订阅数量只能随源波动。
    try:
        # 全量留痕（任务#130）：把本轮测过的**所有**节点（含失败/被闸门剔除的）
        # 一并写库，只记 last_seen/fails、不增 passes——否则一轮没通过就永久失联。
        _tested = [(n, bool((results.get(n["probe_name"]) or {}).get("ok")))
                   for n in nodes]
        _lib_n = save_node_library(verified + degraded, workdir,
                                   stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                   tested=_tested)
        log(f"节点库存档: 本轮 {_lib_n} 个节点（通过 {len(verified)} + "
            f"慢档 {len(degraded)}）")
        # 任务#119：回传 release，避免沙箱重启后失忆；同时把用户验证池一并
        # 持久化，保证换沙箱也能读回地面真相。
        if config.NODE_LIBRARY_PERSIST and not args.dry_run:
            _pushed = []
            for _f in (_lib_path(workdir),
                       os.path.join(REPO_ROOT, config.USER_POOL_FILE)):
                if os.path.exists(_f):
                    ok, err = upload_asset_with_retry(tag, _f)
                    if ok:
                        _pushed.append(os.path.basename(_f))
                    else:
                        log(f"警告: 持久化 {os.path.basename(_f)} 失败: {err}")
            if _pushed:
                log(f"持久化到 release: {', '.join(_pushed)}")
    except Exception as e:
        log(f"警告: 节点库存档失败（不影响发布）: {e}")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    _upload_report(tag, report_path)
    # 轮转：保留本轮消费的待测文档一个世代（pending_probe.prev.json）
    if fresh and os.path.exists(pend_path):
        prev_path = os.path.join(workdir, "pending_probe.prev.json")
        shutil.copyfile(pend_path, prev_path)
        _ok, _err = gh_compat.upload_asset(
            tag, prev_path, name="pending_probe.prev.json")
        if not _ok:
            log(f"警告: 上传 pending_probe.prev.json 失败: {_err}")
    # 学习回写（任务#117）：沙箱每轮实测结果**立即**折回进化数据，不再只依赖
    # CI 的 daily-update。实证：source_scores.json 里 26 个源的 cn_last 中有
    # 16 个停在 10-19~10-28（超 CN_DECISION_MAX_AGE_S=48h），cn_fetch_tilt 全部
    # 返回 None → 配额倾斜失效 → 零产源（311 测 0 通过）继续占据 76% 测试预算。
    # 沙箱一天跑 6 轮、CI 一天只跑 1~2 次，学习速率被 CI 频率卡死。
    try:
        import evolution
        _ev = evolution.run_evolution(report, REPO_ROOT, _official_url_map())
        log(f"学习回写: cn_history={_ev['cn_history_nodes']} 节点 / "
            f"源评分带cn={_ev['source_scores_with_cn']} / "
            f"带ai={_ev['source_scores_with_ai']} 源")
    except Exception as e:  # 学习回写失败绝不能影响已完成的发布
        log(f"警告: 学习回写失败（不影响本轮发布）: {type(e).__name__}: {e}")
    # 逐源产出率回写（任务#140）：下一轮点名取样的权重来源。口径只有本机
    # 实测（tested/passed），不掺 CI 视角——CI 能连通不等于这里能用。
    try:
        _ysrc = (report.get("counts") or {}).get("by_source") or {}
        _y = note_source_yield(workdir, _ysrc)
        append_source_ledger(workdir, _ysrc, str(report.get("round_id") or ""))
        _rc = source_retire_candidates(workdir)
        if _rc:
            log("源淘汰候选（仅报告，待人工确认）: " + ", ".join(
                f"{d['src']}({d['rounds']}轮/{d['tested']}测/0过)" for d in _rc))
        _good = [k for k, v in _y.items()
                 if (v.get("passed") or 0) > 0 and (v.get("tested") or 0) >= 10]
        if _good:
            _top = sorted(_good, key=lambda k: -(float(_y[k]["passed"]) /
                                                 max(1.0, float(_y[k]["tested"]))))[:5]
            log("源产出率（本机口径）Top: " + ", ".join(
                f"{k} {float(_y[k]['passed'])/max(1.0,float(_y[k]['tested'])):.0%}"
                f"({int(_y[k]['passed'])}/{int(_y[k]['tested'])})" for k in _top))
    except Exception as e:  # 统计回写失败不影响发布
        log(f"警告: 源产出率回写失败: {type(e).__name__}: {e}")

    # 任务#119：旧日志「主资产 4 个」实际是 4 个格式文件，被反复误读成
    # 「只有 4 个节点」，直接触发「怎么越来越少」的误判。口径写全。
    # 注意用「发布集内沙箱来源数」而非 len(passed)：后者是本轮拨测通过数，
    # 其中若干已因高延迟/稳定性降级到第二资产，与保活数相加会超过发布集
    # 总数（本轮实证 6+6≠11），又是一个假数字。
    # 8.8) 发布后自校验与自愈（任务#135）
    # 事故：2026-11-19 客户端刷新订阅报「无内容」——线上主资产 p_*_c.yaml
    # 整个消失（只剩 _d/_p/_s/_v）。根因是覆盖上传「先删旧、再传新」，
    # 一次 POST 失败就把线上文件打空，而轮次仍按「已刷新 3/4」报成功。
    # 这里做最后一公里校验：四个格式 + 报告都必须在线且非空，缺了就补传；
    # 主 clash 资产仍缺失则判本轮失败（让守护按失败重试，而不是静默 404）。
    _expect: dict[str, str] = {}
    for _fmt, _target in asset_by_fmt.items():
        if _fmt in paths:
            _expect[_target] = paths[_fmt]
    _expect[config.VERIFICATION_REPORT_FILE] = os.path.join(
        workdir, config.VERIFICATION_REPORT_FILE)
    _main_target = asset_by_fmt.get("clash")
    _missing: list[str] = []
    for _attempt in range(1, 4):
        _srv = {a.get("name"): int(a.get("size") or 0)
                for a in (gh_compat.release_assets(tag) or [])}
        _missing = [n for n in _expect if _srv.get(n, 0) <= 0]
        if not _missing:
            break
        log(f"发布自校验: 第 {_attempt} 次发现 {len(_missing)} 个资产缺失/为空"
            f"（{', '.join(_missing)}），补传…")
        for _name in _missing:
            _src = _expect[_name]
            if not os.path.exists(_src):
                log(f"警告: 本地无 {os.path.basename(_src)}，无法补传 {_name}")
                continue
            _staged = os.path.join(workdir, _name)
            if os.path.abspath(_src) != os.path.abspath(_staged):
                shutil.copyfile(_src, _staged)
            _ok, _err = upload_asset_with_retry(tag, _staged, attempts=2)
            if not _ok:
                log(f"警告: 补传 {_name} 失败: {_err}")
        time.sleep(3 * _attempt)
    if _missing:
        log(f"严重: 发布自校验未通过，仍缺 {', '.join(_missing)}"
            f"——客户端会拿不到订阅" +
            ("（主资产缺失，本轮判失败以便重试）" if _main_target in _missing else ""))

    # 2026-11-30：自校验定成败，成功字段最后写。只有主 clash 在线且非空
    # 才算本轮成功；成功时间用「校验通过时刻」而不是轮次起点（stamp）。
    # 失败时保留继承的 mp_at/passed——round_guard 以该字段是否变化判刷新，
    # 失败绝不能推进它（否则退避与「资产新鲜」判断同时失效）。
    _pub_ok = bool(_main_target) and _main_target not in _missing
    report["publish_ok"] = _pub_ok
    report["published"] = _pub_ok
    report["main_assets"] = [n for n in _expect
                             if n != config.VERIFICATION_REPORT_FILE
                             and n not in _missing]
    report["main_assets_missing"] = [n for n in _expect
                                     if n != config.VERIFICATION_REPORT_FILE
                                     and n in _missing]
    if _pub_ok:
        report["main_asset_published_at"] = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        report["main_asset_passed"] = len(verified)
    else:
        report["main_asset_published_at"] = mp_at
        report["main_asset_passed"] = mp_passed
    try:
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
        _upload_report(tag, report_path)
    except Exception as e:  # noqa: BLE001 - 报告失败不能掩盖发布判定
        log(f"警告: 最终报告写入/上传失败: {type(e).__name__}: {e}")

    # 断点续跑检查点清理（任务#120）：本轮已走完发布流程，检查点使命结束。
    # 必须清掉——否则下一轮若测试集签名恰好相同（如纯 carryover 轮），
    # 就会复用上一轮的判定结论，而项目口径是「活性由实时拨测决定」。
    if ckpt is not None:
        ckpt.clear()
    _pub_sandbox = len(verified) - len(pool_add)
    if not _pub_ok:
        if _main_target is None:
            log("发布失败: 未解析出主 clash 资产名，本轮判失败以便守护重试")
        else:
            log(f"发布失败: 主资产 {_main_target} 未在线"
                f"（缺 {', '.join(_missing) or '未知'}），本轮判失败以便守护重试")
        return 5
    log(f"发布完成: {len(verified)} 个节点（发布集内沙箱来源 {_pub_sandbox} + "
        f"用户实测保活 {len(pool_add)}；本轮沙箱拨测通过 {len(passed)}），"
        f"已刷新 {len(uploaded)}/{len(paths)} 个格式资产 + "
        f"{config.VERIFICATION_REPORT_FILE}（round {round_id}）")
    return 0


def _sandbox_ip() -> str:
    for url in ("https://cip.cc", "https://myip.ipip.net"):
        try:
            with _DIRECT_OPENER.open(urllib.request.Request(
                    url, headers={"User-Agent": "curl/8"}), timeout=8) as r:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})",
                              r.read().decode("utf-8", "replace"))
                if m:
                    return m.group(1)
        except Exception:
            continue
    return ""


def _load_release_report(tag: str, workdir: str) -> dict:
    """下载 release 上现有 verification_report（用于继承主资产归属信号）。"""
    path = os.path.join(workdir, "prev_verification_report.json")
    if gh_download(tag, config.VERIFICATION_REPORT_FILE, path):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def _within_window(ts: str | None, max_age_s: int) -> bool:
    """时间戳是否落在 [0, max_age_s) 窗口内（用于主资产归属信号新鲜度）。"""
    if not ts:
        return False
    try:
        gen = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if gen.tzinfo is None:
            gen = gen.replace(tzinfo=datetime.timezone.utc)
        age = (datetime.datetime.now(datetime.timezone.utc) - gen).total_seconds()
        return 0 <= age < max_age_s
    except Exception:
        return False


if __name__ == "__main__":
    sys.exit(main())
