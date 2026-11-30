#!/usr/bin/env python3
"""proxysub 配置层：全部可调常量、正则与运行旋钮（P1-2 从 common.py 迁出）。

设计约定：
  - 本模块**只放配置**——常量、预编译正则、env 读取开关。不放业务函数，
    不 import common / score / probe / output（保持为架构最底层叶子）；
  - 每个常量附近保留其「为什么是这个值」的理由注释（免费源生态多变，
    调参必须知道当初的约束条件）；
  - 运行期覆盖一律走 env（如 PROXYSUB_DISABLE_PROBE / PROXYSUB_DISCOVERY），
    不在此处读配置文件——配置即代码，变更经 git review。

消费方按需 import：`from config import REGION_QUOTAS, MIN_FINAL, ...`。
"""

from __future__ import annotations

import os
import re

# ====================== 订阅源 ======================
# 订阅源已移到 sources.json（正式源）和 candidate_sources.json（候选/试用源），
# 由 sources_manager.py 负责自动发现、试用、晋升与淘汰。

EXCLUDE_KEYWORDS = r"(官网|流量|到期|过期|剩余|测试|无效|假|防失联|127\.0\.0|IPv6|试用|公告|电报|TG|频道)"

REGION_RULES = {
    # Order matters: first match wins. Asia first (China client path).
    # 短代码（HK/JP/SG/TW/KR/US/UK 等）强制加 \b 单词边界，防止子串误判
    # （如 Russia 包含 us、AUS 包含 US、UKRAINE 包含 UK 被错归为美国/英国）。
    "🇭🇰 香港": r"(香港|\bHK\b|Hong\s?Kong)",
    "🇯🇵 日本": r"(日本|\bJP\b|Japan|东京|大阪|Tokyo|Osaka)",
    "🇸🇬 新加坡": r"(新加坡|\bSG\b|Singapore|狮城)",
    "🇹🇼 台湾": r"(台湾|台灣|\bTW\b|Taiwan)",
    "🇰🇷 韩国": r"(韩国|韓國|\bKR\b|Korea|首尔|首爾|Seoul)",
    "🇺🇸 美国": r"(美国|美國|\bUS\b|\bUSA\b|United States|\bAmerica\b)",
    "🇬🇧 英国": r"(英国|英國|\bUK\b|United Kingdom|London|伦敦)",
}

# China-path tilt: Asia quotas up, US/UK down (US runner ≠ China client).
# Quotas sum ~180 so we can land in the 100–200 final band after US-share trim.
REGION_QUOTAS = {
    "🇭🇰 香港": 40,
    "🇯🇵 日本": 35,
    "🇸🇬 新加坡": 30,
    "🇹🇼 台湾": 22,
    "🇰🇷 韩国": 20,
    "🇺🇸 美国": 30,   # soft; also capped by MAX_US_SHARE
    "🇬🇧 英国": 8,
}
# EU/CA/AU and misc: 活节点池的大头常落在「其他」区（免费源多为冷门地区），
# 配额过小会把大量真实探测存活的节点直接丢弃。
MAX_OTHER = 60  # misc; still ranked by score
# Hard band for final subscription size (China FLClash needs enough candidates):
# 云端只做死活闸门，「美国能通但国内被墙」的残余筛选必须靠客户端 url-test 完成，
# 因此给客户端尽量大的活节点备选池（探测存活 700+ 时全部给出）。
MIN_FINAL = 150
MAX_FINAL = 300
MAX_PER_SOURCE_FINAL = 25   # 单一订阅源在最终输出中的独占上限

# ====================== 源级中国实测反哺（cn_source_lifecycle，2026-10-20）======================
# 沙箱侧 verification_report.json 的 by_source 统计（每源 cn_tested/cn_passed）经
# evolution.run_evolution 折回 source_scores.json 的 cn_* 维度后，在此作为**独立
# 决策层**驱动源级生命周期。设计原则：CI 侧（美国环境）评分公式一行不动；cn 维度
# 只做 CI 侧做不到的三件事——淘汰、晋升优先级、拨测配额；**无实证（缺数据/样本
# 不足/数据陈旧）一律不干预**，降级行为 = 完全回到改造前的 CI 侧单轨逻辑。
#
# ---- 淘汰判据（sources_manager.update_official 消费）----
CN_MIN_SAMPLE = 200           # 2026-11-21：20 → 200。
                              # 机理：全池真实通过率约 0.6%（本轮 47/1640）。20 个样本的
                              # 期望通过数只有 0.12 个，**任何源都必然落在「0 通过」**——
                              # 这不是源的过错，是小样本的算术必然。旧值 20 把
                              # NoMoreWalls(0/123)、V2RayAggregator(0/98)、anaer/Sub(0/159)
                              # 等主力源逐个判死，official 从 40 缩到 19，这就是
                              # 「节点资源日渐枯竭」的直接机制。
                              # 200 个样本在 0.6% 下期望 1.2 个通过，才具备统计意义。
CN_LOW_CI_HIGH = 0.03         # 低产判据用 Wilson 95% **下界**（保守侧）而非裸通过率：
                              # 0.05 → 0.03（2026-10-24 任务#105）：对齐全池真实
                              # 基线（vless ≈2.8%），固定 5% 会把协议结构与全池
                              # 一致的大样本源必然判死（VPN-Links 8/302 被汰、
                              # 绝对通过数是 Au1rxx 两倍）。且淘汰需绝对零通过。
CN_DEMOTE_STREAK = 6          # 2 → 6（2026-11-21）：连续 6 轮零通过才淘汰。
                              # 免费源波动极大，连续两轮 0 通过完全可能是抖动。
CN_DECISION_MAX_AGE_S = 48 * 3600  # cn 数据决策新鲜度：容忍沙箱漏跑一轮（>此值视为
                              # 无实证，streak 清零——保守方向：少汰不误汰）
MAX_CN_DEMOTE_PER_RUN = 3     # 单轮淘汰上限（防一次砍太狠，给候选晋升留追赶时间）
MIN_OFFICIAL = 30             # 6 → 30（2026-11-21）：保底源数。6 个源保底意味着
                              # 系统可以把 40 个源砍到只剩 6 个还算「正常」，
                              # 这是把枯竭当健康的错误护栏。

# ---- 晋升判据（sources_manager.evaluate_candidates 消费）----
CN_HIGH_YIELD = 0.30          # 高产源阈值，与 evolution.cn_source_bonus 的 30% 正加成同源；
                              # 候选晋升时有 cn 实证者按 Wilson 95% 下界降序优先
CN_MIN_SAMPLE_HIGH = 10       # 高产倾斜/晋升实证的样本下限（**低于**淘汰门槛 CN_MIN_SAMPLE=20）：
                              # 非对称设计——淘汰（负向、误杀不可逆）要严，倾斜（正向、
                              # 即便看错也只多花拨测时间，最终仍有 cn 终筛把关）可放宽。
                              # 实证：ovmvo 11测7过(63.6%)、shaoyouvip 2测2过 都是好源，
                              # 用点估计会被小样本噪声骗过，故判据用 Wilson 95% **下界**。

# ---- 拨测配额倾斜（filter_clash.select_probe_sample 消费，Phase B）----
PROBE_SOURCE_SAMPLE_CAP = 240 # 单源进入拨测样本的基础上限；仅对有新鲜 cn 实证的源生效
                              # （拨测样本池量级 ~2000 节点，240 ≈ 12%，给低产源仍留翻身机会）
CN_TILT_LOW = 0.5             # 低产源配额系数（少抓：省下的拨测时间让给高产源与新鲜节点）
CN_TILT_HIGH = 1.5            # 高产源配额系数（多抓：把算力集中到真正中国可用的源）
CN_FREEZE_CI = 0.01           # 零产冻结档（2026-10-28 任务#110）：Wilson 95% 下界 < 1% 的源
                              # 降入 CN_TILT_FROZEN。实证：source_scores 里 10+ 个源
                              # 各测 50-311 个节点 0 通过，却与高产源同分配额——
                              # tomjiu 507 测 7 过（1.4%）长期占池 68% 就是这么来的。
CN_TILT_FROZEN = 0.1          # 冻结档配额系数：不是 0——留 10% 回评配额防「复活误杀」
                              # （免费节点源可能复苏；全冻结会让学习失去纠错通道）
CN_LIFECYCLE_ENABLED = True   # cn 源级生命周期总熔断（淘汰/晋升倾斜/拨测配额）：置 False 时
                              # main() 不构造 cn_stats，三个消费点全部退化为改造前行为
                              # （无实证 = 不干预），无需回滚代码即可止血

# ---- AI 源级生命周期（2026-10-21 任务#94，消费沙箱报告 by_source 的 AI 证据口径）----
# 数据链：cn_probe 报告 by_source[*].{ai_tested,ai_reachable,ai_api}（任务#92）
# → evolution.update_source_scores_ai 折回 source_scores.json 的 ai_* 字段
# → ai_source_stats / ai_fetch_tilt / evaluate_candidates 的 AI 优先晋升。
AI_MIN_SAMPLE = 6             # ai_tested 下限：AI 证据只覆盖**有 ai 数据的通过节点**
                              # （证据收集受预算约束可能跳过尾部），样本量级远小于
                              # cn_tested（全测试集），故非对称取低门槛；不足不干预
AI_HIGH_YIELD = 0.4           # 高产判据：ai_api/ai_tested 的 Wilson 95% **下界**
                              # >= 0.4（用下界防小样本虚高，同 cn 维度口径）
AI_TILT_HIGH = 1.5            # AI 高产源配额系数（与 CN_TILT_HIGH 同语义：多抓）
                              # 注意非对称：**无 AI_TILT_LOW**——AI 不可达≠节点死亡
                              # （仍是可用代理），对低 AI 源减配会饿死通用节点供给；
                              # 低产 down-tilt 由 cn 通道负责（zero_real_ok/cn_low）
PROBE_TILT_MAX = 2.0          # cn×AI 复合倾斜封顶：单源双侧实证最多拿 2 倍拨测配额
                              # （PROBE_SOURCE_SAMPLE_CAP 240×2.0=480≈样本池 24%），
                              # 防单一源霸占拨测预算、挤掉新鲜节点试用机会
AI_LIFECYCLE_ENABLED = True   # AI 源级生命周期总熔断（晋升优先/拨测倾斜）：置 False 时
                              # main() 不构造 ai_stats，两个消费点退化为改造前行为

# ====================== 硬性静态门槛（协议白名单 + 关键参数校验）=====================
# 云端剥离真实流量拨测后，源质量完全依赖静态门槛把关：
#   1) 协议白名单：仅收录优质现代协议（Hysteria2 / VLESS-Reality / Trojan / TUIC 等），
#      彻底排除 ss / ssr / vmess / http / socks 等大量掺假的 legacy 垃圾协议；
#   2) 关键参数校验：SNI、Reality Public-Key / Short-Id、UUID、密码等必须合法匹配；
#   3) 深度指纹去重：见 common.fingerprint()。
PROTOCOL_WHITELIST = {
    "hysteria2", "hy2",
    "vless",      # 必须为 Reality 或显式 TLS（见 common.protocol_gate_reason）
    "trojan",
    "tuic",
    "anytls",
    "hysteria",
    # 任务#124（2026-11-05）：ss 放行 AEAD 档。原注释把 ss/ssr/vmess 一并当
    # "掺假 legacy 垃圾"排除，但家宽实测给出了反例：
    #   抽样 60 个 ss → 初筛通过 5（8.3%），且 5/5 有真实流量（终筛率 100%）；
    #   同轮 80 个 vmess → 0 通过；60 个 vless → 0 通过（整体口径 3.3%）。
    # 即：vmess 排除是对的，ss 被误伤，且质量优于 vless。只放 AEAD/2022 档，
    # rc4/des/table/cfb 等弱加密仍拒（见 SS_AEAD_CIPHERS）。
    "ss",
}

# ss 允许的加密方式（AEAD + 2022 系列）。实证 Eternity 源 129 个 ss 里
# 94% 是 chacha20-ietf-poly1305 / aes-gcm，其余 rc4-md5 / aes-cfb 等弱加密
# 一律拒绝——放行弱加密等于把安全评估的结论推翻。
SS_AEAD_CIPHERS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "aes-128-ccm", "aes-192-ccm", "aes-256-ccm",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}
# 标准 UUID（8-4-4-4-12 hex）
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
# Reality short-id：合法值要么为空，要么是 2~8 字节的 hex。
# 任务#138（2026-11-20）：原表达式 `([0-9a-f]{2}){0,8}` 放行了**长度 2**
# （1 字节）的 short-id，而 mihomo 会以
# `level=fatal msg="Parse config error: proxy 635: invalid REALITY short ID"`
# **整份配置加载失败**——一个坏节点就毁掉整轮 817 个节点的拨测。
# 实测该节点 short-id 长度为 2、字符集合法，静态闸门看不出来。故取 2~8 字节。
SHORT_ID_RE = re.compile(r"^([0-9a-f]{2}){2,8}$", re.I)
# X25519 公钥：base64url 编码 32 字节 = 43 字符（可带 1 个 '=' 填充）
X25519_PUBLIC_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}={0,1}$")
# mihomo vless 支持的 flow
SUPPORTED_FLOWS = {"", "xtls-rprx-vision"}

# skip-cert-verify 节点（削弱 TLS 身份认证的高风险节点）的处理：
# 名称打 [Insecure] 标签 + 独立分组隔离，不进入自动选择/故障转移/地区分组
INSECURE_TAG = " [Insecure]"
INSECURE_GROUP = "⚠️ 高风险(跳过证书校验)"

# 云端真实流量拨测总开关：PROXYSUB_DISABLE_PROBE=1 时跳过 mihomo / http-socks 拨测，
# 仅保留 TCP 存活检查。注意：禁用拨测后输出会被「TCP 可达但协议层已死」的僵尸节点
# 淹没（免费源中此类节点占绝对多数），仅建议临时调试使用，CI 常规运行必须开启。
def real_probe_enabled() -> bool:
    return os.environ.get("PROXYSUB_DISABLE_PROBE", "0") != "1"

# 评分时 TCP 延迟（美西 Runner 测得，不代表国内真实路径）的贡献上限：
# 仅作为存活/粗排信号，不允许主导排序（排序主要由协议质量/存活时长/多源等静态特征决定）。
TCP_LATENCY_CAP_IN_SCORE = 600.0

TCP_TIMEOUT = 3.5
PROBE_TIMEOUT = 8.0
MAX_WORKERS = 60
FETCH_WORKERS = 8
FETCH_RETRIES = 2  # at most 2 attempts per source per run
FETCH_TIMEOUT = 25

# url-test / fallback intervals (seconds)
URLTEST_INTERVAL = 150
FALLBACK_INTERVAL = 180

OUTPUT_FILE = "clean_clash.yaml"
# 多格式输出（由 output.write_outputs() 统一生成；均为同一份最终节点列表的不同封装）
OUTPUT_SINGBOX = "clean_singbox.json"          # sing-box outbounds 列表
OUTPUT_V2RAY = "clean_v2ray.txt"               # base64 分享链接（v2ray/nekobox 等可导入）
OUTPUT_PROXIES_ONLY = "clean_proxies_only.yaml"  # 仅 proxies 段，供客户端 proxy-providers 使用
STATS_MD = "stats.md"                          # 健康报告
SOURCE_SCORES_FILE = "source_scores.json"      # 源评分
SURVIVAL_FILE = "survival.json"
SOURCE_STATS_FILE = "source_stats.json"
BAD_SOURCES_FILE = "bad_sources.json"
# Phase 2 进化引擎数据落盘
CN_HISTORY_FILE = "cn_history.json"          # 节点级中国通过史（fp -> 通过/失败/延迟/出口）
PROBE_HISTORY_FILE = "probe_history.jsonl"  # 每轮审计行（可 grep、随 CI 进 git）
# 小样本门槛（2026-11-04 任务#118）：实测集常只有 14~30 个节点，单轮通过率
# 统计意义极弱（0/5 与 40/50 同样是 0% 和 80%，但性质完全相反）。低于此
# 样本量的轮次在 dashboard 折线中不参与「趋势」判断，只作明细留痕。
PROBE_HISTORY_MIN_SAMPLE = 30
LEARNED_THRESHOLDS_FILE = "learned_thresholds.json"  # 静态门槛自学习结果
THRESHOLD_HISTORY_FILE = "threshold_history.json"    # 门槛变更审计（旧值/新值/样本/理由）
# 协议分层证据积累（P2-b，2026-10-15）：跨轮累积分协议 tested/passed，
# 供后续「协议维度权重化」决策读取累计样本与跨轮一致性。单轮不具统计效力。
PROTOCOL_HISTORY_FILE = "protocol_history.json"
PROTOCOL_HISTORY_KEEP_ROUNDS = 30     # 每协议保留最近 K 轮明细（控制体积）
# 协议样本量门槛（P2-a）：低于此值的协议通过率标记 sample_ok=False，
# 不得据此调整采样/评分权重（避免小样本误判，2026-10-15 复盘教训）。
PROTOCOL_MIN_SAMPLE = 30
# 协议权重化「实施门槛」（P2-c，2026-10-15）：仅当同时满足以下三条，
# 才允许按协议分层设定采样/评分权重，否则一律不实施（防小样本/单轮误判）：
#   ① 该协议累计样本 tested ≥ PROTOCOL_WEIGHT_MIN_CUM_SAMPLE；
#   ② 跨轮方向一致（累计通过率与各轮通过率同向，无反转）达
#      PROTOCOL_WEIGHT_MIN_ROUNDS 轮以上；
#   ③ 已在 protocol_history.json 中留痕（可审计、可复算）。
# 背景：单轮 anytls 7/8=87.5% 曾被误当"可加权"依据，但其 95%CI=[52.9%,97.8%]，
# 掉 1 个样本即跌破 50%，且仅 1 轮——统计上不成立。详见评估报告 §十/§十一。
PROTOCOL_WEIGHT_MIN_CUM_SAMPLE = 50
PROTOCOL_WEIGHT_MIN_ROUNDS = 5
# China-client connectivity URLs first (Asia egress reaches them more easily from US runners).
# Runner probe: China-client-ish URLs first (any 1 pass). US runner≠China path,
# so HTTP ok is a soft quality signal — NOT the sole admission gate.
PROBE_URLS = [
    "http://connectivitycheck.platform.hicloud.com/generate_204",  # Huawei
    "http://wifi.vivo.com.cn/generate_204",                        # vivo
    "http://connectivitycheck.gstatic.com/generate_204",
    "http://captive.apple.com/hotspot-detect.html",                # Apple captive
    "http://www.msftconnecttest.com/connecttest.txt",              # Microsoft
    "http://cp.cloudflare.com/generate_204",
    "http://www.gstatic.com/generate_204",
]
PROBE_PASS_NEED = 1  # any 1 success => HTTP ok (China-friendly)
# FLClash url-test: overseas egress usually reaches gstatic; keep stable for clients.
PROBE_URL = "http://www.gstatic.com/generate_204"
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"  # soft HTTPS signal + egress IP/loc
PROBE_LIMIT_OFFICIAL = 980
PROBE_PER_CANDIDATE = 20
# 新节点保底拨测配额：从未进入 survival 的节点保证有拨测机会，
# 节点池才能正常轮换（2026-10 质量回归修订：此前历史稳定节点
# 可以凭 streak 把新节点完全挤出 980 个拨测预算）。
PROBE_FRESH_QUOTA = 250
# 多渠道节点（Telegram/网页分享链接）在 per_source 中的伪键名。
# 它们既非正式源也非候选源 URL，此前的样本循环永远选不到它们，
# 导致渠道节点在评分时全被 cand_only 闸门丢弃（收集了却永不入选）。
CHANNEL_NODES_KEY = "__channel_nodes__"
# 多渠道节点保底拨测配额：与候选源同等参与「通过拨测方可入榜」机制。
CHANNEL_PROBE_QUOTA = 60
# ---- CI → 沙箱交接文档（中国出口实测接力，Phase 1）----
# 每轮把待测节点集/救援集写入 .publish/，随滚动 Release 发布为资产；
# 沙箱定时任务下载后用中国出口实测筛选，通过者覆盖发布为主资产。
# 交接走 Release 资产而非 git 提交：无提交竞态、无仓库膨胀，两侧解耦。
# 上传顺序依赖：订阅资产（p_* 随机名）字母序先于 pending_*，即新鲜
# pending_probe.json 上架时订阅资产必已就绪（见工作流发布步骤注释）。
PENDING_PROBE_FILE = "pending_probe.json"
PENDING_RESCUE_FILE = "pending_rescue.json"
# 救援集上限：静态可行但未入拨测样本的节点（「美国不通、中国通」
# lost-and-found 池——样本有配额上限，被挤出的节点仍可能中国可用）。
RESCUE_QUOTA = 100
# 救援集「每协议保底配额」：实测 rescue 池全被 vless（占存活 72%）占满，
# 通过率仅 3.0%；而小众协议通过率更高（anytls 60%、hy2 7.7%）却因数量
# 稀少永选不进。此值保证每协议至少有若干实测机会，再按全局排序填余量。
# 取 5：既给小众协议入场券，又不挤占主流协议主体配额（100/5≈20 协议上限）。
RESCUE_PER_PROTO_MIN = 5
# 救援集「TCP 失败保底」（任务#103，2026-10-24）：静态通过但美国 TCP 3.5s
# 未握手的节点，旧实现连救援池都进不了（pool 键=tcp_lat，美国 TCP 成了
# 国内生死证的前置）。任务#102 已裁定美西探测不答国内生死——这批节点
# （多为「该方向路径被墙/QoS、国内可用」类，1292 交叉表 33 个实证）必须
# 有中国实测机会。取 20：quota 100 的 20%，按协议档位/偏好特征排序。
RESCUE_TCP_FAILED_MIN = 20
# 交接文档 schema 版本：变更节点字段/语义时递增，沙箱侧据此兼容。
HANDOFF_GENERATOR = "proxysub-handoff/1"
# ---- 主资产归属：CI 候选集 vs 沙箱实测集 ----
# 主资产（p_* 随机名，订阅永久地址指向）的所有权按验证新鲜度切换：
#   verification_report.json 新鲜（<24h 且通过数 ≥15，阈值见下方）→ 主资产归
#     沙箱实测集所有，CI 只发布候选集固定名副本与交接文档（避免发布后即被覆盖的
#     抖动，订阅者长时间拿到实测优选集）；
#   否则（无验证/验证陈旧/沙箱连续未产出）→ CI 兜底把候选集发布到主资产，
#     保证订阅永不枯竭。两侧阈值由此处统一，工作流发布步骤 import 使用。
CANDIDATES_CLASH = "candidates_clash.yaml"
CANDIDATES_SINGBOX = "candidates_singbox.json"
CANDIDATES_V2RAY = "candidates_v2ray.txt"
CANDIDATES_PROXIES_ONLY = "candidates_proxies_only.yaml"
VERIFICATION_REPORT_FILE = "verification_report.json"
# 12h 是 2026-10-17 覆盖事故的直接成因：当时沙箱实测 crontab 仅 2 次/天
# （本地 01:18/08:18），相邻间隔 7h 与 **17h**；17h 空窗 > 12h 窗口，导致每天
# 必有约 5h 的"验证过期"窗口被 CI 兜底成 150 候选集（本地实测可用 <15）。
# 现实测已提频至 4 次/天（每 6h，最大空窗 6h），正常 age 恒 <6h；本阈值转为
# **容错缓冲**：容忍沙箱偶发休眠/漏跑连续 4 次仍不降级。
# 权衡依据：即便 24h 前的实测集（39 个，部分免费节点已失效）也显著优于
# 150 个候选集（本地实测可用 <15）。兜底是"保不枯竭"的降级手段而非常态，
# 故把持有期放宽，避免频繁跌落。超过 24h 仍会兜底，不会永久枯竭。
VERIFICATION_MAX_AGE_S = 24 * 3600

# ★★★ 判据总开关（2026-11-20 用户明确重申的原始设计，最高优先级）★★★
# 用户设计：GitHub Actions 抓源+初选 → 拉取到本地实测 → 「实测能连通 Google 官网即可」。
# 本地实测的尺子就是 PROBE_URL=http://www.gstatic.com/generate_204，连通即通过。
#
# 历史教训：任务#132 起陆续叠加了 ChatGPT/Claude/YouTube 三站直测(#132)、
# 吞吐闸门(#136)、延迟降级、质量熔断(#140)。实测能连 Google 的 104 个节点
# 被层层砍到 17 → 6 → 熔断拒发，产出归零。这是我自己改丢了用户的设计。
#
# 开启本开关 = 回归原始设计：delay 初筛（Google generate_204）通过即发布，
# 短路三站终筛 / 吞吐闸门 / 延迟降级 / 质量熔断 / 集中度限额。
# 所有闸门代码保留但受本开关控制，置 False 即可完整恢复旧的严格行为（可回退）。
GOOGLE_ONLY_GATE = False  # 2026-11-24 用户选方案1：恢复真实可用判据（三站直测）

# ---- 主判据端点：改用推特（用户 2026-11-20 决策）--------------------------
# 背景：用户手机 FlClash 实测「本地通过的 32 个里 20+ 延迟超时」。
# 根因实证（_diag_twitter.py，44 节点、5s 超时、3 次采样、8 路并发）：
#   gstatic 判据 23 个 3/3 全通过的节点里，有 12 个推特端点不达标——
#   gstatic 是 Google/CF 任播、离国内路径近、延迟天然偏低，测它「能通」
#   不代表能顺畅打开推特。用户判据从"能连 Google"改为"能连推特"。
# 端点选 api.twitter.com/robots.txt：推特官方 API 域，任何 HTTP 响应
#   （401/403 未认证/区域拦截）都代表 TLS+HTTP 链路走通，mihomo delay 记成功。
#   实证 17/44 节点 3/3 通过（x.com 网页 15/44、api.x.com 11/44，此域居中偏稳）。
TWITTER_PROBE_URL = "https://api.twitter.com/robots.txt"
# 稳定性采样恢复（Google-only 时期被降到 1/1＝无验证，导致单次碰巧成功混入）。
# 推特判据下必须多次采样取多数，否则 12 个「gstatic 通、推特超时」的假可用
# 节点又会靠运气混进来。3 次采样至少 2 次通过＝剔除偶发/不稳定节点。
SERIAL_LATENCY_SAMPLES = 3
SERIAL_LATENCY_MIN_PASS = 2
SERIAL_LATENCY_RECHECK = True

# 串行复测前先按 server:port 去掉同端点别名（2026-11-30）。
# 最终发布去重本来就只留一个端点；实测 128 个 delay 通过里 53 个是重复
# 副本，串行 7.73s/个 ≈ 410s/轮纯属浪费。保留 delay RTT 最低的别名。
# 设 False 回退到「所有别名都做稳定性采样」。
PREDEDUP_DELAY_PASSED = True
# 串行复测分片数（1 = 现有单实例串行）。串行阶段实测 989s/轮、占 45.1%；
# 复用 target 阶段的 k 个独立 mihomo 实例可把墙钟压到约 1/k。但并发可能
# 抬高 RTT、改变通过集，故默认 1，先用 A/B 验证「通过集一致 + RTT 中位差
# <10%」再调大（脚本见 scripts/ab_serial_shards.py）。
SERIAL_LATENCY_SHARDS = 1

# ---- 客户端同款终验（2026-11-21，用户「手机超时」问题的根治层）--------------
# 问题：初筛是 16 路并发，自家并发把 RTT 抬高（同批节点并发 4486ms / 串行 2780ms），
#   再叠加 delay_test「5s 失败→8s 重试」的宽松判定，"8 秒内碰巧返回一次"即算通过。
#   而手机 FlClash url-test 是单机低并发、超时更短——于是「本地通过、手机大量超时」。
# 实证（2026-11-21 09:31，对上一轮发布的 12 个节点，4 并发 / 5s / 3 轮）：
#   稳定 3/3 通过仅 3 个，波动 3 个，全超时 6 个；稳定者中位 1143~1547ms，
#   波动者 2587~3731ms → 延迟本身就是可分的好/坏分界线。
# 做法：发布前对候选集再做一层「与客户端同构」的验证——低并发、每轮 5s、
#   多轮全通过、中位延迟有上限。判据端点仍是主判据（推特），**不新增维度**，
#   只是把「能连一次」升级为「稳定能连且不卡」，回答用户「手机端别超时」的诉求。
CLIENT_GRADE_ENABLED = True
CLIENT_GRADE_ROUNDS = 3          # 轮次：3 轮分散采样，轮间留间隙
CLIENT_GRADE_CONCURRENCY = 4     # 并发：贴近单机手机，不争抢本机带宽/CPU
CLIENT_GRADE_TIMEOUT_MS = 5000   # 单次超时：FlClash 默认量级
# ⚠️ 2026-11-21 15:40 回退：终验从「3 轮全通过才留」改为「只淘汰全死 + 按稳定度排序」。
# 证据（不是妥协，是数据推翻了我上午的判断）：
#   14:05 轮 19 个候选，3 轮全通过只剩 8 个（砍掉 58%）；14:19 发布这 8 个；
#   15:44 对线上实测——稳定 3 个、波动 3 个、已死 2 个。
#   即：终验挑出的「全通过」并不能预测 1 小时后的存活，只是白砍一半可用节点。
# 机理：免费节点寿命本身就是小时级（09:35 轮实测「交接快照通过率 0.26%」）。
#   任何「测完再发布」都不可能追得上衰减，挑选越严 ≠ 用户拿到越能用。
# 正确策略（免费订阅通行做法）：**广撒网 + 按稳定度排序**，把 3/3 的排最前，
#   1/3 的排最后，用户端 url-test 自己挑活的。节点多才是可用数多的前提。
# 这与任务#132 的教训同类：我当时用多站/吞吐/熔断把 104 个砍到 6，产出归零。
CLIENT_GRADE_MIN_PASS_ROUNDS = 1  # 只淘汰 3 轮全死的；1/3、2/3 都保留但排后面
CLIENT_GRADE_SORT_BY_STABILITY = True  # 按通过轮数降序、中位延迟升序排出发布顺序
# 延迟上限只做「极端慢」粗筛，不是主判据。
# **2026-11-21 量纲修正**：此前所有延迟数字都是在「未开 unified-delay」的配置下
# 测的，实测比客户端读数虚高 2.5~12 倍（中位 5.58x：4253ms→356ms）。今天起
# 拨测与终验的 mihomo 全部开启 unified-delay，数值与手机同量纲。
# 故上限从 4000（旧量纲）换算到 2500（新量纲 ≈ 旧 14000ms）：只砍真正不可用的慢节点。
CLIENT_GRADE_LATENCY_CAP_MS = 2500  # 新量纲下：>2.5s 连握手都拖沓，属极端慢
CLIENT_GRADE_GAP_S = 12          # 轮间隔：让线路状态有变化机会，避免连续同帧

# ---- 策略屏蔽（用户 2026-11-20 明确要求：满屏意大利节点，屏蔽意大利）--------
# 与 GOOGLE_ONLY_GATE 正交：判据回答「能不能连 Google」，本项回答「从哪来」。
# 2026-11-30 复核（node_library 19,824 个指纹 + 线上资产逐个算 _c24/provider_key）：
#   * 名字含意大利的端点 55 个，分两簇；最近两轮所有 final 的意大利端点全部
#     属于同一家：provider_key=459e1353bc6e6063（ss:19999:aes-256-gcm）；
#   * 该凭据在库里命中 1,142 个指纹：120 个意大利名（其中 69 个 last_ok>0，
#     全部落在 202.50.253/24）+ 1,022 个**非意大利名**，后者的 last_ok>0 个数为
#     **恰好 0**——一千多个指纹、多轮拨测，从未有任何一个通过过；
#   * 线上存量：p_58dd290962_c.yaml 的 13 个节点里该凭据命中 0 个，上一轮
#     main_clash 的 17 个也是 0 个。
# 所以 provider 规则对**可发布存量是零损失**，它的关键收益在别处：那 1,022 个
# 死指纹过去每轮都进测试集、每轮都被发布闸门剔掉（实测本轮预过滤挡下 100 个
# pending/rescue，其中 88 个是该凭据），把这部分名额还给真正不同的机器。
# 诚实边界：「同一机房改名绕过 region_of」在**已发布数据里并未观测到**（两轮
# final 中「命中该凭据且非意大利名」= 0 个），本项是预算回收 + 未来改名的防御，
# 不是已发生事故修复。真正观测到的名字绕过是另一簇（ct.877774.xyz：非意大利名、
# cn_history 里 last_ok 最高 9 轮、曾以 JP-LN 身份进 final），它不属于本凭据，
# 要治它得按「库内持久度 + 出口 geo 复核」另立规则，本次不掺进来。
# region_of() 能识别 🇮🇹/ITA/意大利/IT_ 全部写法；加载与发布双侧过滤。
# 置空 () 即关闭屏蔽、恢复"连 Google 即发布"的纯判据行为。
BLOCK_REGIONS = ("意大利",)
# 物理指纹屏蔽（2026-11-30）：provider_key = SHA256(type|port|cipher|credential)[:16]。
# 459e1353bc6e6063 是上面那家机场的 ss:19999:aes-256-gcm 凭据；密码/端口轮换后
# 本项自动失效——cn_probe 每轮把该凭据在候选集里的命中数写进
# report["policy_stats"] 并在归零时打警告（见 policy_canary），不会静默失效。
# 误杀面（实测）：该凭据下 1,022 个非意大利名指纹 last_ok 全为 0，线上主资产
# 命中 0 个 → 实损 0。作用范围见 node_block_reason 的三个调用点：主资产发布
# 闸门、测试集预过滤、慢档回炉；**不**作用于用户自备节点（user_pool）。
BLOCK_PROVIDER_KEYS = ("459e1353bc6e6063",)
# 可选：按 IPv4 /24 快照屏蔽（形如 ("203.0.113",)）。默认空=不启用。
# 首个 /24 可用 node_library 里该 provider_key 且 last_ok 的端点求 _c24_of 得到；
# 它是快照，IP 迁移后失效，因此只作为 provider_key 之外的补充，不作主判据。
BLOCK_PROVIDER_C24 = ()
# 2026-10-24 质量改判后校准：15 是按旧宽松闸门（250KB/8s、无延迟上限）
# 标定的下限；快档提到 768KB + RTT≤2.5s 降级后，20261026 实测轮仅 10 个
# 严格通过——宁发 10 个真可用，不发 15 个凑数。降为 8（AI 保障轮实证
# 8-10 为新常态），避免「达标但不发布→用户只能用 2 天前死节点」的倒挂。
VERIFICATION_MIN_PASSED = 6
# 任务#116（2026-11-04）：真正的最低发布线。原熔断用 VERIFICATION_MIN_PASSED(8)，
# 导致「严格档不足 8 个」时系统靠 AI 慢档提级凑数——实证本轮 12 个发布节点里
# 4 个延迟 2646~3030ms，用户端全部超时；而不发布时保留的是上一轮 12 个坏节点，
# 比「少发几个好的」更糟。改为：只要 ≥1 个通过就发布（空集才熔断，防沙箱
# 异常覆盖好资产）。VERIFICATION_MIN_PASSED 保留其原语义——衡量「是否为有效
# 轮次」的统计口径，不再作发布闸门。
PUBLISH_MIN_PASSED = 1
# 2026-11-24 安全：skip-cert-verify 节点可被中间人截获，发布前剔除（退回第二资产）
DROP_INSECURE_NODES = True
# ---- 2026-11-24 午间修正（用户手机实测 13 个死 4 个）----------------------
# 三站直测只做标注/排序，不再淘汰：它测首包，对持续连接无预测力，却把发布量砍到 13。
TARGET_GATE_HARD = False
# 高风险协议（client-fingerprint=unsafe、vless+xhttp）：须为跨轮复测节点才进主资产。
# 实证：手机上 4 个全超时全部属于此类，ss/anytls 全部稳定。
RISKY_REQUIRE_CARRYOVER = True
# 同 server:port 只留一个（改名换皮的同一台机器）
DEDUP_ENDPOINT = True
# 库内复用节点占发布集上限：max(下限, 新节点数)，超出者退第二资产
CARRYOVER_CAP_MIN = 20
# 2026-11-24 12:50 实证：关闭 GOOGLE_ONLY_GATE 会连带复活 4 道旧闸门
# （延迟>1500 降级 / 吞吐<64KB/s / 多维集中度 / 质量熔断），76 个直测通过被砍到 6 个，
# 熔断又把上一轮 13 个（其中 7 个已死）留在线上。现解耦为独立开关，默认关。
LEGACY_STRICT_GATES = False
PUBLISH_PER_SERVER = 2   # 同一台机器最多 2 个进主资产

# ---- 可用档提级（任务#123，2026-11-05）------------------------------------
# 用户诉求原话：「节点太少了，要想尽一切办法增加有效节点，同时兼顾 AI 纯净」。
# 实证（2026-11-05 16:21 家宽轮）：29 个初筛通过里 **24 个有 100~643KB 真实
# 流量**，但未达快档（768KB/128KB/s）全被判死丢进第二资产；而用户在 FlClash
# 里抱怨的是「超时」，不是「慢」。这些「能连但慢」的节点是可用的增量，
# 不该只躺在第二资产里等人手动去翻。
# 门槛取「能开网页」而不是「能跑测速」：128KB 累计流量证明真在转发，
# 16KB/s（≈128Kbps）够网页与 AI 对话，不够看视频——故发布名加 ·慢 后缀，
# 由客户端 url-test 与实际体验自行取舍。
USABLE_TIER_ENABLED = True
USABLE_MIN_BYTES = 128 * 1024
USABLE_MIN_BPS = 16 * 1024
# 慢档延迟线：任务#123 放宽到 5000，任务#127 收回 3000。
# 当初放宽的理由是「17 个有流量的节点里 10 个卡在 3000ms 外」——但那些延迟数
# 本身是被 16 路并发初筛抬高的（同批节点串行只有 2104~2780ms，见 #127）。
# 测量修正之后，补偿性的豁免就该撤销：延迟 >3000ms 的节点在客户端一次性测
# 全部时就是会翻成超时（用户实测 36 个里 6~10 个），留在第二资产更诚实。
# 结果：慢档与快档共用同一条延迟线，差别只在吞吐与 ·慢 标签。
USABLE_MAX_LATENCY_MS = 1500

# ---- 填充节点剔除（任务#126，2026-11-05）------------------------------------
# 用户 FlClash 实测 36 个里超时 6~10 个（不定）。家宽实测数据的因果很干净：
#   拉满 4MB 测速上限的 20 个 → 全部可用；
#   「延迟 >1500ms 且 最好一源 <1MB」的 7 个 → 与用户报的超时数几乎一一对应；
#   反例（必须记住）：HK 829KB/561ms、A🟢HK 763KB/628ms 在客户端正常——
#   所以不能只看流量，必须「慢」与「弱」同时成立才剔除，否则误杀近距离小节点。
# 这也解释了「数量上去了、体验下来了」：可用档把 128KB 当门槛，而 128KB
# 只证明「能握手」，不证明「能持续转发」；客户端一次性测全部节点时，
# 这类节点第二个请求就超时。
# 延迟线与探测尺子同步换算（任务#128）：尺子从 google 换成 cf-204 后整体
# 缩小约 3 倍，1500/1500 在新尺子上约等于旧尺子的 4500/4500——即原来那道
# 「慢且弱」的闸门实际上被放松了。故填充线收到 1000ms：客户端实证超时的
# 节点多在 1000ms 以上（C🟠SG 实测 1115ms 在客户端即失败）。
FILLER_MAX_LATENCY_MS = 1000
FILLER_MAX_BYTES = 1024 * 1024
# 任务#132：填充剔除改为按目标直测判定后不再需要（保留开关便于回退）
FILLER_ENABLED = False

# ---- 延迟串行复测（任务#127，2026-11-05）----------------------------------
# 初筛是 16 路并发，RTT 被自家突发抬高：同批节点并发报 4486ms 的，串行只有
# 2780ms（2026-11-05 实测对比）。而 6.05 高延迟降级、6.68 填充剔除、报告里的
# 延迟全部拿这个数当判据——判据被测量方式污染，规则再准也是错的。
# 关闭它只影响耗时（每轮多 ≈90s），不影响正确性方向：关了就退回旧行为。
# （重复定义已删除 2026-11-24）

# ---- 稳定性闸门（任务#129，2026-11-05）------------------------------------
# 用户两次反馈「超时数不定」。对已发布的 23 个各连测 5 次（串行、cf-204）：
#   5/5 通过 18 个  ← 客户端全部可用
#   4/5 通过  3 个  ← 偶发掉线，客户端单次采样就会撞上超时
#   1~2/5     2 个  ← 基本废，却因为「单次采样恰好成功」混进了主资产
# 根因同前几次：单样本判定 = 赌运气。改为多次采样取多数，延迟取成功样本中位数。
# 任务#132：目标直测模式下不再做 5 次稳定性采样（每轮省 5 分钟、换更多轮次）。
# 直测本身就要求站点返回 2xx/3xx，偶发可用的节点很难连续骗过 ChatGPT/YouTube。
# （2026-11-20 推特判据：采样次数/通过阈值改在本文件上方「主判据端点」一节统一定义，
#   此处不再重复赋值，避免两处配置打架。）
# 至少几次通过才算稳定。4/5 是权衡：3/5 会放走一半 4/5 节点（发布集在两轮之间
# 抖动），5/5 过于苛刻（正常节点偶有一次 2s 尖峰很常见，见 D🔴 1559ms 但 5/5）。
# 稳定性采样单次超时：3000ms。取 3s 而非 5s，因为这里要捕捉的是「这一下能不能
# 在 3 秒内响应」，而不是「最多能等多久」——客户端 url-test 的超时也在同一量级。
STABILITY_TIMEOUT_MS = 3000
PROBE_BATCH = 100
PROBE_CONCURRENCY = 32
# Reserve real-probe slots: Asia heavy, US light.
PROBE_RESERVE_PER_REGION = {
    "🇭🇰 香港": 220,
    "🇯🇵 日本": 180,
    "🇸🇬 新加坡": 160,
    "🇹🇼 台湾": 110,
    "🇰🇷 韩国": 100,
    "🇺🇸 美国": 150,
    "🇬🇧 英国": 30,
    "🌐 其他": 300,
}
# Within each region reserve, probe this many preferred (hy2/reality) first.
PROBE_PREFERRED_PER_REGION = {
    "🇭🇰 香港": 140,
    "🇯🇵 日本": 110,
    "🇸🇬 新加坡": 100,
    "🇹🇼 台湾": 70,
    "🇰🇷 韩国": 60,
    "🇺🇸 美国": 80,
    "🇬🇧 英国": 10,
    "🌐 其他": 100,
}
CANDIDATE_ONLY_PENALTY = 800.0   # nodes only offered by probation sources rank lower
NO_HTTPS_PENALTY = 180.0         # soft: CF HTTPS is a signal, not a sole veto
# TCP-alive without real-ok（仅禁用拨测时出现）: rank worse but still eligible.
NO_REAL_PROBE_PENALTY = 1600.0
MULTI_SOURCE_BONUS = 80.0        # ms-equivalent: appear in multiple official sources
SEEN_DAYS_WEIGHT = 55            # longevity: lifetime seen_days (capped)
MAX_PER_CREDENTIAL = 6           # diversity (slightly looser so floor can be met)
MAX_PER_EGRESS_IP = 3            # diversity (slightly looser)
# 同一出口 IP 对 tier 0（hy2/reality）的放宽帽（任务#104，2026-10-24）：
# 这两类协议常经 CDN/中转落地到同一出口 IP，3 的帽子把活节点成批削掉。
MAX_PER_EGRESS_IP_PREFERRED = 8
# Hard rejects only; cf_blocked is soft (many China-usable nodes are CF-risked).
TAMPER_STATUSES = ("tamper_http", "tamper_https", "tls_mitm", "bad_egress")
# 云端拨测 = 「美西可达性」闸门（**口径已修正，2026-10-15**）：
# 历史表述为「连美国都无法代理成功的节点必然已死」，但沙箱实测数据证伪——
# 1292 节点交叉表显示 33 个节点「美西不通、国内通」（其中 29 个是 carryover
# 老节点、4 个是当轮新节点）。美西不通的真实原因多为**该方向路径被墙/QoS**，
# 而非节点死亡（国内方向仍可用）。故本闸门语义严格限定为：
#   ✅ 美西拨测回答「该节点对美西出口是否可达」；
#   ❌ 不冒充「节点死活」判定——死活由 survival 跨天出现史（出现即活）承担。
# ⚠️ 已知取舍：因 CI 先跑、无法预知国内结果，美西不通节点难以在当轮区分
# 「路径被墙（国内可用）」与「真死」。当前缓解手段是 rescue 池（把美西未入样
# 的静态可行节点交沙箱复测，含协议多样化保底）——但实测 rescue 与 pending
# 通过率同档（3% vs 4.7%），故扩大该闸门放宽幅度**无数据支撑**，暂不实施。
# 探测延迟不参与排序（见 TCP_LATENCY_CAP_IN_SCORE）。
REQUIRE_REAL_PROBE_IN_OUTPUT = False
# 2026-10-24 翻转（任务#102，用户裁决）：美西拨测从「输出死活闸门」降级为
# 评分特征（未过拨测走既有 NO_REAL_PROBE_PENALTY 软惩罚 + 排序后沉）。
# 依据：① 1292 节点交叉表 33 个「美西不通、国内通」实证美西探测不回答
# 国内可用性；② 中国通过率才是订阅的终极口径（10-23 沙箱 50/887），
# 279 个美西通过里只有 50 个国内可用——美西闸门把关的是错误的目标；
# ③ 源级复盘显示该闸门与 cf_blocked 硬淘汰叠加，把 ovmvo/ermao 等真源
# 挤出池子。旧注释「放宽无数据支撑」所缺的正是这一组数据，现已补齐。
# 发布权唯一归属：沙箱中国实测（cn.ok）。
# CF HTTPS trace is soft — do NOT hard-exclude; apply NO_HTTPS_PENALTY instead.
REQUIRE_HTTPS_OK_IN_OUTPUT = False
# Soft latency gate: US runner RTT ≠ China RTT; only drop extreme outliers.
MAX_ACCEPT_LATENCY_MS = 4500.0
MAX_ACCEPT_LATENCY_MS_US = 2800.0  # stricter for US-named / US-egress
# Soft cap: low-tier fill per region after preferred/high (raised to hit 100–200 band).
MAX_LOW_TIER_PER_REGION = 10
# 协议评分（ms 等价，越低越好）：总分 = min(延迟, TCP_LATENCY_CAP_IN_SCORE) + 惩罚 + 加成。
# 刻度参照：协议全档跨度 = -420(hy2) ~ +900(http/socks) ≈ 1320ms，即「协议偏好」最多
# 可抵消约 1.3s 美西 Runner RTT——足以让首选协议压过次优但低延迟节点，又不碾压延迟事实。
# 相邻档位差（40~540）决定排序分层：现代协议内部差距小、明文开放代理一档甩开。
PROTOCOL_BONUS_HY2 = -420.0          # 首选：QUIC 穿透+延迟最优，最大加成
PROTOCOL_BONUS_REALITY = -380.0       # VLESS+Reality 次选；与 hy2 仅差 40（均具伪站指纹，差距小）
PROTOCOL_BONUS_TROJAN = -220.0        # 现代 TLS 伪装；比 reality 弱一档（缺 reality 指纹伪站）
PROTOCOL_BONUS_TLS_OK = -80.0         # 仅普通 TLS 的 vless/trojan：基础加成
PROTOCOL_PENALTY_VMESS = 280.0        # VMess 协议开销大、特征明显且常无 reality：正惩罚
PROTOCOL_PENALTY_SS = 360.0           # SS 抗检测弱、国内易被识别：惩罚更高
PROTOCOL_PENALTY_HTTP_SOCKS = 900.0   # 明文开放代理：纯度最低、最易被墙/滥用，最大惩罚
PROTOCOL_PENALTY_OTHER_LOW = 400.0    # 其他低质明文协议（与 SS 同量级，略低于 http/socks）
# China-friendly feature bonuses (SNI / port / Reality fingerprint).
SNI_WHITELIST_SUFFIXES = (
    "microsoft.com", "apple.com", "cloudflare.com", "icloud.com",
    "gateway.icloud.com", "dl.google.com", "windows.com", "office.com",
    "mzstatic.com", "akamai.net", "akamaized.net",
)
FRIENDLY_PORTS = {443, 8443, 2053, 2083, 2087, 2096}
# 三者加成量级（-80~-120）刻意小于协议档位差：伪装特征只是「加分项」，
# 不喧宾夺主——节点是否可用仍由拨测与协议分层主导。
SNI_BONUS = -120.0                    # SNI 指向白名单大厂：疑似正规业务流量，难被特征识别
PORT_BONUS = -80.0                    # 标准 HTTPS 端口（443 等）：与正常 Web 流量同形
REALITY_FP_BONUS = -100.0             # 具 reality 指纹伪站：抗主动探测，价值高于普通 SNI
# Asia score bonus / US China-path penalties (ms-equivalent).
ASIA_REGIONS = {"🇭🇰 香港", "🇯🇵 日本", "🇸🇬 新加坡", "🇹🇼 台湾", "🇰🇷 韩国"}
ASIA_SCORE_BONUS = -220.0          # 亚洲（港日新台韩）对国内路径友好：加成（与 reality 同量级）
US_REGION_DELAY_PENALTY = 120.0   # 仅命名美国区：轻微延迟惩罚（已放松，不硬歧视）
US_EGRESS_PENALTY_HY2_REALITY = 120.0  # 美国出口+现代协议：最轻（现代协议在美出口下延迟更稳）
US_EGRESS_PENALTY_MID = 180.0      # 美国出口+普通 TLS 协议：居中
US_EGRESS_PENALTY_SS_VMESS = 250.0 # 美国出口+弱抗检协议：最重（SS/VMess 在美出口最易被识别）
MAX_US_SHARE = 0.40               # final list US share <= 40% (no over-discrimination)
CF_BLOCKED_PENALTY = 320.0        # soft purity hit (not hard veto)
US_HOST_HINTS = re.compile(
    r"(digitalocean|vultr|linode|oracle|amazonaws|aws\.amazon|googleusercontent|"
    r"azure|choopa|bandwagon|bwh|contabo|north\s*bergen|secaucus|"
    r"los\s*angeles|new\s*york|dallas|miami|chicago|ashburn|\bSJC\b|\bLAX\b|\bNYC\b)",
    re.I,
)
# Soft purity check: flag CF Error 1005; do not sole-veto (China-usable often CF-risked).
PURITY_URL = "https://grok.com/"
PURITY_TIMEOUT = 6.0

# Cross-day survival: raise weight — multi-day survivors more likely usable from China.
# 刻度：survival_bonus = min(streak, MAX_SURVIVAL_DAYS) * SURVIVAL_WEIGHT，约 28 天封顶
# ≈ 6720ms 加成——足够把「长期存活」推到首选协议之前（存活是可用性最硬的证据）。
SURVIVAL_WEIGHT = 240  # ms 等价：每连续存活 1 天加成（越低越好）
MAX_SURVIVAL_DAYS = 28  # 存活天数上限（防陈旧 streak 无限放大，也对齐多数免费源月级寿命）

# UDP 协议（hysteria2/tuic/hysteria，走 QUIC）：服务器通常不监听 TCP，
# TCP 检查必然失败——这曾把对墙穿透性最好的 hy2 系统性排除出输出
#（12000+ 节点的源里仅漏进 3~8 个）。因此 UDP 协议跳过 TCP 检查，
# 由 mihomo 拨测（QUIC）作为其死活闸门。
UDP_PROTOCOLS = {"hysteria2", "hy2", "tuic", "hysteria", "quic"}

# 跨天存活达到此天数的节点，在 survival 状态新鲜时强制优先进入拨测样本
# （历史稳定性强绑定）。注意：状态一旦陈旧（停更），select_probe_sample 会
# 整体忽略该优先级，防止已死旧节点凭陈旧 streak 霸占拨测预算。
SURVIVAL_STREAK_FORCE_PROBE = 3
# ---- 发布侧长寿学习（2026-10-28 任务#111，实测数据反哺排序）----
# 池侧（拨测样本）早已用 survival.streak 排序，但发布侧 verified_rank 一直
# 没接历史数据——16 轮长命的 dokng 节点与 1 轮新面孔在主资产里同权，
# 「速度明星」（单轮爆发、次日即死）反而靠高 bytes 排前。两条历史证据：
#   - streak≥3 的节点平均存活远超新面孔（survival.json 实证）
#   - cn_history.cn_pass 历史通过率 ≥60% 的节点是「反复可用」的铁证
LONGEVITY_STREAK_MIN = 3        # 跨轮连续存活下限（与 SURVIVAL_STREAK_FORCE_PROBE 同源语义）
LONGEVITY_CN_PASS_RATE = 0.6    # 历史 CN 通过率下限（cn_history.cn_pass/cn_runs）

# ---- 用户本地实测回灌（2026-10-29 任务#113）----
# 沙箱实测只代表「腾讯云上海这一跳通不通」，用户本地（家宽/移动网络）是最终
# 事实。上一轮实证：沙箱判「快」的 4 个节点在用户本地全死（沙箱速度中位
# 545KB/s 死亡组 vs 65KB/s 存活组——速度与本地存活**反向**），而历史 CN
# 通过率是唯一强预测信号（存活组 76% vs 死亡组 0%）。
# 因此提供「用户实测结果」回灌通道：客户端测速结果写成 user_probe.json，
# 由 cn_probe 读取后作为独立学习信号参与排序与准入。
# 节点库（任务#117）：本轮通过/降级节点的完整配置存档，供后续轮次跨源复测。
# 动机：carryover 只从「上一轮主资产 + 上一轮第二资产」滚动，节点连续两轮没
# 通过（晚高峰波动很常见）配置即彻底丢失——实测 cn_history 里 781 个节点历史
# 通过过、338 个通过 ≥3 次，本地一个都找不回。没有节点库，订阅数量只能随源
# 波动，这是「时多时少」的机制根源。
NODE_LIBRARY_FILE = "node_library.json"
NODE_LIBRARY_MAX_AGE_D = 30      # 库内记录保留期（天）
NODE_LIBRARY_LOAD_LIMIT = 300    # 单轮从库复测的节点上限（控测试预算）
# 2026-11-24 00:30：80 → 300。实测（_lib_sample，140 个「7 天内通过过、≥2 次、
# 且不在当前发布集」的库节点，4 并发/5s/推特端点/2 轮）：
#   稳定 2/2 = 30 个（21.4%）、波动 13（9.3%）、全死 97（69.3%）。
# 同一时间窗口新抓节点的初筛通过率只有 0.6%~1.3%。**库节点产出效率是新货源的
# 16~35 倍**，而当时每轮只从库取 80 个，却把 1700 个名额投给通过率 0.6% 的新节点
# ——这是「产出上不去」的真正资源错配，不是判据问题、也不是货源问题。
# 上调后 cap_test_set 会自动从 pending 端裁剪（carryover 不裁），等于把预算
# 按实测产出率重新分配，判据一个都没动。
NODE_LIBRARY_PASS_AGE_D = 10     # 只捞「最近 N 天内通过过」的库节点：
# 库节点会衰减。实测 7 天内通过过的仍有 21.4% 存活，而库内 17613 条根本没有通过
# 记录（只是被观测到），另有 123 条上次通过 >14 天。按「通过次数降序 + 最久未测
# 优先」挑，恰好优先挑出的是最老的那批高 passes 记录——方向与存活率相反。
NODE_LIBRARY_RETEST_H = 0
# 库内节点「刚测过」的静默期（小时）：期间不再重复拉进测试集，把名额让给
# 更久没测的节点（任务#130）。不设它的话，高 passes 节点会每轮占满 60 个名额，
# 库再大也只有同一小批在循环——这正是「池子看着有、实际不动」的成因。
# 任务#132：直测模式后单节点成本降到 3 个 HTTPS 请求，静默期没有意义——
# 反而让每轮只能在「刚测过的一小批」里挑，池子越挑越窄、越挑越同质。
# 改为 0（每轮都重新验证），名额 60→80，让跨轮通过的节点持续参与竞争。
# （重复定义已删除 2026-11-24）
# 库内同一 server 单轮最多取几个（2026-11-24 新增）。
# 起因：名额 80→300 后实测 round 20261123T1622Z 发布 42 个，**唯一主机只有 17 台**
# ——`a54ge.df6h451rh.xin` 5 个、`er8u54dh.df6h451rh.xin` 4 个、`rtifgjdr...` 4 个。
# 机制：按「最近通过时间」排序时，当前发布集那 17 台机器的所有小号刚刚都通过过，
# last_pass 最新，于是把 300 个名额几乎全占满，库里另外 300 多台主机一个都进不来。
# 后果与「满屏意大利」同类：一屏看着 42 个，17 台机器一起挂就一起归零。
# 限 3 后同样 300 个名额可覆盖约 100 台主机。
NODE_LIBRARY_PER_SERVER = 3

# ---- 单轮测试集上限（任务#130）--------------------------------------------
# 源池恢复后 pending 单轮可达 980 个（实测 2026-11-06），而 cap_test_set 只用
# PER_NODE_S=1.2s 估算成本——它没算稳定性闸门的 5 次采样和真实流量测试
# （每个通过者约 30~45s）。按旧估算编排会让一轮跑到 70 分钟以上，与每小时
# 调度直接打架。故给一个显式上限：单轮最多测这么多个，剩余的由后续轮次
# （carryover / 节点库轮转 / CI 下轮重新生成）接续，不丢节点。
# 2026-11-21 15:40 上调 1500 → 2500：实证初筛 966 个仅用 163s（≈0.17s/个，
# 16 并发），而名额公式按 1.2s/个保守估算，配合 --budget 1800 只放出 966 个
# 名额——候选池却有 2315 个（CI 池 1280 + 实时 1015），**57% 候选从未被测过**。
# 产出之所以「日渐枯竭」，一半原因在这里：不是没货源，是没测。预算同步提到
# 2700s（计划任务参数），按每轮 2500 覆盖，2~3 轮即可把全量候选滚一遍。
TEST_SET_MAX_NODES = 2500

# ---- 真实站点可用性闸门（任务#131，2026-11-06）----------------------------
# 用户实测：24 个节点几乎全是意大利 ss，测速有数据但实际用不了。对照实验
# 揭示机制——同一节点上 apple/microsoft/example/cloudflare/baidu 可通，
# google/youtube/chatgpt/wikipedia/github 全部在 TLS 握手被掐断：这是运营商
# 定向「免流」节点的特征（只放行计费豁免名单）。而我们的闸门只用测速域名
# 验证，恰好落在它们的白名单里，于是「通过体检但不可用」。
# 现在把「真实站点可达」作为发布前置条件，而不是只记录证据。
USABILITY_ENABLED = False   # 任务#132：由目标直测取代

# ---- 集中度上限（任务#131）------------------------------------------------
# 24 个节点里 16 个来自同一批意大利 ss（15 个地址、命名与指纹同源）。
# 单一供应商占了三分之二，一旦挂掉订阅就整体归零；用户侧观感也是
# 「全是意大利节点」。按 server 限流，超出的退回第二资产（不删除）。
MAX_NODES_PER_SERVER = 2

# ---- 物理供应商指纹上限（2026-11-20 FlClash 实测后追加）------------------
# 上面这套「server / 地区 / 家族」三道闸门在实测里**全部漏掉**了最严重的集中：
# round 20261120T0800Z 的 27 个主资产里，19 个意大利节点是
#   同一 /24（202.50.253.0/24）+ 同一端口 19999 + 同一 aes-256-gcm 密码，
#   而名字来自 6 个不同「家族」（ITA #N / freeSub / dokng.com / v2nodes.com /
#   IT_speednode / IPV4），于是 family 上限 12 也有名无实。
# FlClash 内核逐节点实测：这 17 个能测得出口的节点全部落在 ASN 30088，
# 9 个出口 IP、3/3 目标站 100% 可达——**节点是真的能用，但多样性是假的**：
# 一个供应商的 9 个 IP，一损俱损。
# 初筛的 /24≤3 只作用于 pending，carryover 原样绕过（发布量 39/66 来自
# carryover），所以必须在**发布侧**对所有节点再按物理指纹限流。
MAX_NODES_PER_PROVIDER = 4    # 同凭据指纹（type+port+cipher+password）最多几个进主资产
MAX_NODES_PER_C24_FINAL = 4   # 同 IPv4 /24 最多几个进主资产（含 carryover）
# 被压掉的节点不删除，照旧退回慢档第二资产，仍参与后续复测。
#
# 2026-11-30：上述两条物理上限原先只在 LEGACY_STRICT_GATES=True 时经
# apply_diversity_cap 执行，关掉旧闸门后一并失效（LEGACY_STRICT_GATES=False 是
# 2026-11-24 用户决策，因为那 4 道「质量」判据把 76 个直测通过砍到 6 个）。
# 这两条与质量无关，是防单一供应商刷屏的安全网，与旧闸门解耦后独立开关。
# 实测口径（今天逐个算 _c24/provider_key，不是推断）：
#   * 线上主资产 13 个：max 2/24、2/server、2/provider；
#   * 上一轮 main_clash 17 个：max 2/24、2/server、2/provider；
#   * 两份都套用 4/4 上限 → 剪枝 0 个。
# 也就是说**开启它今天在已发布资产上没有任何效果**，它是为「某家机场重新刷屏」
# 准备的（2026-11-20 事故形态：19 个意大利节点 = 同一 /24 + 同端口 + 同密码，
# 分布在 6 个名字家族、7 台不同服务器，PUBLISH_PER_SERVER=2 挡不住）。
# 只作用于主资产选择，被压者退回第二资产继续复测（见 docs/cn_probe.md 27.4）；
# 用户自备节点（origin=user_pool）豁免，不占用也不消耗上限。
PHYSICAL_CAP_ENABLED = True

# 可用性不合格的节点在库里的静默期（天）：免流/白名单型节点复测再多次也过不了，
# 继续排队只会挤占拨测预算。
USABILITY_BAD_QUIET_D = 7

# ---- 初筛物理多样性约束（任务#138，2026-11-20）----------------------------
# 事故：发布 36 个节点，只有 17 台唯一服务器、22 个意大利、25 个 ss:19999。
# 用户侧「几乎都是意大利节点、几无可用了」。
# 机制：12 个源中 5~6 个在复读同一批「公共扫描池」机器（同 /24、同为 ss、
# 同用 19999 端口），各源给这些机器起了不同随机 host 名，fingerprint 因此
# 不同、去重失效——一台物理机被算成十几个「唯一节点」，占满测试名额。
# 离线核算（756 个唯一节点、196 个 TCP 存活）：
#   server≤2 且 /24≤3 → 保留 74.5% 名额，仍覆盖 78% 的活节点，
#   且保留的活节点中 vless 占 85%（ss 从 27 压到 7）。
# 故在**进测试集之前**就去重，把名额还给真正不同的机器；发布侧再做一次。
PRESELECT_PER_SERVER = 2     # 同一 server 地址（含域名）最多几个进测试集
PRESELECT_PER_C24 = 3        # 同一 /24 网段最多几个进测试集（防单机房刷量）

# ---- AI 网页可用性标记（任务#131 续）--------------------------------------
# 实证（2026-11-06，rule 模式、逐节点切组）：24 个订阅节点里 20 个能上
# google(204)/youtube(200)，但 **chatgpt.com 全部 403**，而 api.openai.com
# 返回 401（未拦截）。即：现有「AI 可用」判据 ai_api=openai_api!=403 反映的是
# **API 端点**，不是用户在浏览器里打开的网页——两者结论相反。
# 这里的标记不改发布资格（免费节点里 AI 网页干净的本就稀少），只做透明标注：
# 名字后缀 ·无AI，用户一眼能避开。
AI_WEB_MARK = "·无AI"

# ---- 目标直测模式（任务#132，2026-11-07）----------------------------------
# 用户明确要求：不要再做多指标体检，直接指向 ChatGPT / Claude / YouTube。
# 理由站得住：用户的真实用途就是这三个，任何「代理指标」（测速域名、4MB 下载、
# 延迟抖动、AI API 端点）都可能与它背离——上一轮的 403 就是例子。
# 开启后：终筛改为直接打这三个站点，任一返回 2xx/3xx 即算可用；
# 同时关闭测速、填充剔除、5 次稳定性采样与 4 站点可用性闸门，
# 单轮耗时从约 40 分钟降到 10 分钟以内，换来更多轮次与更广的源覆盖。
TARGET_TEST_ENABLED = True
TARGET_SITES = {
    "chatgpt": "https://chatgpt.com/",
    "claude": "https://claude.ai/",
    "youtube": "https://www.youtube.com/",
}
TARGET_MIN_HITS = 1        # 三站任一可用即发布（AI 两站都不通者加 ·无AI）
# TTFB 上限（任务#137）：只判状态码会把「8 秒返回 204」算合格。实测 20 个
# 已发布节点里 7 个"合格"，但 TTFB 中位 3~8 秒，浏览器里就是一直转圈。
# 阈值取 2500ms 而非 2000ms，依据 2026-11-19 23:30 的实测分布：
# 75 个「探活通过」节点 TTFB 中位 2841ms、最小 1069ms，2000ms 内只有 7 个；
# 2500ms 能留下 12~15 个。再严就一个都发不出，而 2.5 秒打开网页是"能用"。
# 同时发布列表按 TTFB 升序，客户端自动选择会优先用最快的。
TARGET_TTFB_MAX_MS = 2500
TARGET_TIMEOUT_S = 3

# ---- 多样性配额（任务#132）------------------------------------------------
# 上一轮 32 个节点里 17 个意大利、23 个 ss，用户直接抱怨「满屏意大利国旗」。
# 按地址限流不够（同一供应商有大量不同 IP），必须同时按地区与供应商限流。
# 任务#133 上调（6→10、4→5）：实测一轮 54 个通过里 27 个被配额砍掉，
# 其中 25 个是意大利。配额只能削减不能创造——供给以意大利为主是事实，
# 砍到 6 个只会让用户觉得「节点又变少了」。放宽到 10/5 后仍能保证
# 「不是满屏同一个国家」，同时少丢可用节点。
# 任务#137（2026-11-19）：10 → 25。依据是实测衰减曲线——
# 20 个节点发布时 95% 可用，8 小时后只剩 35%（7 个）；意大利 ss 存活最好
# （10 个里 0 个全死），美国/荷兰/瑞典的 vless 全灭。
# 静态列表 + 12 小时更新周期，意味着「发布时刚好够用」必然在半天内失效；
# 唯一可行解是按衰减率倒推**发布规模**：按 8 小时保留 35% 计，发 45 个
# 才能保证 8 小时后仍有 15 个可用。配额从 10 提到 25 就是为了拿到这个规模。
# 任务#138（2026-11-20）：25 → 12。用户对「满屏意大利」的抱怨不是观感问题，
# 而是**群体性失效**：实测同一轮里意大利 23/38 通过（60.5%）、非意大利
# 31/803 通过（3.9%）。前者集中在同一批共享机场机器上，沙箱独占测速好看，
# 用户端多人共用一拥塞就超时——"放宽配额换数量"换来的是一屏同时会挂的节点。
# 12 的依据：本轮意大利通过 23 个，留 12 仍有一倍冗余；其余地区 31 个全留，
# 总数约 43 个不低于 36。用**物理限流**（MAX_NODES_PER_SERVER=2）而非
# 放宽地区配额来对冲衰减：分散在更多机器上，比同一批机器堆数量更耐久。
# 2026-11-20 用户决策：12 → 20。依据 round 20261120T0709Z：75 个达标节点里
# 意大利 37 个，上限 12 把 25 个压进慢档，主资产只剩 20 个。取 20 后主资产
# 约 30 个，多出来的仍是**不同 server**（server≤2 已保证），但同属意大利
# 机场群，拥塞时会一起变慢——这是用户明确接受的代价：一屏 30 个能用，
# 好过一屏 20 个精致。不要随手改回 12，也不要直接取消（37/45=82% 属于一损俱损）。
MAX_NODES_PER_REGION = 20
# 单地区占比上限（任务#138）：实测 15 个节点里 9 个意大利（60%）时，固定上限 12
# 等于没设限。改为「固定值与 ceil(n×share) 取小、下限 3」，让限额随发布规模自适应。
# 取值 0.6 而非 0.4：用户要的「不重复」是**服务器不重复**，不是国家不重复。
# 同一批机器被算成十几个节点的问题已由初筛物理去重（同 server≤2、同/24≤3）
# 解决；不同机器即使同在国家，也不过是「多个意大利出口」，不再是一损俱损。
# 0.4 在 12~20 个的发布规模上会把 8 个真实可用的意大利节点砍掉，属于过度约束。
# 【2026-11-20 更正】上面这段「不同机器即使同在国家也不过是多个意大利出口、
# 不再是一损俱损」的假设是**错的**：FlClash 实测 27 个主资产中 19 个意大利
# 同 /24、同端口、同密码、同 ASN 30088，正是典型的一损俱损。因此不再靠
# 地区上限兜底，改用上面的 MAX_NODES_PER_PROVIDER / MAX_NODES_PER_C24_FINAL
# 直接按物理供应商限流；MAX_NODES_PER_REGION=20 保持不变（用户决策）。
MAX_REGION_SHARE = 0.6

# 单地区给「本轮新通过节点」预留的名额（2026-11-20 用户决策）。
# 背景：配额按列表顺序发，而 quality_key 把 carryover 整档排在新节点前，
# 二者叠加成棘轮——上一轮主资产先吃满名额，同地区新节点永远排不进去。
# 实测一轮 75 个达标里主资产只进得来 1 个 pending，其余 19 个全是旧面孔。
# 预留 2 个/地区后每轮能换血 3~5 个，总量与 server/地区/家族上限都不变。
# 设 0 即退回旧行为（稳定优先、几乎不换血）。
MAX_FRESH_RESERVE_PER_REGION = 2

# ---- 分片并行直测（任务#133，2026-11-07）----------------------------------
# 选组竞态：target_test 靠 PUT /proxies/PROBE 切换，一个实例只有一个 PROBE。
# 4 路并发时后一个 PUT 会把前一个节点的流量改道——实测 29 个节点里 2 个结论
# 相反（1 假通过、1 假淘汰）。假通过等于「发布出来打不开」，假淘汰等于
# 「好节点被永久丢弃」。
# k 个独立 mihomo 实例 = k 条互不干扰的通道，每片串行切换。
SHARD_K = 6
# 复测确认：第一轮通过者立刻再测一次，两轮都过才发布。单次采样会把偶发可用
# 判成可用——用户客户端 29 个里 11 个超时，主因就是这个。
TARGET_CONFIRM_PASSES = 2
# 最多尝试几次（任务#137）：夜间抖动实测「连续 2 次都过」只有 4/16 成立，
# 而失败多是间歇性而非节点已死；改成 3 次里累计通过 2 次。
# 任务#140（2026-11-20）上调 3 → 4：**第一轮是冷启动轮**。实测本轮
# 「第 1/3 轮累计达标 0/103」→「第 2/3 轮 53/103」：分片实例刚起、每个节点的
# 隧道与 TLS 都还没建立，首包 TTFB 全部越过 2500ms 上限，整轮归零；第二轮
# 连接复用后立刻正常。3 次里要凑够 2 次成功，等于把一整轮预算烧在冷启动上，
# 还让「只差一次确认」的好节点掉队。加到 4 次后可用的确认轮次变 3 轮。
TARGET_CONFIRM_ATTEMPTS = 4
# 分片内测延迟的超时（延迟只做粗筛与报告，不再当闸门）
TARGET_LATENCY_TIMEOUT_MS = 5000

# ---- 探活（任务#133）------------------------------------------------------
# 直测模式下初筛只判「通不通」：单次、不重试（delay_test 失败会 5s→8s 重试，
# 死节点占 13s，这才是「单轮只能测 350 个」的真正成本）。
LIVENESS_TIMEOUT_MS = 5000
LIVENESS_CONCURRENCY = 24

# ---- 实时抓取（任务#133）--------------------------------------------------
# 实测：CI 快照 generated_at 与本地实测时刻相差 3~6 小时（02:16Z 生成、
# 06:05Z 才测），1137 个候选只过 3 个（0.26%）。免费节点寿命以小时计，
# 测一份放凉了的名单，产出必然趋近于零。
# 打开后本地轮次自己抓官方源（raw.githubusercontent 直连实测可用），
# 用实时节点替换快照；抓取失败自动退回快照，行为与修复前一致。
LIVE_FETCH_ENABLED = True
LIVE_PER_SOURCE = 200
# 2026-11-20：实时抓取与 CI 池合并取样（而非二选一）。
# 旧实现拿到 CI 池就丢弃本机实时抓取的 1198 个新节点，导致今早新增的
# 非欧源永远进不了测试集。打开后两个通道合并、去重后一起取样，新源靠
# t=0 保底名额获得探索机会。设 False 回退到旧的"CI 池优先"行为。
LIVE_MERGE_WITH_POOL = True
# 实时抓取总时限（秒）：一个源黑洞化不能拖死整轮。
# 任务#138 上调 90 → 150：现在每个源有 3 个通道（raw/jsDelivr×2），
# 单源最坏 45s，14 个源在 8 并发下需要约两批。90s 会让第二批被截断，
# 实测出现过「14 个源只剩 1 个有产出」。
LIVE_FETCH_BUDGET_S = 150

# ---- CI 候选池（任务#140，2026-11-20）-------------------------------------
# 职责切分：抓源与初选在 GitHub Actions（海外网络，raw 与各订阅源都是一等
# 公民），实测在本机（国内真实可用性）。混在一台机器上做的后果是：本机抓
# raw 十次有两三次失败，于是「源没内容」和「源我这边连不上」不可区分，源
# 评估被网络噪声污染，越评越窄。
#
# 本机优先消费 CI 构建的 pool.json；只有拿不到、或池子太旧时才降级自抓，
# 并且必须显式打警告——降级是应急，不能悄悄变成常态。
POOL_RELEASE_TAG = "pool"
POOL_FILE = "pool.json"
POOL_MAX_AGE_H = 4.0        # 超过这个龄期视同不可用（CI 本应每 20 分钟重建）
# 池子超过这个龄期就由本机主动触发一次 CI 重建（2026-11-20）。
# 背景：pool-refresh.yml 的 schedule 在本仓库**一次都没触发过**（gh run list 里
# 全部是 workflow_dispatch），GitHub 的计划任务在高频 cron 下会被大量丢弃。
# 把新鲜度全押在它身上，等于把架构建在不会响的闹钟上。本机自愈：不等待，
# 只用它保证下一轮有新鲜池子。0.75h 比 4h 的失效闸门严格得多，留足提前量。
POOL_TRIGGER_AGE_H = 0.75
# 开机/长时间离线后的首轮：池子 > POOL_MAX_AGE_H 时 pool_keepalive 刚发出重建
# 请求，给 CI 构建（实测 build 17s + upload 3s）+ 本机下载（10~30s）留出时间
# 再启动 cn_probe。2026-11-30 实证：01:00 计划关机、07:30 开机，07:37:42 首轮
# 池龄 5.28h，cn_probe 立即判旧并降级本机自抓（live_only）。该等待只发生在
# 「离线后首轮且池子过旧」，正常轮次为 0；离线时 dispatch 失败最多白等一次。
POOL_STALE_WAIT_S = 90
# 池子缺失/下载失败/龄期未知时的重建触发冷却（2026-11-30）：这些路径以前
# 直接 return，池子永远不会被重建。统一走 dispatch_pool_refresh 后，用冷却
# 防止同一轮里 pool_keepalive 与 load_ci_pool 各触发一次。
POOL_DISPATCH_COOLDOWN_S = 1800
POOL_WORKFLOW = "pool-refresh.yml"
# ---- CI 心跳（2026-11-30）--------------------------------------------------
# daily-update 的 publish job 每轮必写 sub/pending_probe.json，它的龄期就是
# 「CI 那条链还活着吗」的唯一可靠信号。实证断链无人发现：2026-11-30 14:53Z
# 该资产龄期 15.81h（当天 04:17Z/10:17Z 两个定时槽都没响，外部心跳也只成功触发
# 到 22:40Z 那次），而本机小时轮每小时都在跑，却从不读这个信号。
# 阈值依据：6h 节律 + 观测到的最大调度延迟 159min ⇒ 正常上界 8.6h，取 9h 不误报。
CI_HANDOFF_STALE_H = 9.0
# 补触发冷却：daily-update 一轮 ~50min；3h 足够一上午重试两次，又不会在 CI
# 持续失败时把 Actions 队列堆满（concurrency cancel-in-progress=false，
# 堆队列会直接拉长真实恢复时间）。
CI_HANDOFF_COOLDOWN_H = 3.0
DAILY_WORKFLOW = "daily-update.yml"
POOL_SAMPLE_N = 4000        # 单轮从池子里取样多少个进测试集
# 2026-11-20：原为 1400。实测 837 个测试集只用掉 712s/1500s 预算，delay 初筛
# 通过率 12%、其中 70% 能过目标站——产出被「候选量」卡住而不是被判据卡住，
# 故把 CI 池子放宽到 120/源、本机取样上限同步抬到 2600。
# 2026-11-23 21:50：2600 → 4000。实证本轮（池子 0.1h 新鲜）**测试预算用了不到
# 六成却已无货可测**：合并候选 5393，取样 2600，物理去重后 pending 仅剩 1192，
# 测试集 1391/上限 2500，耗时 1560s/2700s。也就是说另 2793 个候选从未被测过，
# 而它们不是重复（去重的 721 个已另计）。产出被「取样名额」卡住，不是被判定卡住。
# 注意：抬高此值不会降低节点质量——进测试集后仍走同一套三级判定；物理去重
# （同机 / 同 /24 上限）照常生效，多出来的名额只会带来新的主机，不会灌重复。
POOL_MIN_PER_SRC = 20       # 小源保底名额：避免被大源按比例挤成 0 而永不验证
# 逐源历史产出率（本机实测口径），用于把测试预算向真能出节点的源倾斜。
SOURCE_YIELD_FILE = "source_yield.json"


# ---- 质量闸门（任务#136，2026-11-19）--------------------------------------
# 实测 32 个已发布节点（延迟 3 次采样 + 1MB 下载 + 三站点）：
#   意大利 ss 10 个 → 9 个可用（延迟 554ms / 177KB/s）
#   德国 vless 6 个 → 0 好用、2 个完全不通（1462ms / 60KB/s）
#   英国 781ms 但仅 21KB/s、加拿大 1057ms 但 0KB/s —— 能连不能动
# 结论：延迟与"能开网页"都测不出「通但不动」，必须实测吞吐。
TARGET_LATENCY_MAX_MS = 1500   # 直测模式的延迟粗筛（原 3000，实测分界 1105ms）
MIN_PUBLISH_KBPS = 64          # 主资产最低速率：够网页与文本 AI
# 质量熔断（任务#140）：线路波动会让同一套代码的产出剧烈摆动——实测 11:25
# 那轮验证集 12 个、11:50 那轮 6 个，差别只在「延迟降级」从 5 个涨到 12 个。
# 若本轮显著少于上一轮已发布集，覆盖等于用差轮换掉好轮。
# 判据用绝对下限而非比例：上一轮可能是「数量多但质量差」的旧版本，
# 按比例会反过来挡住质量改进。
QUALITY_FLOOR_NODES = 8        # 本轮验证集低于此数，且上一轮更多时，不覆盖
THROUGHPUT_BYTES = 1024 * 1024
THROUGHPUT_TIMEOUT_S = 12
MAX_NODES_PER_FAMILY = 12
USER_PROBE_FILE = "user_probe.json"     # 用户本地实测回灌文件
USER_PROBE_MAX_AGE_S = 48 * 3600        # 兼容旧字段（排序用，48h）；过期不参与
USER_PROBE_DEAD_PENALTY = 1.0           # 用户实测失败节点的排序降权（档位惩罚）
# 用户实测失败即「硬否决」：本地连不上的节点，沙箱再快也不该进主资产。
USER_PROBE_DEAD_BLOCK = True
# 任务#116（2026-11-04）：alive / dead 分设有效期，并按 alive 做长效保活。
# 依据：用户实测是地面真相，而节点「能连」通常能维持数周；48h 一刀切会让
# 一周前验证可用的节点全部失忆，订阅内容随之忽多忽少（用户抱怨「数量不稳定」）。
# dead 反而要记得久一些——IP 被风控/封禁后极少自动恢复，14 天内不必重测复活。
USER_PROBE_ALIVE_MAX_AGE_S = 7 * 86400   # alive 证据有效期 7 天
USER_PROBE_DEAD_MAX_AGE_S = 14 * 86400   # dead 硬否决有效期 14 天
# 长效保活：用户判 alive 的节点，本轮测速落入慢档（速度抖动）但延迟仍达标时，
# 保留在主资产——延迟达标说明链路还活着，速度波动不足以判定「不能用」。
# 防误保：延迟测不出（真死）不保活，由下一轮 carryover 复测自然淘汰。
USER_PROBE_ALIVE_KEEP = True
# 任务#119（2026-11-04）：用户验证常驻池。实证两个断点——
#   (a) 22 条 alive 记录只有名字/结论，没有完整代理配置，节点滑出最近两轮
#       订阅后配置永久丢失（从 31 个历史订阅快照 + release 资产共 3248 个
#       节点里也只能精确找回 8 个）；
#   (b) 保活只从 degraded 里挑，而本轮 310 个候选中 294 个在 delay 初筛
#       就被淘汰、根本不在保活视野内；沙箱测不通 ≠ 用户家宽不能用。
# 故建池：alive 且配置可恢复的节点每轮无条件并入主资产，沙箱测速只用于
# 排序与标注，不再越权否决。dead 仍硬否决。
USER_POOL_FILE = "user_verified_pool.json"
USER_POOL_MAX_AGE_S = 30 * 86400    # 池内记录最长保留 30 天
USER_POOL_STALE_S = 7 * 86400       # 超过 7 天标 stale（提示复验），但不自动移出
# 节点库随 release 持久化（任务#119）：原实现只写 /tmp/cn_probe，沙箱一重启
# 就失忆，#117 建的跨轮节点库等于没有持久化。
NODE_LIBRARY_PERSIST = True
# 速度惩罚（任务#114）：沙箱速度与本地存活反向——「先快后断」节点常在
# 临死前出现速率尖峰。速度不再作正向加分项，改为超高速惩罚项。
SPEED_PENALTY_START_KBPS = 2000         # 超过该速率开始惩罚（2MB/s）
SPEED_PENALTY_MAX_KBPS = 8000           # 惩罚饱和点（8MB/s）
# 任务#128：探测尺子换成 cf-204 后，这条线同步收到 1500（旧尺子 3000 的
# 等效值）。也避免「配置写 3000、实际被 min() 压到 1500」这种看不出真相的写法。
AI_PROMOTE_MAX_LATENCY_MS = 1500  # AI 慢档提级的延迟上限（任务#112 设立 3500，
                                  # 任务#116 收紧 1500，任务#117 回调 3000）：
                                  # 1500ms 来自「客户端实测 2646ms 超时」，但沙箱
                                  # RTT≠客户端 RTT；实证 RTT 1839/3297ms 的节点
                                  # 下载 12.9/11.4MB、398/659KB/s，是真快节点。
                                  # 提级上限与主闸门一致（min 取严），由速度把关。
                              # 杜绝两条路径再次分叉。
# 历史真实通过率加成（过去 N 次运行的 real_ok 比率，见 common.update_survival）
# 150 < SURVIVAL_WEIGHT(240)：历史通过率只是「稳健性佐证」，权重低于连续存活天数；
# 且受陈旧守卫约束（survival 停更则归零），避免陈旧记录误导排序。
HISTORY_PASS_RATE_BONUS = 150.0
SURVIVAL_PASS_WINDOW = 7
# ---- survival.json 僵尸记录清理（prune_survival）----
# 见 score.prune_survival：不仅省体积，更修正「陈旧 seen_days 白送长寿加成」
# 的评分隐患（僵尸记录诈尸复活时会立刻继承中断已久的历史加成）。
# 判据 A：last_seen 距今 > 14 天（长期机制；远大于"连续存活"关注尺度
#   MAX_SURVIVAL_DAYS=28 的一半，给周末停机/调度抖动留足容错，宁留勿删）。
SURVIVAL_PRUNE_IDLE_DAYS = 14
# 判据 B：已中断（streak=0 且非当日）且 seen_days ≤ 此值（项目早期数据仅
#   数天、判据 A 尚不触发时启用）。取 2：出现 1–2 天即消失 = 无历史厚度。
SURVIVAL_PRUNE_ZOMBIE_SEEN_MAX = 2
# 高价值豁免：seen_days ≥ 此值的节点无论多久未出现都保留（历史有长期价值）。
SURVIVAL_PRUNE_KEEP_SEEN = 3

# 指纹计算时忽略的易变字段：改名不影响节点身份；latency/history 是运行期数据。
FINGERPRINT_IGNORE_KEYS = {"name", "latency", "history"}

# transport network 合法性（mihomo/FlClash 可加载的值）；别名见 NETWORK_ALIASES。
VALID_NETWORKS = {"tcp", "ws", "http", "h2", "grpc"}
NETWORK_ALIASES = {"raw": "tcp"}  # Xray 新命名 -> mihomo 等价值
