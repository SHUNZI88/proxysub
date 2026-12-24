# proxysub 健康报告

更新时间：2026-12-24 21:40 UTC
运行模式：**mihomo**

## 概览

- 最终节点：**209**（合规 142，高风险隔离 67）
- 真实拨测通过率：**34.8%**（429/1233）
- TCP 存活：12681 | 正式源 40 个 | 候选源 2 个

## 协议分布

| 协议 | 数量 |
|---|---|
| VLESS-Reality | 106 |
| Trojan | 38 |
| Hysteria2 | 34 |
| VLESS-TLS | 17 |
| Anytls | 10 |
| Ss | 4 |

## 区域分布

| 区域 | 数量 |
|---|---|
| 🌐 其他 | 60 |
| 🇯🇵 日本 | 35 |
| 🇸🇬 新加坡 | 30 |
| 🇺🇸 美国 | 30 |
| 🇭🇰 香港 | 24 |
| 🇹🇼 台湾 | 14 |
| 🇰🇷 韩国 | 8 |
| 🇬🇧 英国 | 8 |

## 源贡献 Top 10（正式源）

| 源 | 真实通过 | 独有存活 | 存活 |
|---|---|---|---|
| `guhaoxin123/dsh-vpn` | 137 | 940 | 2186 |
| `Barabama/FreeNodes` | 86 | 1171 | 2632 |
| `guhaoxin123/dsh-vpn` | 84 | 806 | 2160 |
| `Au1rxx/free-vpn-subscriptions` | 75 | 511 | 773 |
| `SoliSpirit/v2ray-configs` | 67 | 84 | 705 |
| `Au1rxx/free-vpn-subscriptions` | 67 | 22 | 296 |
| `yy1588133/proxy-pool` | 56 | 6 | 486 |
| `wzmwayne/proxy-node` | 43 | 1712 | 2603 |
| `chengaopan/AutoMergePublicNodes` | 43 | 6 | 263 |
| `FlyingDashie/Free-node-autotest` | 42 | 57 | 211 |

## 警告

- 淘汰源 `https://raw.githubusercontent.com/mfuu/v2ray/master/sub`：zero_real_ok:4runs
- 可疑源结构：Au1rxx: template_cluster:e67f6d48:82.38.31.0/24(50/84),template_cluster:fbc280a6:118.253.167.0/24(58/58),template_cluster:3b58884b:45.67.201.0/24(17/23),template_cluster:585a0253:45.67.201.0/24(126/194),template_cluster:5482e58f:42.51.25.0/24(43/43),template_cluster:6961396e:171.15.37.0/24(31/31); bily1258-design: template_cluster:786c671e:104.16.10.0/24(11/22); mfuu: template_cluster:2593fa38:104.18.152.0/24(11/20); haiwanai: shared_cred:97/146; mehrdadmb2: shared_cred:187/293; wzmwayne: template_cluster:e2c16497:173.232.182.0/24(33/65),template_cluster:a3ad85d7:137.175.82.0/24(12/22),template_cluster:13eb7143:137.175.82.0/24(23/30); __channel_nodes__: shared_cred:190/221
