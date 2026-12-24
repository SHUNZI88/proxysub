# proxysub 健康报告

更新时间：2026-12-24 02:58 UTC
运行模式：**mihomo**

## 概览

- 最终节点：**207**（合规 145，高风险隔离 62）
- 真实拨测通过率：**45.1%**（531/1178）
- TCP 存活：12532 | 正式源 41 个 | 候选源 2 个

## 协议分布

| 协议 | 数量 |
|---|---|
| VLESS-Reality | 80 |
| VLESS-TLS | 51 |
| Trojan | 48 |
| Anytls | 13 |
| Hysteria2 | 11 |
| Ss | 4 |

## 区域分布

| 区域 | 数量 |
|---|---|
| 🌐 其他 | 60 |
| 🇯🇵 日本 | 35 |
| 🇭🇰 香港 | 30 |
| 🇺🇸 美国 | 30 |
| 🇸🇬 新加坡 | 21 |
| 🇹🇼 台湾 | 18 |
| 🇬🇧 英国 | 8 |
| 🇰🇷 韩国 | 5 |

## 源贡献 Top 10（正式源）

| 源 | 真实通过 | 独有存活 | 存活 |
|---|---|---|---|
| `wzmwayne/proxy-node` | 160 | 1706 | 2571 |
| `guhaoxin123/dsh-vpn` | 132 | 515 | 1648 |
| `guhaoxin123/dsh-vpn` | 103 | 541 | 1617 |
| `Au1rxx/free-vpn-subscriptions` | 91 | 33 | 696 |
| `bily1258-design/beimi` | 83 | 926 | 1561 |
| `FlyingDashie/Free-node-autotest` | 81 | 116 | 261 |
| `Barabama/FreeNodes` | 73 | 1063 | 2128 |
| `freenodess/freenodess` | 73 | 42 | 720 |
| `SoliSpirit/v2ray-configs` | 57 | 82 | 701 |
| `yy1588133/proxy-pool` | 54 | 5 | 494 |

## 警告

- 淘汰源 `https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/Best-Results/sub.txt`：consecutive_failures:4
- 可疑源结构：ermaozi: template_cluster:3391c6df:152.175.12.0/24(33/33); bily1258-design: template_cluster:786c671e:104.16.10.0/24(11/22); Au1rxx: template_cluster:e67f6d48:82.38.31.0/24(50/85),template_cluster:fbc280a6:118.253.167.0/24(59/59),template_cluster:3b58884b:45.67.201.0/24(17/23),template_cluster:585a0253:45.67.201.0/24(122/181),template_cluster:5482e58f:42.51.25.0/24(43/43),template_cluster:6961396e:171.15.37.0/24(29/29); mfuu: template_cluster:2593fa38:104.18.152.0/24(11/20); haiwanai: shared_cred:83/124; mehrdadmb2: shared_cred:162/263; VPN-Subcription-Links: template_cluster:3391c6df:152.175.12.0/24(20/20); wzmwayne: template_cluster:e2c16497:173.232.182.0/24(33/65),template_cluster:13eb7143:137.175.82.0/24(22/35); __channel_nodes__: shared_cred:107/175
