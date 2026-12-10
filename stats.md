# proxysub 健康报告

更新时间：2026-12-10 20:09 UTC
运行模式：**mihomo**

## 概览

- 最终节点：**220**（合规 120，高风险隔离 100）
- 真实拨测通过率：**24.9%**（300/1205）
- TCP 存活：6663 | 正式源 38 个 | 候选源 4 个

## 协议分布

| 协议 | 数量 |
|---|---|
| VLESS-Reality | 123 |
| Hysteria2 | 60 |
| Trojan | 15 |
| Anytls | 14 |
| VLESS-TLS | 5 |
| Ss | 3 |

## 区域分布

| 区域 | 数量 |
|---|---|
| 🌐 其他 | 60 |
| 🇯🇵 日本 | 35 |
| 🇭🇰 香港 | 30 |
| 🇸🇬 新加坡 | 30 |
| 🇺🇸 美国 | 30 |
| 🇹🇼 台湾 | 17 |
| 🇰🇷 韩国 | 10 |
| 🇬🇧 英国 | 8 |

## 源贡献 Top 10（正式源）

| 源 | 真实通过 | 独有存活 | 存活 |
|---|---|---|---|
| `Au1rxx/free-vpn-subscriptions` | 67 | 100 | 479 |
| `Au1rxx/free-vpn-subscriptions` | 66 | 475 | 752 |
| `FlyingDashie/Free-node-autotest` | 66 | 94 | 234 |
| `Au1rxx/free-vpn-subscriptions` | 62 | 32 | 311 |
| `freenodess/freenodess` | 57 | 82 | 486 |
| `VPN-Subcription-Links/ClashX-V2Ray-TopFreeProxy` | 38 | 656 | 1171 |
| `yy1588133/proxy-pool` | 34 | 158 | 440 |
| `Leechuihui/FreeHarbor` | 32 | 158 | 242 |
| `OgdenThomas/freesub` | 29 | 106 | 120 |
| `https://git.io/emzclash` | 21 | 0 | 246 |

## 警告

- 淘汰源 `https://raw.githubusercontent.com/zueston/proxy-hub/main/out/clash.yaml`：zero_unique_contribution:16runs
- 淘汰源 `https://raw.githubusercontent.com/zueston/proxy-hub/main/out/proxies_only.yaml`：zero_unique_contribution:16runs
- 可疑源结构：bily1258-design: template_cluster:786c671e:104.16.10.0/24(11/22); Ruk1ng001: template_cluster:e67f6d48:202.50.253.0/24(39/46); Au1rxx: template_cluster:e67f6d48:82.38.31.0/24(50/94),template_cluster:fbc280a6:118.253.167.0/24(28/28),template_cluster:3b58884b:45.67.201.0/24(13/23),template_cluster:5482e58f:42.51.25.0/24(21/21); Au1rxx: template_cluster:e67f6d48:82.38.31.0/24(48/87); Z-ikko: template_cluster:53dff80f:5.23.53.0/24(28/28),template_cluster:24715a46:104.20.0.0/24(15/25); zueston: template_cluster:afb8e2bc:57.129.130.0/24(15/21); zueston: template_cluster:afb8e2bc:57.129.130.0/24(15/21)
