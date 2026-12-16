# proxysub 健康报告

更新时间：2026-12-16 07:36 UTC
运行模式：**mihomo**

## 概览

- 最终节点：**239**（合规 156，高风险隔离 83）
- 真实拨测通过率：**24.8%**（353/1421）
- TCP 存活：9688 | 正式源 44 个 | 候选源 35 个

## 协议分布

| 协议 | 数量 |
|---|---|
| VLESS-Reality | 107 |
| Trojan | 45 |
| Hysteria2 | 43 |
| VLESS-TLS | 22 |
| Anytls | 19 |
| Ss | 2 |
| Hysteria | 1 |

## 区域分布

| 区域 | 数量 |
|---|---|
| 🌐 其他 | 60 |
| 🇭🇰 香港 | 37 |
| 🇯🇵 日本 | 35 |
| 🇸🇬 新加坡 | 30 |
| 🇺🇸 美国 | 30 |
| 🇰🇷 韩国 | 20 |
| 🇹🇼 台湾 | 19 |
| 🇬🇧 英国 | 8 |

## 源贡献 Top 10（正式源）

| 源 | 真实通过 | 独有存活 | 存活 |
|---|---|---|---|
| `Barabama/FreeNodes` | 130 | 1002 | 1477 |
| `guhaoxin123/dsh-vpn` | 107 | 90 | 431 |
| `SoliSpirit/v2ray-configs` | 92 | 61 | 367 |
| `yy1588133/proxy-pool` | 90 | 36 | 404 |
| `FlyingDashie/Free-node-autotest` | 89 | 100 | 233 |
| `Au1rxx/free-vpn-subscriptions` | 81 | 600 | 923 |
| `Au1rxx/free-vpn-subscriptions` | 81 | 56 | 407 |
| `wzmwayne/proxy-node` | 71 | 333 | 1134 |
| `mahdibland/V2RayAggregator` | 71 | 239 | 393 |
| `guhaoxin123/dsh-vpn` | 71 | 87 | 442 |

## 警告

- 淘汰源 `https://raw.githubusercontent.com/Leechuihui/FreeHarbor/main/clients/clash.yaml`：consecutive_failures:4
- 可疑源结构：bily1258-design: template_cluster:786c671e:104.16.10.0/24(11/22); Ruk1ng001: template_cluster:e67f6d48:202.50.253.0/24(44/44); Au1rxx: template_cluster:e67f6d48:82.38.31.0/24(52/99),template_cluster:fbc280a6:118.253.167.0/24(49/49),template_cluster:585a0253:45.67.201.0/24(105/156),template_cluster:5482e58f:42.51.25.0/24(40/40),template_cluster:6961396e:171.15.37.0/24(29/29); Z-ikko: template_cluster:60254274:149.88.106.0/24(12/24),template_cluster:643ae119:196.198.111.0/24(24/24),template_cluster:5ede7f2c:144.31.171.0/24(24/24); barry-far: template_cluster:99fa1b6e:45.144.112.0/24(28/53),template_cluster:d54e5f23:45.145.56.0/24(22/22),template_cluster:5ede7f2c:144.31.171.0/24(32/32),template_cluster:f9e76285:90.98.53.0/24(16/20),template_cluster:585a0253:157.254.38.0/24(33/37),template_cluster:d805f36d:212.80.221.0/24(22/24),template_cluster:8b4648d2:199.232.78.0/24(14/22),template_cluster:579bad72:89.39.208.0/24(34/39),template_cluster:904bc21c:130.78.23.0/24(21/21),template_cluster:27cdea14:185.121.179.0/24(69/69),template_cluster:2bafc821:104.164.82.0/24(16/28),template_cluster:643ae119:196.198.111.0/24(46/46),template_cluster:082fdf0a:83.243.86.0/24(31/31); SoliSpirit: template_cluster:99fa1b6e:169.40.42.0/24(40/55),template_cluster:579bad72:89.39.208.0/24(18/21),template_cluster:27cdea14:185.121.179.0/24(20/20),template_cluster:643ae119:196.198.111.0/24(25/25)
