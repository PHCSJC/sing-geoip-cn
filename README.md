# sing-geoip-cn

自动更新的 [sing-box](https://github.com/SagerNet/sing-box) `geoip-cn` 规则集，**仅含 IPv4**。

在 [alecthw/mmdb_china_ip_list](https://github.com/alecthw/mmdb_china_ip_list) 使用的 5 个公开源基础上，补充 **APNIC 官方 CN 分配表** 与 **IPdeny CN zone**，保留 `clang.cn` 交叉过滤（不纳入中资海外节点大段），去重合并后编译为 sing-box 原生二进制格式 `.srs`。

## 文件

| 文件 | 说明 |
|---|---|
| `dist/geoip-cn.srs` | sing-box 二进制规则集（约 `24 KB`） |
| `dist/geoip-cn.txt` | 纯文本 CIDR 列表，一行一条 |
| `dist/version` | 构建时间戳（UTC, YYYYMMDDHHMM） |

当前规模（版本 `202612300320`）：**`6,486` 条 CIDR / `357,206,567` 个 IPv4**。

**固定下载地址：**

```
https://raw.githubusercontent.com/PHCSJC/sing-geoip-cn/main/dist/geoip-cn.srs
https://cdn.jsdelivr.net/gh/PHCSJC/sing-geoip-cn@main/dist/geoip-cn.srs
```

## 数据来源

仅取 IPv4：

| 来源 | 文件 | 策略 |
|---|---|---|
| [17mon/china_ip_list](https://github.com/17mon/china_ip_list) | `china_ip_list.txt` | `trusted`（缺失即中止构建） |
| [metowolf/iplist](https://github.com/metowolf/iplist)（纯真 CN） | `data/special/china.txt` | `trusted` |
| [ispip.clang.cn](https://ispip.clang.cn)（Clang.CN） | `all_cn.txt` | `clang`（交叉过滤，防海外误判） |
| [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) | `ip-lists/china.txt` | `trusted` |
| [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) | `Cloud/CloudCN/CloudCN.list` | `trusted` |
| [APNIC delegated](https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest) | `CN\|ipv4` | `optional_trusted`（补漏真大陆段） |
| [ipdeny.com](https://www.ipdeny.com/ipblocks/data/countries/cn.zone) | `countries/cn.zone` | `optional_trusted`（补漏真大陆段） |

> `alecthw` 早期提到的 `ali AS37963` 已停用，本仓库同样不收录。

## 安全断言与回归校验

`build.py` 与 GitHub Actions 每次发布前都会执行校验，任一失败即中止发布：

- **总量与段数护栏**：`3.0 亿 <= IPv4 总数 <= 4.5 亿`，且 `CIDR >= 5,000`。
- **国内基准（必须命中 `MUST_HIT`）**：`119.29.29.29`、`223.5.5.5`、`110.242.69.21` 等。
- **国外/代理回归黑名单（严禁命中 `MUST_MISS`）**：`1.1.1.1`、`8.8.8.8`、`9.9.9.9`、Cloudflare / Google / GitHub / BBC 代表性 IP，以及 Clang.CN 历史误判 IP（`162.222.90.70`、`5.255.61.1`、`31.222.234.1`、`77.216.50.1`、`94.118.188.1`），防止上游出错导致国外 IP 被误判直连。

## 用法

### 远程自动更新（推荐）

sing-box 1.14+ 用 `http_clients`：

```json
{
  "http_clients": [
    { "tag": "rs-client" }
  ],
  "route": {
    "default_http_client": "rs-client",
    "rule_set": [
      {
        "type": "remote",
        "tag": "geoip-cn",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/PHCSJC/sing-geoip-cn/main/dist/geoip-cn.srs",
        "update_interval": "1d",
        "http_client": "rs-client"
      }
    ],
    "rules": [
      { "action": "sniff" },
      { "protocol": "dns", "action": "hijack-dns" },
      { "ip_is_private": true, "outbound": "direct" },
      { "rule_set": "proxy-domain", "outbound": "proxy" },
      { "action": "resolve" },
      { "rule_set": "geoip-cn", "outbound": "direct" }
    ],
    "final": "proxy"
  }
}
```

## 构建与更新

无第三方依赖，仅 Python 标准库：

```bash
python3 build.py
sing-box rule-set compile cache/rule-set-src.json -o dist/geoip-cn.srs
```

GitHub Actions **每天 03:00 UTC（北京时间 11:00）** 自动构建并提交到 `dist/`（也可手动 `workflow_dispatch`）。

## 注意

- **仅 IPv4**。如需 IPv6 请改 `build.py` 中的 `if net.version != 4: continue`。
- 定位是尽量补齐中国大陆 IPv4（不主动引入 `blackmatrix7/ChinaIPs` 等大批量腾讯云/阿里云海外节点段）。
- 少量历史段（如 `161.120.0.0/16`、`CloudCN`）来自上游 `trusted` 源。

## License

数据来自上述公开项目，遵循各自许可证。本仓库脚本为 MIT。
