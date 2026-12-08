# `wb-dscp-patch.sh` 使用说明

给 OpenWrt / iStoreOS 旁路由上的 **`momo`（`sing-box 1.14.x`）** 打补丁，配合 `sub-momofake.json` 及手机/PC 端的 `DSCP = 4` 标记，实现 **「保留 FakeIP 模式的同时，直通应用 100% 纯直连、不泄露代理 IP、不割裂」**。

---

## 1. 解决什么问题？

1. **FakeIP 反查强制直连**：
   - 当手机/PC 直通应用（带 `DSCP 4`）访问未命中 `cn` 规则集的域名而拿到旁路由下发的 FakeIP（`198.19.0.0/16`、`2001:2::/48`）时，原有 `momo` 规则会把它送进 `:7890` 走代理；
   - 本补丁会在 `nftables` 中将 **`DSCP 4 + FakeIP`** 的流量精准拐进 `sing-box` 的专用直连入站：
     - TCP → `redirect :7892`（`dscp-in`）
     - UDP → `tproxy :7893`（`dscp-udp-in`，含独立 `fwmark 0x82/0xff -> table 82` 策略路由与 `/etc/rc.local` 持久化，避开 `momo` 重启清理的 `table 80`/`81`）
   - `sing-box` 反查 FakeIP 对应的原始域名，直接经 `直连`（阿里 DoH 解析）走宽带直出。
2. **自动修复 OpenWrt `nftables v1.1.6` IPv6 DSCP 字节序 Bug**：
   - `x86_64` 小端序下 `ip6 dscp @bypass_dscp` 命名集合匹配存在上游字节序 Bug（永远 0 命中）；
   - 本脚本在打补丁时会将 `:7892`/`:7893` 及 `momo` 原有的 `ip6 dscp @bypass_dscp` 自动替换为内联匿名集合 `ip6 dscp { {{ join(', ', bypass_dscp) }} }`，确保 IPv6 双栈生效。

---

## 2. 前置条件（务必确认）

1. **使用同目录的 `sub-momofake.json` 模板**，确保 `sing-box` 配置包含：
   - 入站：`dscp-in`（`redirect :7892`）与 `dscp-udp-in`（`tproxy :7893`）
   - 路由首部：`{"inbound": ["dscp-in", "dscp-udp-in"], "outbound": "直连"}`
   - 出站 `直连` 带有 `"domain_resolver": "ali"` 且 `dns.reverse_mapping: true`
2. **`momo` 已配置绕过 DSCP**：`uci get momo.proxy.bypass_dscp` 包含 `4`。
3. **单臂旁路由（与主路由同网段）务必在旁路由 LAN 口开启 IPv4 + IPv6 动态伪装**：
   ```sh
   uci set firewall.@zone[0].masq='1'
   uci set firewall.@zone[0].masq6='1'
   uci commit firewall
   /etc/init.d/firewall reload
   ```
   > 若主路由开启了硬件加速（如 MT7981 `mtkhnat`），旁路由 LAN 不开 `masq`/`masq6` 会导致直通流量形成非对称三角路由，大图和网页加载 50–80KB 后卡死超时。

---

## 3. 快速安装与常用命令

在旁路由 SSH 中执行（支持幂等重复运行，修改模板前会自动备份并做 `utpl` + `nft -c` 语法校验，失败自动回滚）：

```sh
# 1. 下载脚本（国内可加 https://gh-proxy.com/ 前缀）
curl -fsSL -o /root/wb-dscp-patch.sh   https://gh-proxy.com/https://raw.githubusercontent.com/qwb332/singboxrule/main/config/singbox/1.14.x/wb-dscp-patch.sh
chmod +x /root/wb-dscp-patch.sh

# 2. 打补丁（改模板 + 热插实时 nft + 补策略路由 + 写 rc.local，不中断现有连接）
sh /root/wb-dscp-patch.sh
```

### 常用维护参数

| 命令 | 说明 |
| :--- | :--- |
| `sh /root/wb-dscp-patch.sh --status` | 查看模板补丁、实时 `nft` 命中计数、策略路由与 `7892`/`7893` 监听状态 |
| `sh /root/wb-dscp-patch.sh --reload` | 打补丁并完整重载 `momo`（会短暂断网几秒） |
| `sh /root/wb-dscp-patch.sh --force --reload` | 剥除旧补丁后重新应用并重载（例如升级脚本后） |
| `sh /root/wb-dscp-patch.sh --route-only` | 仅补齐 UDP `tproxy` 策略路由与 `rc.local` |
| `sh /root/wb-dscp-patch.sh --rollback` | 一键完全撤销补丁（还原模板、重载 `momo`、清理路由与 `rc.local`） |

---

## 4. 何时需要重新运行？

- **日常使用 / 重启旁路由 / 重载 `momo`**：**无需再次运行**（规则已持久化在 `/etc/momo/ucode/hijack.ut` 与 `/etc/rc.local`）。
- **升级 `momo` 软件包后**：`opkg` 更新会覆盖 `/etc/momo/ucode/hijack.ut`，重新执行一次 `sh /root/wb-dscp-patch.sh --reload` 即可一键恢复。
