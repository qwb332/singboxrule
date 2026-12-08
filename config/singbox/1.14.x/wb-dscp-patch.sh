#!/bin/sh
# ============================================================
# wb-dscp-patch.sh  —  给 momo 的 DSCP 直通补「fake-ip 强制直连」通道
#
# 原理：
#   手机端给直通应用的包打 DSCP=4；
#   momo 原有规则：dscp=4 且目标不是 fake-ip  ->  counter return（内核直连）
#                 dscp=4 且目标是 fake-ip     ->  落入 redirect :7890（走代理）
#   本补丁在原有 return 规则之前插入：
#     tcp + dscp=4 + fake-ip -> redirect :7892  (sing-box dscp-in      -> 直连)
#     udp + dscp=4 + fake-ip -> tproxy   :7893  (sing-box dscp-udp-in  -> 直连)
#   sing-box 用 fake-ip 反查域名，再由「直连」出站的 domain_resolver 解析真实 IP。
#
#   另外，关于「内核 RST 会漏进 :7890」的说法已实测证伪：
#   nft 的 nat 链（dstnat）只处理每个连接的首包，RST 属后续包，不进 nat 链，
#   因此它天然沿用首包的判决（直通即直连发出），没有泄漏。
#   仅当 momo 的 tcp_mode 改成 tproxy（filter 链）时才需要 --with-rst，
#   届时用 connmark 0x4d 精确标记直通连接，只放行这些连接的 RST。
#   默认不启用，避免写入永不命中的规则。
#
# 特性：
#   * 幂等，可重复执行（已打过补丁会跳过模板改动）
#   * 模板改完先离线渲染 + nft 语法校验，校验失败自动回滚
#   * 实时规则用 nft insert 热插，不中断现有连接；--reload 才完整重载 momo
#   * UDP tproxy 需要的策略路由一并补齐，并写入 /etc/rc.local 持久化
#
# 用法：
#   wb-dscp-patch.sh               打补丁（模板 + 实时 nft + 路由表 + rc.local）
#   wb-dscp-patch.sh --reload      打补丁后完整重载 momo（会短暂断网）
#   wb-dscp-patch.sh --route-only  只补路由表（不碰模板和 nft）
#   wb-dscp-patch.sh --status      查看当前状态（不做修改）
#   wb-dscp-patch.sh --rollback    撤销（模板、实时规则、路由表、rc.local）
#   wb-dscp-patch.sh --force       忽略已有标记，先剥掉旧补丁再重打
#   wb-dscp-patch.sh --with-rst    追加 RST/connmark 规则（仅 tcp_mode=tproxy 时需要）
# ============================================================

set -u

HIJACK=/etc/momo/ucode/hijack.ut
UTPL=/usr/bin/utpl
MOMO_INIT=/etc/init.d/momo
RCLOCAL=/etc/rc.local

TCP_PORT=7892
UDP_PORT=7893
TMARK=0x82
TMASK=0xff
TTABLE=82
TPREF=1026
# connmark：标记「直通且非 fake-ip」的 TCP 连接，用于放行其内核 RST
RSTMARK=0x0000004d

TAG_ON='# >>> wb-dscp-patch'
TAG_OFF='# <<< wb-dscp-patch'

MODE=patch
FORCE=0
RELOAD=0
RST_ENABLE=0
for a in "$@"; do
	case "$a" in
		--route-only) MODE=route ;;
		--status)     MODE=status ;;
		--rollback)   MODE=rollback ;;
		--reload)     RELOAD=1 ;;
		--force)      FORCE=1 ;;
		--with-rst)   RST_ENABLE=1 ;;
		-h|--help)    sed -n '2,32p' "$0"; exit 0 ;;
		*) echo "未知参数: $a" >&2; exit 2 ;;
	esac
done

TMP=$(mktemp -d /tmp/wbdscp.XXXXXX) || exit 1
trap 'rm -rf "$TMP"' EXIT INT TERM

log()  { echo "[wb-dscp] $*"; }
warn() { echo "[wb-dscp] 警告: $*" >&2; }
die()  { echo "[wb-dscp] 失败: $*" >&2; exit 1; }

# ---------------- 状态检查 ----------------
show_status() {
	echo "=== 模板 ==="
	if [ -f "$HIJACK" ]; then
		if grep -qF "$TAG_ON" "$HIJACK"; then
			echo "  hijack.ut: 已打补丁（$(grep -cF "$TAG_ON" "$HIJACK") 处）"
		else
			echo "  hijack.ut: 未打补丁"
		fi
	else
		echo "  hijack.ut: 不存在"
	fi

	echo "=== 实时 nft ==="
	nft list chain inet momo dstnat 2>/dev/null | grep -F "redirect to :$TCP_PORT" \
		|| echo "  dstnat: 无 :$TCP_PORT 规则"
	nft list chain inet momo mangle_prerouting_lan 2>/dev/null | grep -F "tproxy ip to :$UDP_PORT" \
		|| echo "  mangle_prerouting_lan: 无 :$UDP_PORT 规则"
	if [ "$RST_ENABLE" = 1 ]; then
		nft list chain inet momo dstnat 2>/dev/null | grep -F "ct mark set $RSTMARK" \
			|| echo "  dstnat: 无 connmark 标记规则"
		nft list chain inet momo dstnat 2>/dev/null | grep -F "tcp flags rst ct mark $RSTMARK" \
			|| echo "  dstnat: 无 RST 放行规则"
	else
		if nft list chain inet momo dstnat 2>/dev/null | grep -qF "ct mark set $RSTMARK"; then
			echo "  dstnat: 存在遗留 connmark/RST 规则（redirect 模式下不会命中，可加 --force 清理）"
		else
			echo "  dstnat: 未启用 RST 处理（redirect 模式无需）"
		fi
	fi

	echo "=== 策略路由 ==="
	ip rule show | grep -F "fwmark $TMARK/$TMASK" || echo "  ipv4 rule: 缺失"
	ip route show table "$TTABLE" 2>/dev/null | grep '^local' || echo "  table $TTABLE: 缺失"
	ip -6 rule show 2>/dev/null | grep -F "fwmark $TMARK/$TMASK" || echo "  ipv6 rule: 缺失"
	ip -6 route show table "$TTABLE" 2>/dev/null | grep '^local' || echo "  ipv6 table $TTABLE: 缺失"

	echo "=== 监听端口 ==="
	netstat -lntu 2>/dev/null | grep -E ":($TCP_PORT|$UDP_PORT)" || echo "  7892/7893 未监听（配置里还没加入站？）"

	echo "=== 命中计数（跑一下直通应用再看这里） ==="
	nft list chain inet momo dstnat 2>/dev/null | grep -oE 'counter packets [0-9]+ bytes [0-9]+ redirect to :7892' | head -2
	nft list chain inet momo mangle_prerouting_lan 2>/dev/null | grep -oE 'counter packets [0-9]+ bytes [0-9]+ meta mark set [^ ]+ tproxy ip to :7893' | head -2
	nft list chain inet momo dstnat 2>/dev/null | grep -oE 'counter packets [0-9]+ bytes [0-9]+ ct mark set 0x0*4d' | head -2
	nft list chain inet momo dstnat 2>/dev/null | grep -oE 'counter packets [0-9]+ bytes [0-9]+ return' | head -2
}

# ---------------- 策略路由 ----------------
ensure_routes() {
	if ip rule show | grep -qF "fwmark $TMARK/$TMASK"; then
		log "ipv4 rule 已存在"
	else
		ip rule add fwmark "$TMARK/$TMASK" lookup "$TTABLE" pref "$TPREF" \
			&& log "ipv4 rule 已添加: fwmark $TMARK/$TMASK -> table $TTABLE (pref $TPREF)"
	fi

	if ip route show table "$TTABLE" 2>/dev/null | grep -q '^local'; then
		log "table $TTABLE 本地路由已存在"
	else
		ip route add local default dev lo table "$TTABLE" \
			&& log "table $TTABLE 已添加: local default dev lo"
	fi

	if ip -6 rule show 2>/dev/null | grep -qF "fwmark $TMARK/$TMASK"; then
		log "ipv6 rule 已存在"
	else
		ip -6 rule add fwmark "$TMARK/$TMASK" lookup "$TTABLE" pref "$TPREF" 2>/dev/null \
			&& log "ipv6 rule 已添加"
	fi

	if ip -6 route show table "$TTABLE" 2>/dev/null | grep -q '^local'; then
		log "ipv6 table $TTABLE 本地路由已存在"
	else
		ip -6 route add local default dev lo table "$TTABLE" 2>/dev/null \
			&& log "ipv6 table $TTABLE 已添加"
	fi
}

drop_routes() {
	ip rule del fwmark "$TMARK/$TMASK" lookup "$TTABLE" pref "$TPREF" 2>/dev/null && log "ipv4 rule 已删除"
	ip route del local default dev lo table "$TTABLE" 2>/dev/null && log "table $TTABLE 路由已删除"
	ip -6 rule del fwmark "$TMARK/$TMASK" lookup "$TTABLE" pref "$TPREF" 2>/dev/null && log "ipv6 rule 已删除"
	ip -6 route del local default dev lo table "$TTABLE" 2>/dev/null && log "ipv6 table $TTABLE 路由已删除"
}

# ---------------- rc.local 持久化 ----------------
persist_rclocal() {
	[ -f "$RCLOCAL" ] || return 0
	if grep -qF "$TAG_ON" "$RCLOCAL"; then
		if [ "$FORCE" = 0 ] && grep -qF "lookup $TTABLE" "$RCLOCAL"; then
			log "rc.local 已包含持久化片段 (table $TTABLE)"
			return 0
		fi
		unpersist_rclocal
	fi
	cat > "$TMP/rclocal.txt" <<EOF
$TAG_ON (UDP tproxy 策略路由，勿删)
ip rule show | grep -q 'fwmark $TMARK/$TMASK' || ip rule add fwmark $TMARK/$TMASK lookup $TTABLE pref $TPREF
ip route show table $TTABLE 2>/dev/null | grep -q '^local' || ip route add local default dev lo table $TTABLE
ip -6 rule show | grep -q 'fwmark $TMARK/$TMASK' || ip -6 rule add fwmark $TMARK/$TMASK lookup $TTABLE pref $TPREF
ip -6 route show table $TTABLE 2>/dev/null | grep -q '^local' || ip -6 route add local default dev lo table $TTABLE
$TAG_OFF
EOF
	awk -v blk="$TMP/rclocal.txt" '
		BEGIN { while ((getline l < blk) > 0) b = b l "\n"; d = 0 }
		{ if (!d && $0 ~ /^[ \t]*exit[ \t]+0[ \t]*$/) { printf "%s", b; d = 1 } print }
		END { if (!d) printf "%s", b }
	' "$RCLOCAL" > "$TMP/rc.new" && cat "$TMP/rc.new" > "$RCLOCAL" \
		&& log "rc.local 已写入持久化片段"
}

unpersist_rclocal() {
	[ -f "$RCLOCAL" ] || return 0
	grep -qF "$TAG_ON" "$RCLOCAL" || return 0
	awk -v on="$TAG_ON" -v off="$TAG_OFF" '
		index($0, on) { skip = 1 }
		skip == 0 { print }
		index($0, off) { skip = 0 }
	' "$RCLOCAL" > "$TMP/rc.new" && cat "$TMP/rc.new" > "$RCLOCAL" \
		&& log "rc.local 已移除持久化片段"
}

# ---------------- 模板补丁 ----------------
# 剥掉旧补丁块（从 >>> 到 <<< 整段）
strip_blocks() {
	awk -v on="$TAG_ON" -v off="$TAG_OFF" '
		index($0, on) { skip = 1 }
		skip == 0 { print }
		index($0, off) { skip = 0 }
	' "$1"
}

# 生成待插入的规则块（保留 utpl 模板语法）
# 默认两块（TCP redirect / UDP tproxy）；RST_ENABLE=1 时追加 connmark 与 RST 放行
make_blocks() {
	cat > "$TMP/tcp.nft" <<'EOF'
		# >>> wb-dscp-patch
		{% if (fake_ip_range): %}
		meta l4proto tcp ip dscp @bypass_dscp ip daddr {{ fake_ip_range }} counter redirect to :7892
		{% endif %}
		{% if (fake_ip6_range && length(bypass_dscp) > 0): %}
		meta l4proto tcp ip6 dscp { {{ join(', ', bypass_dscp) }} } ip6 daddr {{ fake_ip6_range }} counter redirect to :7892
		{% endif %}
EOF
	if [ "$RST_ENABLE" = 1 ]; then
		cat >> "$TMP/tcp.nft" <<'EOF'
		{% if (fake_ip_range): %}
		meta l4proto tcp ip dscp @bypass_dscp ip daddr != {{ fake_ip_range }} counter ct mark set 0x0000004d
		{% endif %}
		{% if (fake_ip6_range && length(bypass_dscp) > 0): %}
		meta l4proto tcp ip6 dscp { {{ join(', ', bypass_dscp) }} } ip6 daddr != {{ fake_ip6_range }} counter ct mark set 0x0000004d
		{% endif %}
EOF
	fi
	cat >> "$TMP/tcp.nft" <<'EOF'
		# <<< wb-dscp-patch
EOF
	cat > "$TMP/udp.nft" <<'EOF'
		# >>> wb-dscp-patch
		{% if (fake_ip_range): %}
		meta l4proto udp ip dscp @bypass_dscp ip daddr {{ fake_ip_range }} counter meta mark set 0x82 tproxy ip to :7893 accept
		{% endif %}
		{% if (fake_ip6_range && length(bypass_dscp) > 0): %}
		meta l4proto udp ip6 dscp { {{ join(', ', bypass_dscp) }} } ip6 daddr {{ fake_ip6_range }} counter meta mark set 0x82 tproxy ip6 to :7893 accept
		{% endif %}
		# <<< wb-dscp-patch
EOF
	if [ "$RST_ENABLE" = 1 ]; then
		cat > "$TMP/rst.nft" <<'EOF'
		# >>> wb-dscp-patch
		meta l4proto tcp tcp flags rst ct mark 0x0000004d counter return
		# <<< wb-dscp-patch
EOF
	else
		: > "$TMP/rst.nft"
	fi
}

# 在 dstnat / mangle_prerouting_lan 两链的原 dscp return 规则之前插入
# 另在 dstnat 链头（type 行之后）插入 RST 放行规则
insert_blocks() {
	awk -v tcpf="$TMP/tcp.nft" -v udpf="$TMP/udp.nft" -v rstf="$TMP/rst.nft" -v needrst="$RST_ENABLE" '
		BEGIN {
			while ((getline l < tcpf) > 0) tcp = tcp l "\n"
			while ((getline l < udpf) > 0) udp = udp l "\n"
			while ((getline l < rstf) > 0) rst = rst l "\n"
			ch = ""; t = 0; u = 0; r = 1 - needrst
		}
		{
			if ($0 ~ /^[ \t]*chain[ \t]+[A-Za-z0-9_]+[ \t]*\{/) {
				s = $0
				sub(/^[ \t]*chain[ \t]+/, "", s)
				sub(/[ \t]*\{.*$/, "", s)
				ch = s
			}
			if (ch == "dstnat" && r == 0 && $0 ~ /^[ \t]*type[ \t]+nat[ \t]+hook[ \t]+prerouting/) {
				print
				printf "%s", rst
				r = 1
				next
			}
			if ($0 ~ /ip dscp @bypass_dscp/ && $0 ~ /counter return/) {
				if (ch == "dstnat" && t == 0) { printf "%s", tcp; t = 1 }
				else if (ch == "mangle_prerouting_lan" && u == 0) { printf "%s", udp; u = 1 }
			}
			# 顺带修复 OpenWrt nftables v1.1.6 小端序下 ip6 dscp @bypass_dscp 命名集合 0 命中 Bug
			if ($0 ~ /meta l4proto \{ tcp, udp \} ip6 dscp @bypass_dscp/ && $0 ~ /counter return/) {
				line = $0
				sub(/ip6 dscp @bypass_dscp/, "ip6 dscp { {{ join(\x27, \x27, bypass_dscp) }} }", line)
				printf "\t\t{%% if (length(bypass_dscp) > 0): %%}\n%s\n\t\t{%% endif %%}\n", line
				next
			}
			print
		}
		END { if (t == 0 || u == 0 || r == 0) exit 3 }
	' "$1"
}

patch_template() {
	[ -f "$HIJACK" ] || die "找不到模板 $HIJACK"
	[ -x "$UTPL" ]   || die "找不到渲染工具 $UTPL"

	if grep -qF "$TAG_ON" "$HIJACK"; then
		if [ "$FORCE" = 0 ]; then
			log "模板已是补丁状态，跳过（如需重打加 --force）"
			return 0
		fi
		log "--force：先剥掉旧补丁块"
		strip_blocks "$HIJACK" > "$TMP/hijack.stripped" || die "剥离旧补丁失败"
		cat "$TMP/hijack.stripped" > "$HIJACK"
	fi

	BK="$HIJACK.bak-wb-$(date +%Y%m%d-%H%M%S)"
	cp -f "$HIJACK" "$BK" || die "备份失败"
	log "已备份: $BK"
	# 只保留最近 3 个 wb 备份
	ls -1t "$HIJACK".bak-wb-* 2>/dev/null | tail -n +4 | while read -r f; do rm -f "$f"; done

	make_blocks
	insert_blocks "$HIJACK" > "$TMP/hijack.new" 2>"$TMP/ins.err" \
		|| die "插入失败：模板里没找到 dstnat / mangle_prerouting_lan 的 dscp 规则（tcp_mode/udp_mode 变了吗？）"

	n=$(grep -cF "$TAG_ON" "$TMP/hijack.new" || true)
	want=2
	[ "$RST_ENABLE" = 1 ] && want=3
	[ "$n" = "$want" ] || die "插入结果异常（找到 $n 处补丁块，应为 $want），已放弃写入"

	cp -f "$TMP/hijack.new" "$HIJACK" || die "写入失败"

	# 关键安全闸：离线渲染 + nft 语法校验，失败立刻回滚
	if ! "$UTPL" -S "$HIJACK" > "$TMP/render.nft" 2>"$TMP/render.err"; then
		cp -f "$BK" "$HIJACK"
		die "utpl 渲染失败，已回滚；$(head -3 "$TMP/render.err")"
	fi
	if ! nft -c -f "$TMP/render.nft" 2>"$TMP/nft.err"; then
		cp -f "$BK" "$HIJACK"
		die "nft 语法校验失败，已回滚：
$(cat "$TMP/nft.err")"
	fi
	log "模板已打好补丁，渲染与 nft 语法校验通过"
}

unpatch_template() {
	[ -f "$HIJACK" ] || return 0
	grep -qF "$TAG_ON" "$HIJACK" || { log "模板本来就没补丁"; return 0; }
	strip_blocks "$HIJACK" > "$TMP/hijack.new" || die "剥离失败"
	cat "$TMP/hijack.new" > "$HIJACK"
	if "$UTPL" -S "$HIJACK" > "$TMP/render.nft" 2>/dev/null && nft -c -f "$TMP/render.nft" 2>/dev/null; then
		log "模板补丁已移除"
	else
		warn "移除后渲染/校验异常，请检查 $HIJACK"
	fi
}

# ---------------- 实时 nft 热插 ----------------
apply_live() {
	nft list table inet momo >/dev/null 2>&1 || { warn "表 inet momo 不存在，跳过热插"; return 0; }
	local dscp_csv
	dscp_csv=$(uci -q get momo.proxy.bypass_dscp 2>/dev/null | tr ' ' ',' | sed 's/,,*/,/g; s/^,//; s/,$//')
	[ -n "$dscp_csv" ] || dscp_csv="4" 

	if nft list chain inet momo dstnat 2>/dev/null | grep -qF "redirect to :$TCP_PORT"; then
		log "dstnat 已有 :$TCP_PORT 规则，跳过"
	else
		nft insert rule inet momo dstnat \
			meta l4proto tcp ip dscp @bypass_dscp ip daddr 198.19.0.0/16 \
			counter redirect to :$TCP_PORT \
			&& log "dstnat 已插入 TCP redirect :$TCP_PORT" || warn "dstnat 热插失败"
		nft insert rule inet momo dstnat \
			meta l4proto tcp ip6 dscp { $dscp_csv } ip6 daddr 2001:2::/48 \
			counter redirect to :$TCP_PORT \
			&& log "dstnat 已插入 TCPv6 redirect :$TCP_PORT" || warn "dstnat v6 热插失败"
	fi

	if nft list chain inet momo mangle_prerouting_lan 2>/dev/null | grep -qF "tproxy ip to :$UDP_PORT"; then
		log "mangle_prerouting_lan 已有 :$UDP_PORT 规则，跳过"
	else
		nft insert rule inet momo mangle_prerouting_lan \
			meta l4proto udp ip dscp @bypass_dscp ip daddr 198.19.0.0/16 \
			counter meta mark set "$TMARK" tproxy ip to :$UDP_PORT accept \
			&& log "mangle 已插入 UDP tproxy :$UDP_PORT" || warn "UDP 热插失败"
		nft insert rule inet momo mangle_prerouting_lan \
			meta l4proto udp ip6 dscp { $dscp_csv } ip6 daddr 2001:2::/48 \
			counter meta mark set "$TMARK" tproxy ip6 to :$UDP_PORT accept \
			&& log "mangle 已插入 UDPv6 tproxy :$UDP_PORT" || warn "UDPv6 热插失败"
	fi

	# RST 放行：给直通（非 fake-ip）的 TCP 连接打 connmark，再放行其 RST
	# 仅在 --with-rst（momo 切到 tproxy 模式）时使用；redirect 模式下 nat 链看不到 RST，规则会永不命中
	if [ "$RST_ENABLE" = 1 ]; then
	if nft list chain inet momo dstnat 2>/dev/null | grep -qF "ct mark set $RSTMARK"; then
		log "dstnat 已有 connmark 标记规则，跳过"
	else
		nft insert rule inet momo dstnat \
			meta l4proto tcp ip dscp @bypass_dscp ip daddr != 198.19.0.0/16 \
			counter ct mark set "$RSTMARK" \
			&& log "dstnat 已插入 TCP connmark 标记" || warn "connmark 热插失败"
		nft insert rule inet momo dstnat \
			meta l4proto tcp ip6 dscp { $dscp_csv } ip6 daddr != 2001:2::/48 \
			counter ct mark set "$RSTMARK" \
			&& log "dstnat 已插入 TCPv6 connmark 标记" || warn "connmark v6 热插失败"
	fi

	if nft list chain inet momo dstnat 2>/dev/null | grep -qF "ct mark $RSTMARK counter return"; then
		log "dstnat 已有 RST 放行规则，跳过"
	else
		nft insert rule inet momo dstnat \
			meta l4proto tcp tcp flags rst ct mark "$RSTMARK" \
			counter return \
			&& log "dstnat 已插入 RST 放行规则" || warn "RST 规则热插失败"
	fi
	fi
}

# 清掉遗留的 connmark / RST 规则（未启用 --with-rst 时）
prune_rst_rules() {
	nft list table inet momo >/dev/null 2>&1 || return 0
	nft -a list chain inet momo dstnat 2>/dev/null \
		| grep -E "ct mark set $RSTMARK|tcp flags rst ct mark" \
		| sed -n 's/.*# handle \([0-9][0-9]*\)$/\1/p' \
		| while read -r h; do
			nft delete rule inet momo dstnat handle "$h" 2>/dev/null \
				&& log "已移除遗留 RST/connmark 规则 handle $h"
		done
}

# ---------------- 重载 momo ----------------
reload_momo() {
	[ "$RELOAD" = 1 ] || { log "未指定 --reload，保留实时热插结果"; return 0; }
	log "重载 momo（会有几秒断网）…"
	cp -f /etc/momo/run/config.json "$TMP/config.json.bak" 2>/dev/null
	"$MOMO_INIT" reload >/dev/null 2>&1 || "$MOMO_INIT" restart >/dev/null 2>&1
	i=0
	while [ $i -lt 15 ]; do
		sleep 1
		nft list table inet momo >/dev/null 2>&1 && break
		i=$((i + 1))
	done
	if ! nft list chain inet momo dstnat 2>/dev/null | grep -qF "redirect to :$TCP_PORT"; then
		warn "重载后仍没看到 :$TCP_PORT 规则，模板可能没被 momo 采用"
	else
		log "重载完成，:${TCP_PORT} 规则已由模板生成"
	fi
}

# ---------------- 主流程 ----------------
case "$MODE" in
	status)
		show_status
		exit 0
		;;
	route)
		ensure_routes
		persist_rclocal
		echo
		show_status
		exit 0
		;;
	rollback)
		unpatch_template
		apply_live_remove=1
		# 直接靠重载把热插规则清掉，避免逐个删 handle
		log "重载 momo 以清除热插规则…"
		"$MOMO_INIT" reload >/dev/null 2>&1 || "$MOMO_INIT" restart >/dev/null 2>&1
		sleep 6
		drop_routes
		unpersist_rclocal
		echo
		show_status
		exit 0
		;;
esac

[ "$FORCE" = 0 ] && [ "$RELOAD" = 0 ] || log "模式：$MODE force=$FORCE reload=$RELOAD rst=$RST_ENABLE"
patch_template
apply_live
[ "$RST_ENABLE" = 1 ] || prune_rst_rules
ensure_routes
persist_rclocal
reload_momo

echo
log "完成。验证命令："
	echo "  nft list chain inet momo dstnat | grep $TCP_PORT"
	echo "  nft list chain inet momo mangle_prerouting_lan | grep $UDP_PORT"
	echo "  nft list chain inet momo dstnat | grep 'ct mark'"
	echo "  ip rule show | grep $TMARK"
echo
show_status
