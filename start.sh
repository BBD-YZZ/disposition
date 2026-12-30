#!/bin/sh
# Disposition 守护启动脚本（Linux / macOS / Docker ENTRYPOINT）
#
# 用法：
#   ./start.sh                       前台运行（Ctrl-C 停止）
#   nohup ./start.sh >disposition.log 2>&1 &   后台常驻
#   ./start.sh -addr :9000           额外参数原样透传给 disposition
#
# 它只做一件事：把 disposition 跑起来，进程退出后按退出码决定要不要再拉起。
#
#   0      用户正常停止        → 退出循环
#   75     程序请求重启        → 立刻重跑（页面点了"一键更新"或"回滚"）
#   其他   崩溃                → 退避后重跑（1→2→4…最多 60 秒）
#
# 刻意不在这里做下载、SHA256 校验或换装：那些逻辑在 sh 和 bat 上要写两套，
# 而它们恰恰是最不能出错的一环——一旦换上跑不起来的二进制，本脚本会忠实地
# 反复拉起它，用户只能上机器手工救。所以校验/换装全部留在 Go 里（selfupdate 包），
# 由 disposition 自己在启动时完成，脚本保持傻瓜化。
set -u

cd "$(dirname "$0")" || exit 1

BIN=./disposition
[ -x "$BIN" ] || { echo "[disposition] 找不到可执行文件 $BIN" >&2; exit 1; }

RESTART_CODE=75
MAX_DELAY=60
REAP_GRACE_SECONDS=2

child=0
child_group=0
child_group_file=
stopping=0

# resolve_child_group reads the PID written by the process that actually became
# the session leader. Some setsid implementations fork before exec, so $! can
# name a short-lived launcher rather than the group that owns the sidecars.
resolve_child_group() {
	[ "$child_group" -ne 0 ] && return
	if [ -n "$child_group_file" ] && [ -r "$child_group_file" ]; then
		group=$(cat "$child_group_file" 2>/dev/null || true)
		case "$group" in
			''|*[!0-9]*) ;;
			*) child_group=$group ;;
		esac
	fi
	[ "$child_group" -ne 0 ] || child_group=$child
}

clear_child_group_file() {
	if [ -n "$child_group_file" ]; then
		rm -f "$child_group_file"
	fi
	child_group_file=
}

# Run each application boot in its own session. A Go runtime fault bypasses
# defers, so the shell has to reap sidecars such as ZAP before it restarts the
# backend; otherwise a stale listener poisons the next boot.
start_child() {
	child=0
	child_group=0
	clear_child_group_file
	if command -v setsid >/dev/null 2>&1 && setsid --help 2>&1 | grep -q -- '--wait' && child_group_file=$(mktemp "${TMPDIR:-/tmp}/disposition-session.XXXXXX"); then
		# --wait keeps $! tied to the actual backend even when setsid must fork to
		# create a new session. Without it, the supervisor could restart while the
		# real session and its sidecars were still alive.
		setsid --wait sh -c 'printf "%s\n" "$$" > "$1"; shift; exec "$@"' sh "$child_group_file" "$BIN" "$@" &
		child=$!
		return
	fi

	clear_child_group_file
	echo "[disposition] setsid --wait 或临时会话文件不可用，无法在异常退出后回收所有子进程" >&2
	"$BIN" "$@" &
	child=$!
}

stop_child_group() {
	resolve_child_group
	# 优先按会话进程组终止；没有 setsid 的环境（如 macOS 默认）退化为直接终止子进程。
	if [ "$child_group" -ne 0 ] && kill -TERM -"$child_group" 2>/dev/null; then
		return 0
	fi
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}

# A backend crash can leave a child that ignores SIGTERM long enough to poison
# the next boot's listeners. Give normal shutdown a bounded grace period, then
# force the old session down before the supervisor starts another backend.
reap_child_group() {
	resolve_child_group
	[ "$child_group" -ne 0 ] || return
	stop_child_group
	waited=0
	while kill -0 -"$child_group" 2>/dev/null; do
		[ "$waited" -ge "$REAP_GRACE_SECONDS" ] && break
		sleep 1
		waited=$((waited + 1))
	done
	if kill -0 -"$child_group" 2>/dev/null; then
		kill -KILL -"$child_group" 2>/dev/null || true
	fi
}

# 转发停止信号给 disposition 本体。
#
# Docker 下这是必需的：docker stop 只把 SIGTERM 发给 PID 1（也就是本脚本），
# 不会发给子进程。不转发的话 disposition 收不到信号、做不了优雅关闭，10 秒后被 SIGKILL
# 硬杀，正在跑的任务直接断在半路。
forward() {
	stopping=1
	stop_child_group
}
trap forward INT TERM

delay=1
while :; do
	start_child "$@"

	# 信号会打断 wait 并让它返回 >128。此时子进程其实还在做优雅关闭，
	# 必须再 wait 一次才能拿到它真正的退出码。
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	# The direct child is gone, but a crash can leave grandchildren reparented to
	# this script. Reap their dedicated session before starting another boot.
	reap_child_group
	child=0
	child_group=0
	clear_child_group_file

	if [ "$stopping" -eq 1 ]; then
		echo "[disposition] 已停止"
		exit 0
	fi

	case "$code" in
		0)
			echo "[disposition] 正常退出"
			exit 0
			;;
		"$RESTART_CODE")
			# 更新/回滚已就绪：重跑后 disposition 会在启动时完成换装（见 selfupdate.Bootstrap）。
			echo "[disposition] 请求重启（应用新版本）…"
			delay=1
			;;
		*)
			echo "[disposition] 异常退出 (code=$code)，${delay}s 后重启" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
