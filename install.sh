#!/bin/sh
# Reality-ONE 一键部署：从 GitHub Releases 取对应架构的静态二进制，校验 sha256 后装进 PATH。
#
#   curl -fsSL https://raw.githubusercontent.com/G1oow/Reality-ONE/main/install.sh | bash
#
# 只提供 linux/amd64 与 linux/arm64；其他平台请从源码构建（见 README）。
set -eu

REPO=${REALITY_ONE_REPO:-G1oow/Reality-ONE}
BIN=reality-one
ALIASES="RO ro Ro rO"
PREFIX=
TAG=
VERIFY=1
ALIAS_ON=1
DEFAULT_PREFIX=/usr/local/bin

info() { printf '%s\n' "$*" >&2; }
die() { printf '错误：%s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'EOF'
Reality-ONE 一键部署

用法:
  curl -fsSL https://raw.githubusercontent.com/G1oow/Reality-ONE/main/install.sh | bash
  curl -fsSL .../install.sh | bash -s -- --version v0.1.0 --prefix "$HOME/bin"

参数:
  -v, --version <tag>  指定版本（默认取最新 release，形如 v0.1.0）
  -p, --prefix <目录>  安装目录（默认 /usr/local/bin，不可写时回落到 ~/.local/bin）
      --repo <o/r>     覆盖仓库（默认 G1oow/Reality-ONE，fork 场景用）
      --no-verify      跳过 sha256 校验
      --no-alias       不创建 RO / ro 快捷命令
  -h, --help           显示本帮助

装完会额外创建 RO 快捷命令（指向同一二进制），大小写都能用：
  RO / ro / Ro / rO    进面板
  ro check example.com 直接跑脚本场景
EOF
}

while [ $# -gt 0 ]; do
	case $1 in
	-v | --version)
		[ $# -ge 2 ] && [ -n "$2" ] || die "$1 需要一个版本号"
		TAG=$2
		shift 2
		;;
	-p | --prefix)
		[ $# -ge 2 ] && [ -n "$2" ] || die "$1 需要一个目录"
		PREFIX=$2
		shift 2
		;;
	--repo)
		[ $# -ge 2 ] && [ -n "$2" ] || die "$1 需要 owner/repo"
		REPO=$2
		shift 2
		;;
	--no-verify)
		VERIFY=0
		shift
		;;
	--no-alias)
		ALIAS_ON=0
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "未知参数 $1（--help 看用法）" ;;
	esac
done

if command -v curl >/dev/null 2>&1; then
	download() { curl -fsSL --retry 2 --connect-timeout 10 -o "$2" "$1"; }
	fetch() { curl -fsSL --retry 2 --connect-timeout 10 "$1"; }
elif command -v wget >/dev/null 2>&1; then
	download() { wget -q -O "$2" "$1"; }
	fetch() { wget -q -O - "$1"; }
else
	die "需要 curl 或 wget 来下载二进制"
fi

os=$(uname -s)
[ "$os" = Linux ] || die "只提供 Linux 二进制，当前系统是 $os（其他平台请从源码构建）"

machine=$(uname -m)
case $machine in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "不支持的架构 $machine（只有 amd64 / arm64）" ;;
esac
asset="$BIN-linux-$arch"

if [ -z "$TAG" ]; then
	info "查询最新版本 ..."
	TAG=$(fetch "https://api.github.com/repos/$REPO/releases/latest" |
		sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1) ||
		die "查询最新版本失败（仓库没有 release，或用 --version 指定版本）"
	[ -n "$TAG" ] || die "仓库还没有 release，先发布一个 tag 再用 --version 指定版本"
fi
case $TAG in
v*) ;;
*) TAG="v$TAG" ;;
esac

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | awk '{print $1}'
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$1" | awk '{print $NF}'
	else
		return 1
	fi
}

tmp=$(mktemp -d) || die "无法创建临时目录"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

base="https://github.com/$REPO/releases/download/$TAG"
info "下载 $TAG 的 $asset ..."
download "$base/$asset" "$tmp/$asset" || die "下载失败：$base/$asset"

if [ "$VERIFY" = 1 ]; then
	download "$base/checksums.txt" "$tmp/checksums.txt" ||
		die "下载 checksums.txt 失败，无法校验（确认后可用 --no-verify 跳过）"
	# 兼容 `hash  name` 与二进制模式的 `hash *name` 两种 sha256sum 输出。
	expect=$(awk -v f="$asset" '{n = $2; sub(/^\*/, "", n); if (n == f) {print $1; exit}}' "$tmp/checksums.txt")
	[ -n "$expect" ] || die "checksums.txt 里没有 $asset"
	actual=$(sha256_of "$tmp/$asset") || die "找不到 sha256sum / shasum / openssl，无法校验（可用 --no-verify 跳过）"
	[ "$expect" = "$actual" ] || die "sha256 不匹配：期望 $expect，实际 $actual"
	info "sha256 校验通过"
fi

if [ -z "$PREFIX" ]; then
	if [ "$(id -u)" = 0 ] || [ -w "$DEFAULT_PREFIX" ]; then
		PREFIX=$DEFAULT_PREFIX
	else
		PREFIX=$HOME/.local/bin
	fi
fi
mkdir -p "$PREFIX" 2>/dev/null || true
dest="$PREFIX/$BIN"
# 需要时用 sudo；sudo 从 /dev/tty 读密码，管道里跑也能用。
as_root=0
if [ ! -w "$PREFIX" ] || { [ -e "$dest" ] && [ ! -w "$dest" ]; }; then
	if command -v sudo >/dev/null 2>&1; then
		as_root=1
	else
		die "没有 $PREFIX 的写权限，也没有 sudo；请用 --prefix 指定可写目录"
	fi
fi

# busybox 系（如 Alpine）没有 install，退回 cp + chmod。
put() { # put <源> <目标> [sudo]
	sudo_cmd=
	if [ -n "${3:-}" ]; then sudo_cmd=$3; fi
	if command -v install >/dev/null 2>&1; then
		$sudo_cmd install -m 0755 "$1" "$2"
	else
		$sudo_cmd cp "$1" "$2" && $sudo_cmd chmod 0755 "$2"
	fi
}

if [ "$as_root" = 1 ]; then
	info "没有 $PREFIX 的写权限，改用 sudo ..."
	put "$tmp/$asset" "$dest" sudo
else
	put "$tmp/$asset" "$dest"
fi

installed=$("$dest" version 2>/dev/null) || die "已复制到 $dest，但执行失败；确认该目录所在分区没有 noexec"
info "已安装 $installed -> $dest"

# 快捷命令：指向同一二进制的符号链接，参数原样透传。
# 用相对目标（同目录）而不是绝对路径，--prefix 搬家后仍然有效。
#
# Linux 文件名区分大小写，所以大小写组合要逐个建：只建 RO 的话敲 ro 会 command not found。
if [ "$ALIAS_ON" = 1 ]; then
	link_cmd=
	if [ "$as_root" = 1 ]; then link_cmd=sudo; fi
	linked=
	skipped=
	failed=
	for name in $ALIASES; do
		alias_dest="$PREFIX/$name"
		if [ -e "$alias_dest" ] && [ ! -L "$alias_dest" ]; then
			skipped="$skipped $name"
			continue
		fi
		if ln -sf "$BIN" "$alias_dest" 2>/dev/null || $link_cmd ln -sf "$BIN" "$alias_dest"; then
			linked="$linked $name"
		else
			failed="$failed $name"
		fi
	done
	# set -e 下不能用「[ -n ... ] && info」：条件为假会让整条命令返回非零并退出脚本。
	if [ -n "$linked" ]; then info "快捷命令：$linked -> $BIN（大小写均可）"; fi
	if [ -n "$skipped" ]; then info "跳过$skipped：同名文件已存在且不是符号链接，未覆盖"; fi
	if [ -n "$failed" ]; then info "提示：创建$failed 快捷命令失败（不影响 $BIN 使用）"; fi
fi

case ":$PATH:" in
*":$PREFIX:"*)
	info "面板：$BIN（或 RO / ro）；脚本场景：ro check example.com"
	;;
*)
	info "面板：$BIN（或 RO / ro）；脚本场景：ro check example.com"
	info "提示：$PREFIX 不在 PATH 里，先把它加进 shell 配置，之后才能直接敲 $BIN / RO / ro"
	;;
esac
