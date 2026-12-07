#!/bin/sh
# ZeroPanel POSIX-sh installer (compatible with bash, dash, and Alpine busybox ash)
# 1. Interactive standalone wizard (default on TTY):
#   curl -fsSL https://.../install.sh | sudo sh
# 2. Unattended silent standalone install (random username, random password, random safety entry, port 9800):
#   curl -fsSL https://.../install.sh | sudo sh -s -- -y [--port 9800] [--username admin]
# 3. Bare-metal one-click Agent install & cluster join (no public port opened; reverse yamux tunnel):
#   curl -fsSL https://.../install.sh | sudo sh -s -- join <MASTER_URL> --token <TOKEN> [--insecure]

set -eu

ZP_REPO="${ZP_REPO:-NotPeppa/ZeroPanel}"
ZP_VERSION="${ZP_VERSION:-latest}"
ZP_INSTALL_BIN="/usr/local/bin/zp"

info() {
    printf '\033[32m[INFO]\033[0m %s\n' "$*"
}

err() {
    printf '\033[31m[ERROR]\033[0m %s\n' "$*" >&2
    exit 1
}

if [ "$(id -u)" -ne 0 ]; then
    err "必须使用 root 权限安装 ZeroPanel (请切换至 root 或使用 sudo sh)"
fi

OS_NAME="$(uname -s)"
if [ "$OS_NAME" != "Linux" ]; then
    err "ZeroPanel 仅支持 Linux 服务器，当前系统: $OS_NAME"
fi

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
    x86_64|amd64)
        ARCH="amd64"
        ;;
    aarch64|arm64)
        ARCH="arm64"
        ;;
    *)
        err "不支持的 CPU 架构: $RAW_ARCH (仅支持 amd64 / arm64)"
        ;;
esac

fetch_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        err "未检测到 curl 或 wget，请先安装其中之一"
    fi
}

TMP_DIR="$(mktemp -d /tmp/zeropanel-install.XXXXXX)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

BIN_NAME="zp-linux-${ARCH}"
if [ -n "${ZP_DOWNLOAD_BASE:-}" ]; then
    BASE_URL="${ZP_DOWNLOAD_BASE%/}"
elif [ "$ZP_VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${ZP_REPO}/releases/latest/download"
else
    BASE_URL="https://github.com/${ZP_REPO}/releases/download/${ZP_VERSION}"
fi

info "检测到系统架构: linux/${ARCH}，正在下载 ${BIN_NAME}..."
fetch_file "${BASE_URL}/${BIN_NAME}" "${TMP_DIR}/${BIN_NAME}"
fetch_file "${BASE_URL}/SHA256SUMS" "${TMP_DIR}/SHA256SUMS"

info "正在校验二进制文件 SHA-256 完整性..."
EXPECTED_HASH="$(awk -v target="${BIN_NAME}" '$2 == target || $2 == "*"target { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$EXPECTED_HASH" ]; then
    err "SHA256SUMS 中未找到 ${BIN_NAME} 的校验记录"
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_HASH="$(sha256sum "${TMP_DIR}/${BIN_NAME}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_HASH="$(shasum -a 256 "${TMP_DIR}/${BIN_NAME}" | awk '{ print $1 }')"
else
    err "未检测到 sha256sum 工具"
fi

if [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
    err "SHA256 校验失败！期望: ${EXPECTED_HASH}，实际: ${ACTUAL_HASH}"
fi

mkdir -p /usr/local/bin
chmod 0755 "${TMP_DIR}/${BIN_NAME}"
mv -f "${TMP_DIR}/${BIN_NAME}" "${ZP_INSTALL_BIN}"

case "${1:-}" in
    join)
        shift
        info "二进制校验通过并已安装至 ${ZP_INSTALL_BIN}，正在自动初始化受控环境并接入 Master 主控集群..."
        exec "${ZP_INSTALL_BIN}" node join "$@"
        ;;
    node)
        info "二进制校验通过并已安装至 ${ZP_INSTALL_BIN}，正在执行节点集群指令..."
        exec "${ZP_INSTALL_BIN}" "$@"
        ;;
    *)
        info "二进制校验通过并已安装至 ${ZP_INSTALL_BIN}，正在进入初始化流程 (静默安装可附加 -y)..."
        exec "${ZP_INSTALL_BIN}" setup "$@"
        ;;
esac
