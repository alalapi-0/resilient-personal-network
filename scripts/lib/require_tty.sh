#!/usr/bin/env bash
# 说明：供需要 VPS_HOST 或交互确认的脚本 source，非 TTY 时快速失败并给出示例命令。
# 用法：在脚本开头设置 SCRIPT_BASENAME 后 source 本文件。

# 已采用新客户端发布的 Mac 通过受保护的发布入口维护当前节点。
require_standalone_xray() {
  if [[ "$(uname -s)" == Darwin ]]; then
    local current_profiles
    local account_home
    account_home="$(/usr/bin/python3 -I -B -c 'import os, pwd; print(pwd.getpwuid(os.getuid()).pw_dir)')" || return 1
    current_profiles="$account_home/Library/Application Support/resilient-personal-network/device-profiles/current"
    if [[ -e "$current_profiles" || -L "$current_profiles" ]]; then
      echo "[error] 此 Mac 已采用受保护的当前节点。日常导出见 docs/node-consumers-current.md，正式健康检查请使用 scripts/check_secure_node.py。" >&2
      return 1
    fi
  fi
}

require_vps_host() {
  require_standalone_xray || exit 1
  if [ -n "${VPS_HOST:-}" ]; then
    return 0
  fi
  if [ ! -t 0 ]; then
    echo "[error] 非交互模式下缺少 VPS_HOST"
    echo "示例：VPS_HOST=\"<你的_VPS_IP>\" bash scripts/${SCRIPT_BASENAME}"
    exit 1
  fi
  read -r -p "请输入 VPS 公网 IP 或域名（不会写入仓库）： " VPS_HOST
  if [ -z "$VPS_HOST" ]; then
    echo "[error] VPS_HOST 不能为空"
    exit 1
  fi
}

require_confirm_yes() {
  if [ "${CONFIRM:-}" = "yes" ]; then
    return 0
  fi
  if [ ! -t 0 ]; then
    echo "[error] 非交互模式下需要 CONFIRM=yes 才能继续"
    echo "示例：VPS_HOST=\"<你的_VPS_IP>\" CONFIRM=yes bash scripts/${SCRIPT_BASENAME}"
    exit 1
  fi
  read -r -p "确认继续？输入 yes 后继续： " CONFIRM
  if [ "$CONFIRM" != "yes" ]; then
    echo "[cancelled] user cancelled ${SCRIPT_BASENAME%.sh}"
    exit 0
  fi
}

require_confirm_value() {
  local expected_value="$1"
  local prompt_message="$2"

  if [ "${CONFIRM:-}" = "$expected_value" ]; then
    return 0
  fi
  if [ ! -t 0 ]; then
    echo "[error] 非交互模式下需要 CONFIRM=$expected_value 才能继续"
    echo "示例：VPS_HOST=\"<你的_VPS_IP>\" CONFIRM=\"$expected_value\" bash scripts/${SCRIPT_BASENAME}"
    exit 1
  fi
  read -r -p "$prompt_message" CONFIRM
  if [ "$CONFIRM" != "$expected_value" ]; then
    echo "[cancelled] user cancelled ${SCRIPT_BASENAME%.sh}"
    exit 0
  fi
}

# Personal maintenance defaults to a deliberately isolated OpenSSH invocation.
# The legacy policy is an explicit compatibility route, not suitable for a new
# host whose key/identity has not been independently verified.
configure_personal_ssh_opts() {
  case "${SSH_AUTH_MODE:-publickey}" in
    auto|publickey) ;;
    *) echo '[error] personal-strict SSH requires publickey authentication' >&2; exit 1 ;;
  esac
  case "${SSH_IDENTITY_FILE:-}" in
    /*) ;;
    *) echo '[error] personal-strict SSH requires an absolute SSH_IDENTITY_FILE' >&2; exit 1 ;;
  esac
  if [ ! -f "$SSH_IDENTITY_FILE" ] || [ ! -r "$SSH_IDENTITY_FILE" ] || [ -L "$SSH_IDENTITY_FILE" ]; then
    echo '[error] SSH_IDENTITY_FILE must be a readable regular file, not a symlink' >&2
    exit 1
  fi
  SSH_KNOWN_HOSTS_FILE="${SSH_KNOWN_HOSTS_FILE:-$HOME/.ssh/known_hosts}"
  case "$SSH_KNOWN_HOSTS_FILE" in
    /*) ;;
    *) echo '[error] SSH_KNOWN_HOSTS_FILE must be absolute' >&2; exit 1 ;;
  esac
  if [ ! -f "$SSH_KNOWN_HOSTS_FILE" ] || [ ! -r "$SSH_KNOWN_HOSTS_FILE" ] || [ -L "$SSH_KNOWN_HOSTS_FILE" ]; then
    echo '[error] independently verified SSH_KNOWN_HOSTS_FILE is required' >&2
    exit 1
  fi
  if [ "${SSH_ASKPASS_MODE:-none}" != none ]; then
    echo '[error] personal-strict SSH does not launch an askpass helper' >&2
    exit 1
  fi
  if [ -n "${SSH_CONTROL_PATH:-}" ]; then
    echo '[error] personal-strict SSH does not reuse a control connection' >&2
    exit 1
  fi
  SSH_AUTH_OPTS=(
    -F /dev/null
    -i "$SSH_IDENTITY_FILE"
    -o IdentityAgent=none
    -o IdentitiesOnly=yes
    -o PreferredAuthentications=publickey
    -o PasswordAuthentication=no
    -o KbdInteractiveAuthentication=no
    -o BatchMode=yes
    -o StrictHostKeyChecking=yes
    -o UpdateHostKeys=no
    -o "UserKnownHostsFile=$SSH_KNOWN_HOSTS_FILE"
    -o GlobalKnownHostsFile=/dev/null
    -o ForwardAgent=no
    -o ClearAllForwardings=yes
    -o ControlMaster=no
    -o ControlPersist=no
    -o ControlPath=none
    -o AddKeysToAgent=no
  )
  case "${SSH_KEYCHAIN_MODE:-none}" in
    none) ;;
    macos)
      if [ "$(uname -s)" != Darwin ]; then
        echo '[error] SSH_KEYCHAIN_MODE=macos requires macOS' >&2
        exit 1
      fi
      SSH_AUTH_OPTS+=(-o IgnoreUnknown=UseKeychain -o UseKeychain=yes)
      ;;
    *) echo '[error] invalid SSH_KEYCHAIN_MODE' >&2; exit 1 ;;
  esac
}

configure_ssh_auth_opts() {
  SSH_SECURITY_MODE="${SSH_SECURITY_MODE:-personal-strict}"
  case "$SSH_SECURITY_MODE" in
    personal-strict) configure_personal_ssh_opts; return ;;
    legacy) ;; # Existing owner-managed routes only; explicitly selected.
    *) echo '[error] SSH_SECURITY_MODE must be personal-strict or legacy' >&2; exit 1 ;;
  esac
  SSH_AUTH_MODE="${SSH_AUTH_MODE:-auto}"
  SSH_ASKPASS_MODE="${SSH_ASKPASS_MODE:-none}"
  SSH_KEYCHAIN_MODE="${SSH_KEYCHAIN_MODE:-none}"
  # Bash 3.2 在 set -u 下无法安全展开空数组；显式保留 OpenSSH 的默认交互行为。
  SSH_AUTH_OPTS=(-o BatchMode=no)

  case "$SSH_AUTH_MODE" in
    auto)
      ;;
    password)
      SSH_AUTH_OPTS=(
        -o PreferredAuthentications=password
        -o PubkeyAuthentication=no
      )
      ;;
    publickey)
      SSH_AUTH_OPTS=(
        -o PreferredAuthentications=publickey
        -o PasswordAuthentication=no
      )
      ;;
    *)
      echo "[error] SSH_AUTH_MODE 只能是 auto、password 或 publickey，当前值：$SSH_AUTH_MODE"
      exit 1
      ;;
  esac

  case "$SSH_KEYCHAIN_MODE" in
    none)
      ;;
    macos)
      if [ "$(uname -s)" != "Darwin" ]; then
        echo "[error] SSH_KEYCHAIN_MODE=macos 只能在 macOS 上使用"
        exit 1
      fi
      SSH_AUTH_OPTS+=(
        -o IgnoreUnknown=UseKeychain
        -o AddKeysToAgent=yes
        -o UseKeychain=yes
      )
      ;;
    *)
      echo "[error] SSH_KEYCHAIN_MODE 只能是 none 或 macos，当前值：$SSH_KEYCHAIN_MODE"
      exit 1
      ;;
  esac

  if [ -n "${SSH_CONTROL_PATH:-}" ]; then
    SSH_AUTH_OPTS+=(
      -o ControlMaster=auto
      -o ControlPersist="${SSH_CONTROL_PERSIST:-10m}"
      -o ControlPath="$SSH_CONTROL_PATH"
    )
  fi

  case "$SSH_ASKPASS_MODE" in
    none)
      ;;
    macos)
      if [ "$(uname -s)" != "Darwin" ]; then
        echo "[error] SSH_ASKPASS_MODE=macos 只能在 macOS 上使用"
        exit 1
      fi
      if [ -z "${SCRIPT_DIR:-}" ] || [ ! -x "$SCRIPT_DIR/lib/macos_ssh_askpass.sh" ]; then
        echo "[error] 找不到可执行的 macOS SSH askpass helper"
        exit 1
      fi
      export SSH_ASKPASS="$SCRIPT_DIR/lib/macos_ssh_askpass.sh"
      export SSH_ASKPASS_REQUIRE=force
      export DISPLAY="${DISPLAY:-:0}"
      ;;
    *)
      echo "[error] SSH_ASKPASS_MODE 只能是 none 或 macos，当前值：$SSH_ASKPASS_MODE"
      exit 1
      ;;
  esac
}
