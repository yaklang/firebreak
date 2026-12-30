#!/usr/bin/env bash
# FireBreak CE Linux installer. Also works when Bash reads this file from a pipe.
set +x
set -euo pipefail
umask 077

# Keep language selection local to this process, like internal/uilang.Process.
ui_lang=zh-CN
for pref in "${FIREBREAK_LANG:-}" "${LC_ALL:-}" "${LC_MESSAGES:-}" "${LANG:-}"; do
  case ${pref%%[._-]*} in
    [zZ][hH]) break ;;
    [eE][nN]|[cC]|[pP][oO][sS][iI][xX]) ui_lang=en; break ;;
  esac
done

text() {
  if [[ $ui_lang == en ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi
}
say() { text "$@"; printf '\n'; }

usage() {
  if [[ $ui_lang == en ]]; then
    cat <<'HELP'
Usage  bash install.sh [--version vX.Y.Z] [--github | --offline DIR]
                       [--service | --no-service] [--bin-dir DIR]

By default, download the latest stable version from Yaklang.
--github       Download a GitHub release instead.
--offline DIR  Read VERSION, SHA256SUMS and the matching archive from DIR.
--service      Install, enable and start firebreak-ce.service as root.
--no-service   Install only the binary. Use --bin-dir for an absolute path.
After verification, eligible interactive installs ask whether to enable systemd.
Without a terminal, the default is to install only the binary.
HELP
    return
  fi
  cat <<'HELP'
用法  bash install.sh [--version vX.Y.Z] [--github | --offline DIR]
                      [--service | --no-service] [--bin-dir DIR]

默认从 Yaklang 下载最新稳定版。--github 改用 GitHub Release。
--offline DIR 从本地目录读取 VERSION、SHA256SUMS 和对应架构的压缩包。
--service     以 root 安装、启用并启动 firebreak-ce.service。
--no-service  只安装可执行文件。--bin-dir 可指定绝对安装路径。
交互终端会在下载并校验后询问是否启用 systemd，无终端时默认只安装程序。
HELP
}

die() { say "安装失败  $1" "Installation failed  $2" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "需要安装 $1" "Required command not found: $1"; }

fetch() {
  if [[ $source_kind == offline ]]; then
    cp -- "$offline/$1" "$tmp/$1"
  else
    curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 3 \
      --connect-timeout 15 --max-time 900 "$base/$1" -o "$tmp/$1"
  fi
}

download() {
  local arch expected actual
  [[ $(uname -s) == Linux ]] || die '当前安装包支持 Linux' 'This installer supports Linux.'
  case $(uname -m) in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "暂不支持 $(uname -m) 架构" "Unsupported architecture $(uname -m)" ;;
  esac
  need tar; need sha256sum; need awk
  [[ $source_kind == offline ]] || need curl
  if [[ -z $version ]]; then
    if [[ $source_kind == oss ]]; then
      fetch latest.txt
      version=$(<"$tmp/latest.txt")
    else
      fetch VERSION
      version=$(<"$tmp/VERSION")
    fi
  fi
  version=${version#v}
  [[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.[0-9]+)?$ ]] || die '版本号格式不正确' 'Invalid version number.'
  case $source_kind in
    oss) base="$base/$version" ;;
    github) base="$github/download/v$version" ;;
  esac
  local archive="firebreak-ce-$version-linux-$arch.tar.gz"
  printf '%s FireBreak CE v%s · Linux %s\n' "$(text '正在获取' 'Fetching')" "$version" "$arch"
  fetch SHA256SUMS
  expected=$(awk -v file="$archive" '$2 == file {print $1}' "$tmp/SHA256SUMS")
  [[ $expected =~ ^[0-9a-f]{64}$ ]] || die '校验清单中缺少对应版本或架构，或存在重复记录' 'The checksum file needs exactly one entry for this version and architecture.'
  fetch "$archive"
  actual=$(sha256sum "$tmp/$archive")
  [[ ${actual%% *} == "$expected" ]] || die 'SHA-256 校验失败，保留现有程序' 'SHA-256 verification failed. The existing binary is unchanged.'
  # Never unpack an archive tree as root. Only read the expected release files.
  tar -xOzf "$tmp/$archive" firebreak-ce >"$tmp/firebreak-ce"
  tar -xOzf "$tmp/$archive" firebreak-cap >"$tmp/firebreak-cap"
  tar -xOzf "$tmp/$archive" firebreak-ce.service >"$tmp/firebreak-ce.service"
  tar -xOzf "$tmp/$archive" firebreak-cap.service >"$tmp/firebreak-cap.service"
  grep -Fxq '# Managed by FireBreak CE installer' "$tmp/firebreak-ce.service" || die '服务文件不完整' 'The service file is incomplete.'
  grep -Fxq '# Managed by FireBreak CE installer' "$tmp/firebreak-cap.service" || die '采集辅助服务文件不完整' 'The capture helper service file is incomplete.'
  say '安装包 SHA-256 校验通过。' 'Archive SHA-256 verified.'
}

choose_mode() {
  if [[ $mode == ask ]]; then
    mode=binary
    if (( EUID == 0 )) && [[ -z $bin_dir && -d /run/systemd/system ]] && command -v systemctl >/dev/null; then
      if (( interactive )); then
        local answer
        text '安装并立即启动 firebreak-ce 系统服务，随开机启动？[Y/n] ' 'Install and start firebreak-ce now and enable it at boot? [Y/n] ' >/dev/tty
        IFS= read -r answer </dev/tty || die '未收到选择，请指定 --service 或 --no-service' 'No response received. Specify --service or --no-service.'
        case $answer in
          ''|y|Y|yes|YES) mode=service ;;
          n|N|no|NO) ;;
          *) die '未识别的选择，未修改系统' 'Unrecognized choice. No changes made.' ;;
        esac
      else
        say '未检测到交互终端，默认只安装程序。自动部署可指定 --service。' 'No interactive terminal detected. Installing the binary only. Use --service for unattended service installation.'
      fi
    elif (( EUID != 0 )); then
      say '当前以普通用户安装。需要系统服务时请用 sudo bash install.sh --service。' 'Installing for the current user. For a system service, run sudo bash install.sh --service.'
    fi
  fi
  if [[ $mode == service ]]; then
    (( EUID == 0 )) || die '安装系统服务需要 root 权限' 'Installing a system service requires root privileges.'
    [[ -z $bin_dir ]] || die '--bin-dir 只用于非服务模式' 'Use --bin-dir only with a binary-only installation.'
    [[ -d /run/systemd/system ]] || die '系统未运行 systemd，请使用 --no-service' 'This host is not running systemd. Use --no-service.'
    need systemctl; need curl; need getent
  fi
  if [[ -z $bin_dir ]]; then
    if (( EUID == 0 )); then bin_dir=/usr/local/bin; else bin_dir="$HOME/.local/bin"; fi
  fi
  [[ $bin_dir == /* ]] || die '安装目录必须为绝对路径' 'The installation directory must be an absolute path.'
  binary="$bin_dir/firebreak-ce"
  cap_binary="$bin_dir/firebreak-cap"
  if [[ $mode == binary && ( $binary == /usr/local/bin/firebreak-ce || $cap_binary == /usr/local/bin/firebreak-cap ) && ( -f $unit || -f $cap_unit ) ]]; then
    die '已存在系统服务，请使用 --service 升级，或指定其他 --bin-dir' 'The system service already exists. Upgrade with --service or select a different --bin-dir.'
  fi
}

prepare_service() {
  local existing existing_cap account
  existing=$(systemctl show -p FragmentPath --value firebreak-ce.service 2>/dev/null || true)
  [[ -z $existing || $existing == "$unit" ]] || die "已有其他同名服务 $existing" "A service with the same name exists at $existing"
  existing_cap=$(systemctl show -p FragmentPath --value firebreak-cap.service 2>/dev/null || true)
  [[ -z $existing_cap || $existing_cap == "$cap_unit" ]] || die "已有其他同名服务 $existing_cap" "A service with the same name exists at $existing_cap"
  [[ ! -L $unit && ! -L $cap_unit && ! -L $state ]] || die '服务文件或数据目录是符号链接，停止安装' 'The service file or data directory is a symbolic link. Installation stopped.'
  if [[ -e $unit ]]; then
    grep -Fxq '# Managed by FireBreak CE installer' "$unit" || die "已有自定义服务 $unit，保留原配置" "Keeping the existing custom service definition at $unit"
    cp -p -- "$unit" "$tmp/old.unit"
    systemctl is-active --quiet firebreak-ce && was_active=1
    systemctl is-enabled --quiet firebreak-ce && was_enabled=1
  fi
  if [[ -e $cap_unit ]]; then
    grep -Fxq '# Managed by FireBreak CE installer' "$cap_unit" || die "已有自定义服务 $cap_unit，保留原配置" "Keeping the existing custom service definition at $cap_unit"
    cp -p -- "$cap_unit" "$tmp/old.cap_unit"
    systemctl is-active --quiet firebreak-cap && cap_was_active=1
    systemctl is-enabled --quiet firebreak-cap && cap_was_enabled=1
  fi
  if ! account=$(getent passwd firebreak-ce); then
    need useradd
    useradd --system --user-group --no-create-home --home-dir "$state" --shell /usr/sbin/nologin firebreak-ce
    account=$(getent passwd firebreak-ce)
  fi
  [[ $(id -u firebreak-ce) != 0 && $(id -gn firebreak-ce) == firebreak-ce && $account == *":$state:"* ]] ||
    die '已有不兼容的 firebreak-ce 系统用户' 'The existing firebreak-ce system account is incompatible.'
  if [[ -e $state ]]; then
    [[ -d $state && $(stat -c %U "$state") == firebreak-ce ]] || die "已有非服务用户的数据目录 $state" "The service account does not own the data directory at $state"
  fi
  if [[ ! -e $unit && ! -e $state/admin.token && ! -e $state/community.sqlite3 ]]; then fresh=1; fi
}

cleanup() {
  local result=$?
  trap - EXIT
  set +e
  if (( rollback )); then
    say '安装未完成，正在恢复原程序和服务状态。数据目录保持不变。' 'Installation did not finish. Restoring the previous binary and service state. The data directory is unchanged.' >&2
    if [[ $mode == service ]]; then
      systemctl stop firebreak-ce 2>/dev/null
      systemctl stop firebreak-cap 2>/dev/null
    fi
    if [[ -f $tmp/old.binary ]]; then
      install -m 0755 "$tmp/old.binary" "$pending" && mv -fT -- "$pending" "$binary"
    else
      rm -f -- "$binary"
    fi
    if [[ -f $tmp/old.cap_binary ]]; then
      install -m 0755 "$tmp/old.cap_binary" "$cap_pending" && mv -fT -- "$cap_pending" "$cap_binary"
    else
      rm -f -- "$cap_binary"
    fi
    if [[ $mode == service ]]; then
      if (( !was_enabled )); then systemctl disable firebreak-ce 2>/dev/null; fi
      if (( !cap_was_enabled )); then systemctl disable firebreak-cap 2>/dev/null; fi
      if [[ -f $tmp/old.unit ]]; then cp -p -- "$tmp/old.unit" "$unit"; else rm -f -- "$unit"; fi
      if [[ -f $tmp/old.cap_unit ]]; then cp -p -- "$tmp/old.cap_unit" "$cap_unit"; else rm -f -- "$cap_unit"; fi
      systemctl daemon-reload
      if (( cap_was_active )); then systemctl start firebreak-cap; fi
      if (( was_active )); then systemctl start firebreak-ce; fi
    fi
  fi
  if [[ -n $pending ]]; then rm -f -- "$pending"; fi
  if [[ -n $cap_pending ]]; then rm -f -- "$cap_pending"; fi
  rm -rf -- "$tmp"
  exit "$result"
}

start_service() {
  local login='' i ready=0
  install -m 0644 "$tmp/firebreak-cap.service" "$cap_unit"
  install -m 0644 "$tmp/firebreak-ce.service" "$unit"
  systemctl daemon-reload
  systemctl enable firebreak-cap firebreak-ce
  systemctl restart firebreak-cap 2>/dev/null || true
  systemctl restart firebreak-ce
  for ((i=0; i<45; i++)); do
    if systemctl is-active --quiet firebreak-ce &&
       login=$(curl -q --noproxy '*' -fsS --max-time 2 'http://127.0.0.1:9080/local/login-state' 2>/dev/null) &&
       [[ $login == *'"hasAccounts":'* && $login == *'"hasAdmin":'* ]]; then
      ready=1
      break
    fi
    sleep 1
  done
  (( ready )) || die '本机控制台未就绪，请检查 8080、9080 端口和 journalctl -u firebreak-ce' 'The local console is not ready. Check ports 8080 and 9080 and run journalctl -u firebreak-ce.'
  rollback=0
  printf '\nFireBreak CE v%s %s\n' "$version" "$(text '已启动，随开机启动。' 'is running and enabled at boot.')"
  if ! systemctl is-active --quiet firebreak-cap || [[ ! -S /run/firebreak-ce/cap.sock ]]; then
    say '提示：当前宿主机或容器环境未启用网卡直采辅助服务 (firebreak-cap)，NDR 已自动运行于离线抓包与外部数据源模式。' 'Note: Live interface capture helper (firebreak-cap) is unavailable in this host/container environment. NDR is running in offline replay and external data-source mode.'
  fi
  say '本机控制台  http://127.0.0.1:9080' 'Local console  http://127.0.0.1:9080'
  say '远程主机可从自己的电脑运行 ssh -N -L 19080:127.0.0.1:9080 user@server，再访问 http://127.0.0.1:19080' 'For a remote host, run ssh -N -L 19080:127.0.0.1:9080 user@server on your computer and open http://127.0.0.1:19080'
  if [[ $login == *'"hasAccounts":false'* ]]; then
    if (( fresh && interactive )) && [[ -f $state/admin.token && ! -L $state/admin.token ]]; then
      local token
      IFS= read -r token <"$state/admin.token"
      if [[ $token =~ ^[0-9a-f]{64}$ ]]; then
        printf '\n%s  %s\n' "$(text '首次管理令牌（请勿转发）' 'Initial management token (keep private)')" "$token" >/dev/tty
      fi
    fi
    say "请尽快用管理令牌创建 admin，设置密码并填写验证码。令牌文件位于 $state/admin.token。" "Use the management token to create the admin account, set a password and complete the captcha. The token file is at $state/admin.token"
  else
    say '请使用已有本机账号登录。' 'Sign in with your existing local account.'
  fi
  say '查看运行状态  systemctl status firebreak-ce' 'Check status  systemctl status firebreak-ce'
}

main() {
  local opt
  while (( $# )); do
    opt=$1; shift
    case $opt in
      --service|--no-service)
        [[ $mode == ask ]] || die '只能选择一种安装模式' 'Choose only one installation mode.'
        if [[ $opt == --service ]]; then mode=service; else mode=binary; fi ;;
      --version) version=${1:?$(text '缺少版本号' 'Missing version')}; shift ;;
      --github|--offline)
        [[ $source_kind == oss ]] || die '只能选择一个下载来源' 'Choose only one download source.'
        if [[ $opt == --github ]]; then
          source_kind=github; base="$github/latest/download"
        else
          source_kind=offline; offline=${1:?$(text '缺少离线包目录' 'Missing offline directory')}; shift
        fi ;;
      --bin-dir) bin_dir=${1:?$(text '缺少安装目录' 'Missing installation directory')}; shift ;;
      -h|--help) usage; return ;;
      *) die "未知选项 $opt" "Unknown option $opt" ;;
    esac
  done
  if [[ -t 1 && -t 2 ]] && { : </dev/tty; } 2>/dev/null; then interactive=1; fi
  tmp=$(mktemp -d)
  trap cleanup EXIT
  trap 'exit 130' INT TERM HUP
  download
  choose_mode
  need install
  if [[ $mode == service ]]; then prepare_service; fi
  if [[ ! -d $bin_dir ]]; then install -d -m 0755 "$bin_dir"; fi
  [[ ! -L $binary && ( ! -e $binary || -f $binary ) ]] || die "目标路径不是普通文件 $binary" "The destination is not a regular file: $binary"
  [[ ! -L $cap_binary && ( ! -e $cap_binary || -f $cap_binary ) ]] || die "目标路径不是普通文件 $cap_binary" "The destination is not a regular file: $cap_binary"
  pending=$(mktemp "$bin_dir/.firebreak-ce.XXXXXXXX")
  cap_pending=$(mktemp "$bin_dir/.firebreak-cap.XXXXXXXX")
  install -m 0755 "$tmp/firebreak-ce" "$pending"
  install -m 0755 "$tmp/firebreak-cap" "$cap_pending"
  local built
  built=$("$pending" --version)
  [[ $built == "FireBreak v$version · SecVec v"* ]] || die '程序版本与安装包不符' 'The program version does not match the archive.'
  "$cap_pending" --probe >/dev/null || die '采集辅助程序校验失败' 'Capture helper verification failed.'
  if [[ -f $binary ]]; then cp -p -- "$binary" "$tmp/old.binary"; fi
  if [[ -f $cap_binary ]]; then cp -p -- "$cap_binary" "$tmp/old.cap_binary"; fi
  rollback=1
  mv -fT -- "$pending" "$binary"
  mv -fT -- "$cap_pending" "$cap_binary"
  if [[ $mode == service ]]; then
    start_service
  else
    if (( EUID == 0 )); then
      if [[ -n ${SUDO_USER:-} && ${SUDO_USER} != root && ${SUDO_GID:-0} != 0 ]] && command -v setcap >/dev/null 2>&1; then
        chown "0:${SUDO_GID}" "$cap_binary"
        chmod 0750 "$cap_binary"
        setcap cap_net_raw=eip "$cap_binary" 2>/dev/null || true
      else
        say "提示：如需启用实时网卡抓包，请将 $cap_binary 限制为运行用户组 0750 后执行 setcap cap_net_raw=eip。" "Note: For live interface capture, restrict $cap_binary to your operator group (mode 0750) before running setcap cap_net_raw=eip."
      fi
    fi
    rollback=0
    printf '%s %s\n%s  %q --data %q\n' "$built" "$(text '已安装。' 'installed.')" "$(text '启动命令' 'Run')" "$binary" "$HOME/.local/share/firebreak-ce"
    say '启动后打开 http://127.0.0.1:9080，首次管理令牌位于所选数据目录的 admin.token。请尽快创建管理员。' 'Open http://127.0.0.1:9080 after starting the server. Use admin.token in the data directory to create your administrator account promptly.'
  fi
}

base=https://aliyun-oss.yaklang.com/firebreak-ce
github=https://github.com/yaklang/firebreak/releases
unit=/etc/systemd/system/firebreak-ce.service
cap_unit=/etc/systemd/system/firebreak-cap.service
state=/var/lib/firebreak-ce
version='' source_kind=oss mode=ask bin_dir='' pending='' cap_pending='' cap_binary=''
interactive=0 rollback=0 was_active=0 was_enabled=0 cap_was_active=0 cap_was_enabled=0 fresh=0
main "$@"
