#!/usr/bin/env bash
# Root-owned install of Sanctum Hands.app + Aqua user LaunchAgent (gui/<uid>).
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
  echo "Run this as yourself, without sudo. It asks for your password when it needs it." >&2
  exit 1
fi

REQUIREMENT='identifier "haus.sanctum.hands"'
while [ "$#" -gt 0 ]; do
  case "$1" in
    --require)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "Usage: $0 [--require 'REQUIREMENT']" >&2
        exit 2
      fi
      REQUIREMENT="$2"
      shift 2
      ;;
    --require=*)
      REQUIREMENT="${1#--require=}"
      if [ -z "${REQUIREMENT}" ]; then
        echo "Usage: $0 [--require 'REQUIREMENT']" >&2
        exit 2
      fi
      shift
      ;;
    *)
      echo "Unknown argument: $1" >&2
      echo "Usage: $0 [--require 'REQUIREMENT']" >&2
      exit 2
      ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_APP="${ROOT}/build/Sanctum Hands.app"
DEST_DIR="/Library/Application Support/Sanctum/Hands"
DEST_APP="${DEST_DIR}/Sanctum Hands.app"

TARGET_USER="$(id -un)"
TARGET_UID="$(id -u)"
TARGET_HOME="$(dscl . -read "/Users/${TARGET_USER}" NFSHomeDirectory | awk '{print $2}')"

if [ -z "${TARGET_HOME}" ] || [ ! -d "${TARGET_HOME}" ]; then
  echo "Could not resolve home directory for ${TARGET_USER}." >&2
  exit 1
fi

# The files below are written as you, never as root. A folder may be a link to another disk,
# but the folder that it leads to must be yours, and nobody else may write to it freely.
assert_mine() {
  local dir="$1" real owner mode
  while [ ! -d "${dir}" ] && [ "${dir}" != "/" ]; do
    if [ -L "${dir}" ]; then
      echo "[install-hands] Refusing a link that leads nowhere: ${dir}" >&2
      exit 1
    fi
    dir="$(dirname "${dir}")"
  done
  real="$(cd "${dir}" 2>/dev/null && pwd -P)" || real=""
  if [ -z "${real}" ]; then
    echo "[install-hands] Refusing a folder that does not open: ${dir}" >&2
    exit 1
  fi
  owner="$(stat -f %u "${real}")"
  mode="$(stat -f %Lp "${real}")"
  if [ "${owner}" != "${TARGET_UID}" ] || [ $(( 0${mode} & 002 )) -ne 0 ]; then
    echo "[install-hands] Refusing a folder that is not only yours: ${real}" >&2
    exit 1
  fi
}

PLIST="${TARGET_HOME}/Library/LaunchAgents/haus.sanctum.hands.plist"
LIVE_DIR="${TARGET_HOME}/.sanctum/launchagents/live"
PLIST_DEST="${PLIST}"
if [ -d "${LIVE_DIR}" ]; then
  assert_mine "${LIVE_DIR}"
  PLIST_DEST="${LIVE_DIR}/haus.sanctum.hands.plist"
fi
TOKEN_FILE="${TARGET_HOME}/.sanctum/secrets/sanctum-hands.token"
SHARED_RUN_DIR="${TARGET_HOME}/.sanctum/run"
RUN_DIR="${SHARED_RUN_DIR}/hands"
LOG_DIR="${TARGET_HOME}/.openclaw/logs"
SOCK_PATH="${RUN_DIR}/sanctum-hands.sock"
LEGACY_SOCK_PATH="${SHARED_RUN_DIR}/sanctum-hands.sock"

if [ ! -d "${SRC_APP}" ]; then
  echo "Build and sign first: make sign" >&2
  exit 1
fi

# Look at all folders before anything is changed.
assert_mine "$(dirname "${TOKEN_FILE}")"
if [ -L "${TOKEN_FILE}" ]; then
  echo "[install-hands] Refusing symbolic link at token path: ${TOKEN_FILE}" >&2
  exit 1
fi
assert_mine "${SHARED_RUN_DIR}"
assert_mine "${RUN_DIR}"
assert_mine "${LOG_DIR}"
assert_mine "$(dirname "${PLIST}")"
assert_mine "$(dirname "${PLIST_DEST}")"
if [ -L "${PLIST_DEST}" ]; then
  echo "[install-hands] Refusing symbolic link at plist destination: ${PLIST_DEST}" >&2
  exit 1
fi

STAGE_DIR=""
BACKUP_APP=""
cleanup() {
  if [ -n "${BACKUP_APP:-}" ] && [ -d "${BACKUP_APP}" ] && [ ! -d "${DEST_APP}" ]; then
    sudo mv "${BACKUP_APP}" "${DEST_APP}" 2>/dev/null || true
  fi
  if [ -n "${STAGE_DIR:-}" ] && [ -d "${STAGE_DIR}" ]; then
    sudo rm -rf "${STAGE_DIR}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "[install-hands] Installing root-owned bundle into ${DEST_APP}..."
sudo mkdir -p "${DEST_DIR}"
sudo chmod 755 "${DEST_DIR}"

STAGE_DIR="$(sudo mktemp -d "${DEST_DIR}/.install.XXXXXX")"
sudo chmod 700 "${STAGE_DIR}"
STAGED_APP="${STAGE_DIR}/Sanctum Hands.app"

sudo ditto --noacl --noextattr --noqtn "${SRC_APP}" "${STAGED_APP}"
sudo chmod -RN "${STAGED_APP}"

SYMLINKS="$(sudo find "${STAGED_APP}" -type l)"
if [ -n "${SYMLINKS}" ]; then
  echo "[install-hands] Refusing bundle containing symbolic links:" >&2
  printf '%s\n' "${SYMLINKS}" >&2
  exit 1
fi

sudo chown -R root:wheel "${STAGED_APP}"
sudo chmod -R u=rwX,go=rX "${STAGED_APP}"
sudo codesign --verify --deep --strict -R "=${REQUIREMENT}" "${STAGED_APP}"

if [ -e "${DEST_APP}" ] || [ -L "${DEST_APP}" ]; then
  BACKUP_APP="${STAGE_DIR}/Sanctum Hands.app.old"
  sudo mv "${DEST_APP}" "${BACKUP_APP}"
fi
sudo mv "${STAGED_APP}" "${DEST_APP}"
if [ -n "${BACKUP_APP}" ]; then
  sudo rm -rf "${BACKUP_APP}"
  BACKUP_APP=""
fi
sudo rm -rf "${STAGE_DIR}"
STAGE_DIR=""

mkdir -p "$(dirname "${TOKEN_FILE}")" "${RUN_DIR}" "${LOG_DIR}" "$(dirname "${PLIST}")"
assert_mine "$(dirname "${TOKEN_FILE}")"
assert_mine "${SHARED_RUN_DIR}"
assert_mine "${RUN_DIR}"
assert_mine "${LOG_DIR}"
assert_mine "$(dirname "${PLIST}")"

if [ ! -f "${TOKEN_FILE}" ]; then
  (umask 077; openssl rand -hex 32 > "${TOKEN_FILE}")
  echo "[install-hands] Generated 256-bit bearer token at ${TOKEN_FILE} (mode 0600)."
fi
chmod 600 "${TOKEN_FILE}"
chmod 700 "${RUN_DIR}"
# Preserve shared ~/.sanctum/run group access (0770, group sanctum) for service-user sockets (e.g. force-flow.sock).
if dscl . -read /Groups/sanctum >/dev/null 2>&1; then
  chgrp sanctum "${SHARED_RUN_DIR}" 2>/dev/null || true
  chmod 770 "${SHARED_RUN_DIR}" 2>/dev/null || true
fi
rm -f "${LEGACY_SOCK_PATH}"

cat > "${PLIST_DEST}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>haus.sanctum.hands</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>ProgramArguments</key>
  <array>
    <string>${DEST_APP}/Contents/MacOS/SanctumHands</string>
  </array>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/sanctum-hands.out.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/sanctum-hands.err.log</string>
</dict>
</plist>
EOF
chmod 644 "${PLIST_DEST}"
if [ "${PLIST_DEST}" != "${PLIST}" ]; then
  ln -sfn "${PLIST_DEST}" "${PLIST}"
fi

launchctl bootout "gui/${TARGET_UID}/haus.sanctum.hands" 2>/dev/null || true
launchctl bootstrap "gui/${TARGET_UID}" "${PLIST}"

for _ in $(seq 1 25); do
  [ -S "${SOCK_PATH}" ] && break
  sleep 0.2
done

if [ ! -S "${SOCK_PATH}" ]; then
  echo "[install-hands] Warning: socket not yet present at ${SOCK_PATH}; inspect ${LOG_DIR}/sanctum-hands.err.log" >&2
  exit 1
fi

echo "[install-hands] Live on gui/${TARGET_UID}/haus.sanctum.hands (socket=${SOCK_PATH}, state=LOCKED)."
echo "[install-hands] Grant Accessibility / Device Control and Data Access ONLY to ${DEST_APP} in System Settings > Privacy & Security."
