#!/usr/bin/env bash
# Independent 2am kill switch for Sanctum Hands (SPEC.md Section 4).
# Does NOT depend on Sanctum Hands being responsive.
set -euo pipefail

TARGET_USER="${SUDO_USER:-$(id -un)}"
TARGET_UID="$(id -u "${TARGET_USER}")"
TARGET_HOME="$(dscl . -read "/Users/${TARGET_USER}" NFSHomeDirectory | awk '{print $2}')"

if [ -z "${TARGET_HOME}" ]; then
  echo "Could not resolve home directory for ${TARGET_USER}" >&2
  exit 1
fi

if [ "$(id -u)" -eq 0 ] && [ "${TARGET_UID}" -ne 0 ]; then
  launchctl asuser "${TARGET_UID}" launchctl bootout "gui/${TARGET_UID}/haus.sanctum.hands" 2>/dev/null || true
else
  launchctl bootout "gui/${TARGET_UID}/haus.sanctum.hands" 2>/dev/null || true
fi
pkill -9 -x SanctumHands 2>/dev/null || true
tccutil reset Accessibility haus.sanctum.hands 2>/dev/null || true
rm -f "${TARGET_HOME}/.sanctum/run/hands/sanctum-hands.sock" "${TARGET_HOME}/.sanctum/run/sanctum-hands.sock"
echo "Sanctum Hands killed, Accessibility TCC grant reset, socket removed."
