#!/bin/bash
cd ~
FENCE=$(printf '\140\140\140')
OUT=/tmp/greenbone_mon_0.0.2_all.md
: > "$OUT"
for f in \
  local/lib/python3/cmk_addons/plugins/greenbone_mon/agent_based/*.py \
  local/lib/python3/cmk_addons/plugins/greenbone_mon/rulesets/*.py \
  local/lib/python3/cmk_addons/plugins/greenbone_mon/libexec/* \
  local/lib/python3/cmk_addons/plugins/greenbone_mon/server_side_calls/*.py \
  local/share/check_mk/locale/packages/greenbone_mon/de/LC_MESSAGES/greenbone_mon.po
do
  case "$f" in
    *.py)  lang=python ;;
    *.ps1) lang=powershell ;;
    *)     lang=text ;;
  esac
  {
    echo "===== $f ====="
    echo "${FENCE}${lang}"
    cat "$f"
    echo "${FENCE}"
    echo
  } >> "$OUT"
done