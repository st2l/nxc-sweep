#!/usr/bin/env bash
#
# nxc-sweep.sh - Run a curated set of NetExec enumeration modules across one or
# more protocols against a target, in one shot.
#
# ONLY read-only / enumeration modules are listed below. No exploits, no
# coercion, no file-write modules - those need a human decision. Edit the arrays
# at the top to add/remove what gets run.
#
# Usage:
#   ./nxc-sweep.sh -t <target> [-u user] [-p pass | -H hash] [-d domain] [opts]
#
#   -t  target: host, IP, CIDR, or file with one host per line   (required)
#   -u  username                                                 (default: '')
#   -p  password
#   -H  NT hash (use instead of -p)
#   -d  domain / realm
#   -P  protocols, comma-separated: ldap,smb,winrm,mssql   (default: ldap,smb)
#   -o  output directory                          (default: nxc-sweep-<target>)
#   -M  modules only - skip the native --flag checks (roast/delegation/etc.)
#   -k  use Kerberos auth (-k)
#   -x  extra args passed verbatim to every nxc call (quote them)
#   -h  help
#
# Examples:
#   ./nxc-sweep.sh -t 10.10.10.5 -u svc -p 'Passw0rd!' -d corp.local
#   ./nxc-sweep.sh -t hosts.txt -u user -H aad3b...:31d6... -P ldap,smb,winrm
#   ./nxc-sweep.sh -t 10.10.10.0/24 -P smb            # null-session SMB sweep
#
set -euo pipefail

# --------------------------------------------------------------------------- #
# Curated SAFE module lists. `nxc <proto> -L` prints everything available;
# these are the read-only enumeration ones. Add or trim freely.
# --------------------------------------------------------------------------- #
LDAP_MODULES=(
  maq                 # ms-DS-MachineAccountQuota
  adcs                # find AD CS servers / templates
  ldap-checker        # LDAP signing & channel binding (relay viability)
  get-desc-users      # passwords/hints left in user descriptions
  user-desc           # same idea, all object descriptions
  find-delegation     # unconstrained / constrained / RBCD
  pso                 # fine-grained password policies
  enum_trusts         # domain/forest trusts
  daclread            # readable interesting DACLs
  group-mem           # privileged group membership
  whoami              # what the supplied creds resolve to
  subnets             # AD sites & subnets
  laps                # LAPS passwords readable by this principal
)

SMB_MODULES=(
  gpp_password        # cpassword in SYSVOL Groups.xml
  gpp_autologin       # autologon creds in SYSVOL
  spider_plus         # crawl readable shares for files (read-only)
  pre2k               # pre-Windows-2000 computer accounts
  enum_av             # installed AV/EDR
  veeam               # Veeam stored creds
  winscp              # WinSCP saved sessions
  putty               # PuTTY saved sessions
)

WINRM_MODULES=()      # add WinRM modules here if you want them

MSSQL_MODULES=(
  mssql_priv          # check for privesc paths on reachable MSSQL
)

WINRM_NATIVE=()       # WinRM has no enum --flags we run by default
MSSQL_NATIVE=()

# Native --flags (not -M modules) run as a single call per protocol. Skipped
# with -M. These are enumeration-only too.
LDAP_NATIVE=(
  --asreproast asrep.txt
  --kerberoasting kerb.txt
  --trusted-for-delegation
  --admin-count
  --gmsa
)
SMB_NATIVE=(
  --shares --users --groups --pass-pol --rid-brute
)

# --------------------------------------------------------------------------- #
usage() { sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

TARGET=""; USER=""; PASS=""; HASH=""; DOMAIN=""
PROTOCOLS="ldap,smb"; OUTDIR=""; MODULES_ONLY=0; KERBEROS=0
EXTRA=()

while getopts ":t:u:p:H:d:P:o:x:Mkh" opt; do
  case "$opt" in
    t) TARGET=$OPTARG ;;
    u) USER=$OPTARG ;;
    p) PASS=$OPTARG ;;
    H) HASH=$OPTARG ;;
    d) DOMAIN=$OPTARG ;;
    P) PROTOCOLS=$OPTARG ;;
    o) OUTDIR=$OPTARG ;;
    x) read -r -a EXTRA <<< "$OPTARG" ;;
    M) MODULES_ONLY=1 ;;
    k) KERBEROS=1 ;;
    h) usage 0 ;;
    :) echo "error: -$OPTARG needs an argument" >&2; usage 1 ;;
    \?) echo "error: unknown flag -$OPTARG" >&2; usage 1 ;;
  esac
done

[ -z "$TARGET" ] && { echo "error: -t <target> is required" >&2; usage 1; }
command -v nxc >/dev/null 2>&1 || { echo "error: nxc (NetExec) not found in PATH" >&2; exit 1; }

[ -z "$OUTDIR" ] && OUTDIR="nxc-sweep-$(printf '%s' "$(basename "$TARGET")" | tr -c 'A-Za-z0-9._-' '_')"
mkdir -p "$OUTDIR"

# Build the shared auth/argument array used by every nxc invocation.
build_auth() {
  AUTH=("$TARGET")
  [ -n "$DOMAIN" ] && AUTH+=(-d "$DOMAIN")
  AUTH+=(-u "$USER")               # empty string -> null/anonymous session
  if [ -n "$HASH" ]; then
    AUTH+=(-H "$HASH")
  else
    AUTH+=(-p "$PASS")             # empty PASS is a valid empty-password attempt
  fi
  [ "$KERBEROS" -eq 1 ] && AUTH+=(-k)
  [ "${#EXTRA[@]}" -gt 0 ] && AUTH+=("${EXTRA[@]}")
  return 0   # never let a false trailing test trip `set -e` on the caller
}
build_auth

run_proto() {
  local proto=$1; shift
  local -n modules=$1; shift
  local -n native=$1
  local log="$OUTDIR/$proto.txt"

  echo "============================================================"
  echo "[*] $proto sweep -> $log"
  echo "============================================================"

  if [ "$MODULES_ONLY" -eq 0 ] && [ "${#native[@]}" -gt 0 ]; then
    echo "--- $proto native checks ---" | tee -a "$log"
    ( cd "$OUTDIR" && nxc "$proto" "${AUTH[@]}" "${native[@]}" ) 2>&1 | tee -a "$log" || true
  fi

  local m
  for m in "${modules[@]}"; do
    echo "--- $proto -M $m ---" | tee -a "$log"
    nxc "$proto" "${AUTH[@]}" -M "$m" 2>&1 | tee -a "$log" || true
  done
}

IFS=',' read -r -a WANTED <<< "$PROTOCOLS"
for proto in "${WANTED[@]}"; do
  case "$proto" in
    ldap)  run_proto ldap  LDAP_MODULES  LDAP_NATIVE ;;
    smb)   run_proto smb   SMB_MODULES   SMB_NATIVE  ;;
    winrm) run_proto winrm WINRM_MODULES WINRM_NATIVE ;;
    mssql) run_proto mssql MSSQL_MODULES MSSQL_NATIVE ;;
    *) echo "warn: unknown protocol '$proto', skipping" >&2 ;;
  esac
done

echo
echo "[+] Done. Results in $OUTDIR/"
ls -1 "$OUTDIR"
