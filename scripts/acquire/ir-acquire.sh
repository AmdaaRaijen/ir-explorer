#!/usr/bin/env bash
# IR Explorer acquisition script.
#
#   bash ir-acquire.sh [OUTPUT_DIR [APP_DIR...]]   (run as root; default OUTPUT_DIR is /root/ir-acq)
#
# APP_DIR: absolute path of an application found during triage that lives outside /var/www, e.g. a Node app behind a
#   reverse proxy in /home/nodeapp/app and its pm2 logs /home/nodeapp/.pm2/logs, or /opt/<app>, /srv/<app>. Collected whole
#   (no size limit) as kind `app`. volatile/listen_procs.txt lists where every listening process runs from; the script warns
#   right after the volatile step about one that runs from a dir it will not collect, so you can stop and run it again.
#
# Collects what the IR Explorer needs from a (possibly compromised) Linux web server and packs it into
#   <OUTPUT_DIR>/<HOST>_<TS>.tar.gz   (+ .sha256)
# containing one folder per artifact: <HOST>_<YYYYMMDDTHHMMSSZ>_<kind>/  (same TS for the whole run).
#
# - GNU coreutils, find, tar (GNU), gzip and sha256sum are required. ps, ss/netstat, lsof, who, last, ip are used when present;
#   when one is missing its output file says "not available" and the run continues.
# - Nothing is written outside OUTPUT_DIR. Source files are only read. Symlinks are never followed.
# - Put OUTPUT_DIR on a disk with enough free space (logs and web roots can be many GB), not inside any collected path.
#
# Environment:
#   MAX_FILE_MB  files larger than this are not copied from /var/www (they stay in the listing). Default 50.
#   IR_HOST      override the host name used in folder names (default: short hostname).
#   ROOT         prefix for every source path. ONLY for tests that run the script against a synthetic tree.
#
# Kinds (must match packages/shared/src/acquisition.ts):
#   volatile (collected first), var_log, etc_httpd, etc_apache2, etc_nginx, var_www, app, tmp, system, etc_php, etc_mysql

umask 077
OUT="${1:-/root/ir-acq}"
[ $# -gt 0 ] && shift
APP_DIRS=("${@%/}")
ROOT="${ROOT:-}"
ROOT="${ROOT%/}"
MAX_FILE_MB="${MAX_FILE_MB:-50}"

HOST_RAW="${IR_HOST:-$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown)}"
# the host name is one field of the folder name: letters, digits and '-' only (an underscore would split it)
HOST="$(printf '%s' "$HOST_RAW" | tr -c 'A-Za-z0-9-' '-' | sed 's/^-*//; s/-*$//')"
[ -n "$HOST" ] || HOST=unknown
TS="$(date -u +%Y%m%dT%H%M%SZ)"

say() { printf '%s\n' "$*" >&2; }

if [ -z "$ROOT" ] && [ "$(id -u 2>/dev/null)" != "0" ]; then
  say "WARNING: not running as root, files that only root can read will be missing (see the *_errors.txt files)."
fi
case "$OUT" in
  /tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*|/var/www|/var/www/*|/var/log|/var/log/*|/etc|/etc/*)
    if [ -z "$ROOT" ]; then say "ERROR: the output directory must not be inside a collected path ($OUT)"; exit 1; fi ;;
esac
for a in "${APP_DIRS[@]}"; do
  case "$a" in /?*) ;; *) say "ERROR: APP_DIR must be an absolute path below / ($a)"; exit 1 ;; esac
  case "$OUT/" in "$a"/*) say "ERROR: the output directory must not be inside a collected path ($OUT is in $a)"; exit 1 ;; esac
done
mkdir -p "$OUT" || { say "ERROR: cannot create $OUT"; exit 1; }
say "IR acquisition on $HOST at $TS (UTC)"
say "Output: $OUT"
say "WARNING: make sure this disk has enough free space for logs and web roots:"
df -h "$OUT" 2>/dev/null | sed 's/^/    /' >&2

# run_to FILE CMD [ARGS...]: output of the command goes to FILE; a missing command is recorded, never fatal
run_to() {
  local f="$1"; shift
  if command -v "$1" >/dev/null 2>&1; then { "$@" 2>&1; } > "$f" || true; else echo "not available: $1" > "$f"; fi
}

collect_volatile() {
  local d="$OUT/${HOST}_${TS}_volatile"
  mkdir -p "$d"
  say "[volatile] collecting"
  {
    echo "collected_utc: $(date -u '+%Y-%m-%d %H:%M:%S')"
    echo "collected_local: $(date '+%Y-%m-%d %H:%M:%S %z')"
    echo "hostname: $(hostname 2>/dev/null)"
    echo "uptime: $(uptime 2>/dev/null)"
    [ -r /proc/uptime ] && echo "proc_uptime: $(cat /proc/uptime)"
    command -v timedatectl >/dev/null 2>&1 && timedatectl 2>&1
  } > "$d/00_time.txt" 2>&1
  if command -v ps >/dev/null 2>&1; then
    { ps -eo pid,ppid,user,lstart,etime,args --forest 2>&1 || ps -ef 2>&1; } > "$d/ps_tree.txt"
  else echo "not available: ps" > "$d/ps_tree.txt"; fi
  if command -v ss >/dev/null 2>&1; then run_to "$d/net_conn.txt" ss -tunap
  elif command -v netstat >/dev/null 2>&1; then run_to "$d/net_conn.txt" netstat -tunap
  else echo "not available: ss, netstat" > "$d/net_conn.txt"; fi
  # where each listening process runs from: an app behind a reverse proxy (Node, Python, Java) has no DocumentRoot to point at it.
  # Children too: in pm2 cluster mode (and gunicorn, php-fpm) the master holds the socket from / and the workers run the app;
  # not those of pid 1, which listens for socket activation and is the parent of every service.
  local lp
  lp="$( { ss -ltunpH 2>/dev/null || netstat -ltunp 2>/dev/null; } | grep -o 'pid=[0-9]\+\|[0-9]\+/' | tr -dc '0-9\n' | sort -un)"
  {
    printf '# pid\tuser\tcwd\texe\tcmdline (processes with a listening TCP/UDP socket, and their children)\n'
    for p in $( { echo "$lp"; for q in $lp; do [ "$q" = 1 ] || ps -o pid= --ppid "$q" 2>/dev/null; done; } | tr -dc '0-9\n' | sort -un); do
      [ -d "/proc/$p" ] || continue
      printf '%s\t%s\t%s\t%s\t%s\n' "$p" "$(stat -c %U "/proc/$p" 2>/dev/null)" "$(readlink "/proc/$p/cwd" 2>/dev/null)" \
        "$(readlink "/proc/$p/exe" 2>/dev/null)" "$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null)"
    done
  } > "$d/listen_procs.txt" 2>&1
  if command -v lsof >/dev/null 2>&1; then run_to "$d/lsof.txt" lsof -n -P; else echo "not available: lsof" > "$d/lsof.txt"; fi
  { who -a 2>&1; echo; w 2>&1; } > "$d/who.txt" 2>&1 || true
  if command -v last >/dev/null 2>&1; then { last -aF 2>&1 | head -5000; } > "$d/last.txt"; else echo "not available: last" > "$d/last.txt"; fi
  uname -a > "$d/uname.txt" 2>&1
  if command -v ip >/dev/null 2>&1; then { ip addr 2>&1; echo; ip route 2>&1; echo; ip neigh 2>&1; } > "$d/ip_addr.txt"
  elif command -v ifconfig >/dev/null 2>&1; then run_to "$d/ip_addr.txt" ifconfig -a
  else echo "not available: ip, ifconfig" > "$d/ip_addr.txt"; fi
  {
    for f in "$ROOT"/var/spool/cron/* "$ROOT"/var/spool/cron/crontabs/*; do
      [ -f "$f" ] && { echo "=== ${f#"$ROOT"}"; cat "$f" 2>&1; }
    done
  } > "$d/crontabs.txt" 2>&1
}

# collect_files KIND MAX_MB PATH...   (PATH is an absolute server path; MAX_MB 0 = no limit)
# Copies the tree to <KIND>/<absolute tree>, writes <KIND>_listing.txt (complete, also for files that were not copied),
# <KIND>_times.txt ("<atime epoch> <ctime epoch> <path>", complete) and <KIND>_original.sha256 (of the copied files, computed here on the server).
collect_files() {
  local kind="$1" maxmb="$2"; shift 2
  local d="$OUT/${HOST}_${TS}_${kind}" err p
  local present=() srcs=() prune=()
  for p in "$@"; do
    if [ -e "$ROOT$p" ] || [ -L "$ROOT$p" ]; then present+=("${p#/}"); srcs+=("$ROOT$p"); fi
  done
  if [ "${#present[@]}" -eq 0 ]; then say "[$kind] nothing found, skipped"; return; fi
  mkdir -p "$d/$kind"
  err="$d/${kind}_errors.txt"
  say "[$kind] copying: ${present[*]}"
  if [ "$maxmb" -gt 0 ]; then prune=( -not \( -type f -size "+${maxmb}M" \) ); fi
  # atime/ctime of the SOURCE, before tar reads the files (reading them updates atime); ls -l only shows mtime
  ( cd "${ROOT:-/}" && find "${present[@]}" -printf '%A@ %C@ /%p\n' ) > "$d/${kind}_times.txt" 2>>"$err"
  # find lists every entry (no symlink following), tar stores exactly that list and keeps modes and mtimes
  ( cd "${ROOT:-/}" && find "${present[@]}" "${prune[@]}" -print0 2>>"$err" | tar --null --no-recursion -T - -cf - 2>>"$err" ) \
    | tar -xf - -C "$d/$kind" 2>>"$err"
  # listing of the SOURCE (not of the copy): complete even where a file was skipped or unreadable
  LC_ALL=C ls -laR --time-style=full-iso "${srcs[@]}" 2>>"$err" \
    | awk -v r="$ROOT" '{ if (r != "") { i = index($0, r "/"); if (i > 0) $0 = substr($0, 1, i - 1) substr($0, i + length(r)) } print }' \
    > "$d/${kind}_listing.txt"
  ( cd "$d/$kind" && find . -type f -print0 | xargs -0 -r sha256sum ) > "$d/${kind}_original.sha256" 2>>"$err"
  [ -s "$err" ] || rm -f "$err"
}

# ---- 1. volatile first: it disappears on reboot
collect_volatile
# a listening process that runs from a dir this run does not collect: its code would be missing
while IFS=$'\t' read -r p u cwd _; do
  case "$cwd" in ""|/|/var/www|/var/www/*) continue ;; esac
  covered=
  for a in "${APP_DIRS[@]}"; do case "$cwd/" in "$a"/*) covered=1 ;; esac; done
  [ -n "$covered" ] || say "WARNING: pid $p ($u, a listener or its child) runs from $cwd, which is not collected. If it is the application, stop (Ctrl+C) and run again with that dir (and its log dir) as APP_DIR."
done < <(grep -v '^#' "$OUT/${HOST}_${TS}_volatile/listen_procs.txt")

# ---- 2. files
# var_log: /var/log
collect_files var_log 0 /var/log
# etc_httpd: /etc/httpd (RHEL / CentOS layout; this is the one the importer understands)
collect_files etc_httpd 0 /etc/httpd
# etc_apache2: /etc/apache2 (Debian / Ubuntu layout)
collect_files etc_apache2 0 /etc/apache2
# etc_nginx: /etc/nginx
collect_files etc_nginx 0 /etc/nginx
# var_www: /var/www, files above MAX_FILE_MB stay in the listing only
collect_files var_www "$MAX_FILE_MB" /var/www
# app: the APP_DIR arguments, whole (chosen by the responder, logs included)
collect_files app 0 "${APP_DIRS[@]}"
# tmp: /tmp /var/tmp /dev/shm
collect_files tmp 0 /tmp /var/tmp /dev/shm
# system: /etc/passwd /etc/group /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly
#         /var/spool/cron /etc/systemd/system /usr/lib/systemd/system /etc/ssh/sshd_config
#         /root/.bash_history /root/.ssh/authorized_keys /home/*/.bash_history /home/*/.ssh/authorized_keys
SYS=(/etc/passwd /etc/group /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly
     /var/spool/cron /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /etc/ssh/sshd_config
     /root/.bash_history /root/.ssh/authorized_keys)
for h in "$ROOT"/home/*; do
  [ -d "$h" ] || continue
  u="${h#"$ROOT"}"
  SYS+=("$u/.bash_history" "$u/.ssh/authorized_keys")
done
collect_files system 0 "${SYS[@]}"
# etc_php: /etc/php.ini /etc/php.d /etc/php-fpm.d /etc/php
collect_files etc_php 0 /etc/php.ini /etc/php.d /etc/php-fpm.conf /etc/php-fpm.d /etc/php
# etc_mysql: /etc/my.cnf /etc/my.cnf.d /etc/mysql
collect_files etc_mysql 0 /etc/my.cnf /etc/my.cnf.d /etc/mysql

# ---- 3. pack
ARCHIVE="${HOST}_${TS}.tar.gz"
say "Packing $OUT/$ARCHIVE"
( cd "$OUT" && tar -czf "$ARCHIVE" "${HOST}_${TS}_"*/ ) || { say "ERROR: packing failed"; exit 1; }
( cd "$OUT" && sha256sum "$ARCHIVE" > "$ARCHIVE.sha256" )
SIZE="$(wc -c < "$OUT/$ARCHIVE" | tr -d ' ')"
say ""
say "Done."
say "  archive: $OUT/$ARCHIVE"
say "  size:    $SIZE bytes"
say "  sha256:  $(cut -d' ' -f1 "$OUT/$ARCHIVE.sha256")"
say "Copy the archive and the .sha256 file off this server and compare the hash on the receiving side."
