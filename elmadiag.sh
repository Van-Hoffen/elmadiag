#!/usr/bin/env bash
# =============================================================================
# elmadiag.sh — диагностика инстанса ELMA365 On-Premises
#
#   Собирает техническое состояние хоста, Docker, Kubernetes, зависимостей
#   (PostgreSQL, MongoDB, RabbitMQ, MinIO, Valkey) и приложения, затем выдаёт
#   список отклонений и ранжированные гипотезы о причине неисправности.
#
#   Строго read-only: ничего не запускает, не останавливает и не меняет.
#   Пишет только в каталог отчёта и свой lock-файл.
#
#   Режимы:
#     (по умолчанию)   сбор + гипотезы на bash (без зависимостей)
#     --analyze [DIR]  только анализ готового отчёта (python3, если есть)
#     --fetch-analyzer скачать анализатор и провести анализ
#
#   Автор: ELMA365 Diagnostics. Основано на Van-Hoffen/elmadiag (v1) и
#   официальном elma365-docker.sh --diag.
# =============================================================================

set -u
umask 077
LC_ALL=C
export LC_ALL

VERSION="2.1.0"

# --- значения по умолчанию ---------------------------------------------------
REPORT_DIR=""
OUTPUT_ROOT=""
ELMA_CONTAINER=""
SINCE="2h"
JOURNAL_SINCE="24 hours ago"
TOTAL_TIMEOUT=900
CMD_TIMEOUT=30
MAX_SIZE_MB=50
RETENTION_DAYS=14
QUIET=0
ASSUME_YES=0
ANALYZE_ONLY=""
FETCH_ANALYZER=0
ANALYZER_PATH=""
NO_PYTHON=0
OFFLINE=0
ARCHIVE=0
TARGET_IP=""
TARGET_PORT=""
HOST_HEADER=""
VERBOSE=0

# --- внутреннее состояние ----------------------------------------------------
RAN_START=$(date +%s)
DEADLINE=0
FINDINGS=""
METRICS=""
ENTITIES=""
HYPOTHESES=""
RAW_DIR=""
REPORT=""
CMDLOG=""
KUBECTL=""
HELM=""
KUBE_OK=0
APP_NS=""
DEPS_NS="default"
ELMA_VERSION=""
CHART_VERSION=""
KIND_NODE=""
PYTHON_BIN=""
ANALYZER=""
REPORT_MODE="bash"

# --- цвета -------------------------------------------------------------------
if [ -t 1 ] && [ "${NO_COLOR:-}" = "" ]; then
  C_R=$'\033[31m'; C_Y=$'\033[33m'; C_G=$'\033[32m'; C_B=$'\033[36m'; C_D=$'\033[2m'; C_0=$'\033[0m'
else
  C_R=""; C_Y=""; C_G=""; C_B=""; C_D=""; C_0=""
fi

# =============================================================================
# Служебное
# =============================================================================

usage() {
  cat <<'EOF'
elmadiag.sh — диагностика инстанса ELMA365 On-Premises (read-only)

Использование:
  ./elmadiag.sh [опции]              сбор + анализ
  ./elmadiag.sh --analyze DIR        только анализ готового отчёта
  ./elmadiag.sh --fetch-analyzer     скачать анализатор и проанализировать

Опции:
  -o, --output-dir DIR    куда писать отчёты (по умолчанию ./elmadiag-reports)
      --report-dir DIR    каталог конкретного отчёта (без подкаталога с датой)
      --container NAME    имя контейнера ELMA365 (по умолчанию определяется)
      --since SPEC        период журналов приложения (по умолчанию 2h)
      --journal-since S   период системного журнала (по умолчанию "24 hours ago")
      --timeout SEC       общий бюджет времени, сек (по умолчанию 900)
      --cmd-timeout SEC   таймаут одной команды, сек (по умолчанию 30)
      --max-size-mb N     лимит размера сырых данных (по умолчанию 50)
      --retention-days N  сколько хранить отчёты (по умолчанию 14, 0 = вечно)
      --target-ip IP      адрес для HTTP-проверки (по умолчанию из конфигурации)
      --target-port N     порт HTTP-проверки (по умолчанию 443)
      --host-header NAME  заголовок Host для HTTP-проверки
      --analyze [DIR]     не собирать, только анализировать
      --analyzer PATH     путь к elmadiag_analyze.py
      --fetch-analyzer    скачать анализатор (нужен интернет и подтверждение)
      --no-python         принудительно только bash-анализ
      --offline           запретить любые сетевые обращения
      --archive           упаковать отчёт в tar.gz
  -y, --yes               не задавать вопросов
  -q, --quiet             меньше вывода
  -v, --verbose           больше вывода
  -h, --help              эта справка
  -V, --version           версия

Коды выхода:
  0  критичных отклонений нет
  1  есть отклонения (WARN/FAIL)
  2  ошибка запуска или окружения
  3  сбор неполный (исчерпан бюджет / нет доступа)
EOF
}

log()  { [ "$QUIET" -eq 1 ] || printf '%s\n' "$*"; }
vlog() { [ "$VERBOSE" -eq 1 ] && printf '%s\n' "$*" >&2; return 0; }
err()  { printf '%s\n' "${C_R}ОШИБКА:${C_0} $*" >&2; }
warnmsg() { printf '%s\n' "${C_Y}!${C_0} $*" >&2; }

die() { err "$*"; exit 2; }

budget_ok() {
  [ "$DEADLINE" -eq 0 ] && return 0
  [ "$(date +%s)" -lt "$DEADLINE" ]
}

# Очистка поля для TSV: без табов и переводов строк.
tsv_clean() {
  printf '%s' "${1:-}" | tr '\t\r\n' '   ' | sed -e 's/  */ /g' -e 's/^ //' -e 's/ $//'
}

redact_stream() {
  # Потоковое маскирование. Порядок важен: сначала URL с учётными данными.
  sed -E \
    -e 's#(://)[^:/@[:space:]]+:[^@/[:space:]]+@#\1***:***@#g' \
    -e 's#((PASS|PASSWORD|PASSWD|PWD|SECRET|TOKEN|APIKEY|API_KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY)[A-Z_]*[[:space:]]*[=:][[:space:]]*)("[^"]*"|'"'"'[^'"'"']*'"'"'|[^[:space:],;]+)#\1***#Ig' \
    -e 's#((Authorization|Authorization:)[[:space:]]*Bearer[[:space:]]+)[^[:space:]]+#\1***#Ig' \
    -e 's#(-----BEGIN [A-Z ]*PRIVATE KEY-----).*#\1 *** #' \
    -e 's#([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})#***@\2#g'
}

# --- вывод результатов -------------------------------------------------------

finding() { # level section check message [evidence] [hint]
  local level="$1" section="$2" check="$3" msg="$4"
  local ev="${5:-}" hint="${6:-}"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$level" "$section" "$check" "$(tsv_clean "$msg")" "$(tsv_clean "$ev")" "$(tsv_clean "$hint")" >>"$FINDINGS"
}

metric() { # key value [source]
  printf '%s\t%s\t%s\n' "$1" "$(tsv_clean "${2:-}")" "$(tsv_clean "${3:-}")" >>"$METRICS"
}

entity() { # kind ns name status restarts age [extra]
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$1" "$2" "$3" "$4" "${5:-0}" "$(tsv_clean "${6:-}")" "$(tsv_clean "${7:-}")" >>"$ENTITIES"
}

mget() { awk -F'\t' -v k="$1" '$1==k{print $2; exit}' "$METRICS" 2>/dev/null; }
mnum() { mget "$1" | grep -E '^-?[0-9]+([.][0-9]+)?$' || echo ""; }

# --- запуск команд -----------------------------------------------------------

cap() { # id timeout cmd...
  local id="$1" tmo="$2"; shift 2
  local out="$RAW_DIR/$id.txt"
  local start rc=0
  if ! budget_ok; then
    finding SKIP "system" "$id" "Сбор пропущен: исчерпан бюджет времени" "" ""
    return 1
  fi
  start=$(date +%s)
  timeout "$tmo" "$@" >"$out.tmp" 2>&1 || rc=$?
  redact_stream <"$out.tmp" >"$out"
  rm -f "$out.tmp"
  # усечение
  if [ "$(wc -c <"$out")" -gt $((MAX_SIZE_MB * 1024 * 1024 / 8)) ]; then
    head -c $((MAX_SIZE_MB * 1024 * 1024 / 8)) "$out" >"$out.cut"
    printf '\n[обрезано: превышен лимит размера]\n' >>"$out.cut"
    mv "$out.cut" "$out"
  fi
  printf '%s\t%s\t%s\n' "$id" "$rc" "$(( $(date +%s) - start ))" >>"$CMDLOG"
  vlog "  cap $id rc=$rc $(( $(date +%s) - start ))s"
  return $rc
}

caps() { # id timeout "shell command"
  local id="$1" tmo="$2" cmd="$3"
  cap "$id" "$tmo" sh -c "$cmd"
}

kout() { # выполнить kubectl-команду и вернуть stdout
  timeout "$CMD_TIMEOUT" sh -c "$1" 2>/dev/null
}

pg_sql() { # id "SQL" — запрос передаётся через stdin, пароль не попадает в аргументы
  local id="$1" q="${2:-}" tmp="${TMPDIR:-/tmp}/.elmadiag.sql.$$"
  printf '%s\n' "$q" >"$tmp"
  cap "$id" "$CMD_TIMEOUT" sh -c "$KUBECTL -n $DEPS_NS exec -i $PG_POD -- sh -c 'PGPASSWORD=\$(cat \"\$POSTGRES_PASSWORD_FILE\") psql -U postgres -h 127.0.0.1 -tA -f -'" <"$tmp"
  rm -f "$tmp"
}

kcaps() { # id timeout "kubectl args"
  caps "$1" "${2:-$CMD_TIMEOUT}" "$KUBECTL ${3:-}"
}

# =============================================================================
# Аргументы
# =============================================================================

while [ $# -gt 0 ]; do
  case "$1" in
    -o|--output-dir)   OUTPUT_ROOT="${2:-}"; shift 2 ;;
    --report-dir)       REPORT_DIR="${2:-}"; shift 2 ;;
    --container)        ELMA_CONTAINER="${2:-}"; shift 2 ;;
    --since)            SINCE="${2:-}"; shift 2 ;;
    --journal-since)    JOURNAL_SINCE="${2:-}"; shift 2 ;;
    --timeout)          TOTAL_TIMEOUT="${2:-}"; shift 2 ;;
    --cmd-timeout)      CMD_TIMEOUT="${2:-}"; shift 2 ;;
    --max-size-mb)      MAX_SIZE_MB="${2:-}"; shift 2 ;;
    --retention-days)   RETENTION_DAYS="${2:-}"; shift 2 ;;
    --target-ip)        TARGET_IP="${2:-}"; shift 2 ;;
    --target-port)      TARGET_PORT="${2:-}"; shift 2 ;;
    --host-header)      HOST_HEADER="${2:-}"; shift 2 ;;
    --analyze)
      if [ $# -ge 2 ] && [ "${2#-}" = "$2" ] && [ -d "${2:-}" ]; then
        ANALYZE_ONLY="$2"; shift 2
      else
        ANALYZE_ONLY="auto"; shift
      fi ;;
    --analyzer)         ANALYZER_PATH="${2:-}"; shift 2 ;;
    --fetch-analyzer)   FETCH_ANALYZER=1; shift ;;
    --no-python)        NO_PYTHON=1; shift ;;
    --offline)          OFFLINE=1; shift ;;
    --archive)          ARCHIVE=1; shift ;;
    -y|--yes)           ASSUME_YES=1; shift ;;
    -q|--quiet)         QUIET=1; shift ;;
    -v|--verbose)       VERBOSE=1; shift ;;
    -h|--help)          usage; exit 0 ;;
    -V|--version)       printf 'elmadiag %s\n' "$VERSION"; exit 0 ;;
    *) err "неизвестный аргумент: $1"; usage >&2; exit 2 ;;
  esac
done

case "$TOTAL_TIMEOUT" in ''|*[!0-9]*) die "--timeout должен быть числом" ;; esac
case "$CMD_TIMEOUT" in ''|*[!0-9]*) die "--cmd-timeout должен быть числом" ;; esac
[ "$CMD_TIMEOUT" -lt 1 ] && CMD_TIMEOUT=1
[ "$TOTAL_TIMEOUT" -gt 0 ] && DEADLINE=$((RAN_START + TOTAL_TIMEOUT))

# =============================================================================
# Окружение
# =============================================================================

SCRIPT_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo ".")

detect_environment() {
  local inside=0
  [ -f /.dockerenv ] && inside=1
  [ "${KUBERNETES_SERVICE_HOST:-}" != "" ] && inside=1

  # kubectl на хосте?
  if command -v kubectl >/dev/null 2>&1 && kout "kubectl version --client" >/dev/null 2>&1; then
    KUBECTL="kubectl"
  fi

  # контейнер ELMA365
  if [ -z "$ELMA_CONTAINER" ] && command -v docker >/dev/null 2>&1; then
    local c
    for c in $(docker ps --format '{{.Names}}' 2>/dev/null); do
      case "$c" in
        elma365|*elma365*) ELMA_CONTAINER="$c"; break ;;
      esac
    done
  fi

  if [ -z "$KUBECTL" ] && [ -n "$ELMA_CONTAINER" ] && command -v docker >/dev/null 2>&1; then
    KUBECTL="docker exec -i $ELMA_CONTAINER kubectl"
  fi

  if [ -z "$KUBECTL" ] && [ "$inside" -eq 1 ] && command -v kubectl >/dev/null 2>&1; then
    KUBECTL="kubectl"
  fi

  # helm
  if command -v helm >/dev/null 2>&1; then
    HELM="helm"
  elif [ -n "$ELMA_CONTAINER" ]; then
    HELM="docker exec $ELMA_CONTAINER helm"
  fi

  if [ -n "$KUBECTL" ] && kout "$KUBECTL get ns" >/dev/null 2>&1; then
    KUBE_OK=1
  else
    KUBE_OK=0
  fi

  # python3
  if [ "$NO_PYTHON" -eq 0 ]; then
    if command -v python3 >/dev/null 2>&1; then
      PYTHON_BIN=$(command -v python3)
    fi
  fi
}

detect_namespaces() {
  [ "$KUBE_OK" -eq 1 ] || return 0
  local ns=""
  if [ -n "$HELM" ]; then
    ns=$(kout "$HELM list -A 2>/dev/null" | awk '$1=="elma365"{print $2; exit}')
  fi
  if [ -z "$ns" ]; then
    ns=$(kout "$KUBECTL get ns -o name" | sed -n 's#^namespace/\(elma365-[a-z0-9]*\)$#\1#p' | head -1)
  fi
  APP_NS="$ns"
  # зависимости
  if kout "$KUBECTL get pod -n default -o name" | grep -q 'postgres'; then
    DEPS_NS="default"
  fi
}

detect_analyzer() {
  [ -n "$ANALYZER_PATH" ] && { [ -f "$ANALYZER_PATH" ] && ANALYZER="$ANALYZER_PATH"; return 0; }
  local cand
  for cand in \
    "$SCRIPT_DIR/analyze/elmadiag_analyze.py" \
    "$SCRIPT_DIR/elmadiag_analyze.py" \
    "$HOME/.local/share/elmadiag/elmadiag_analyze.py"; do
    if [ -f "$cand" ]; then ANALYZER="$cand"; return 0; fi
  done
  return 0
}

fetch_analyzer() {
  local url="${ELMADIAG_ANALYZER_URL:-https://raw.githubusercontent.com/Van-Hoffen/elmadiag/main/analyze/elmadiag_analyze.py}"
  [ "$OFFLINE" -eq 1 ] && { err "--offline: скачивание анализатора запрещено"; return 1; }
  command -v curl >/dev/null 2>&1 || { err "нужен curl для скачивания анализатора"; return 1; }
  if [ "$ASSUME_YES" -eq 0 ]; then
    printf 'Скачать анализатор?\n  %s\n  → %s\n[y/N] ' "$url" "$HOME/.local/share/elmadiag/elmadiag_analyze.py"
    local a=""; read -r a || a="n"
    case "$a" in y|Y|yes|Yes) ;; *) log "Отменено."; return 1 ;; esac
  fi
  local dir="$HOME/.local/share/elmadiag" tmp="$HOME/.local/share/elmadiag/.tmp.$$"
  mkdir -p "$dir" || return 1
  if ! curl -fsSL --max-time 60 "$url" -o "$tmp"; then
    rm -f "$tmp"; err "не удалось скачать: $url"; return 1
  fi
  if ! head -5 "$tmp" | grep -q 'python'; then
    rm -f "$tmp"; err "скачанный файл не похож на python-скрипт"; return 1
  fi
  if [ -n "${ELMADIAG_ANALYZER_SHA256:-}" ]; then
    local got
    got=$(sha256sum "$tmp" | awk '{print $1}')
    if [ "$got" != "$ELMADIAG_ANALYZER_SHA256" ]; then
      rm -f "$tmp"; err "sha256 не совпал: ожидался $ELMADIAG_ANALYZER_SHA256"; return 1
    fi
  fi
  mv "$tmp" "$dir/elmadiag_analyze.py" && chmod 0644 "$dir/elmadiag_analyze.py"
  ANALYZER="$dir/elmadiag_analyze.py"
  log "Анализатор сохранён: $ANALYZER"
}

# =============================================================================
# Секции сбора
# =============================================================================

section() {
  vlog "== $*"
  [ "$QUIET" -eq 1 ] || printf '%s\n' "${C_B}→ $*${C_0}"
}

s_context() {
  section "0. Контекст"
  finding INFO context elmadiag_version "Версия elmadiag: $VERSION" "" ""
  metric elmadiag.version "$VERSION" "self"
  caps context_hostname 10 'hostname; hostname -I 2>/dev/null; uname -a'
  caps context_os 10 'cat /etc/os-release 2>/dev/null'
  caps context_uptime 10 'uptime; echo; date -Is'
  caps context_whoami 5 'id'

  local h; h=$(kout "hostname" 2>/dev/null || hostname 2>/dev/null)
  metric host.hostname "$h" "hostname"

  if [ -f /opt/elma365-setup/config-elma365.txt ]; then
    # только имена параметров, без значений — там пароли
    caps context_setup_config_keys 10 \
      "sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' /opt/elma365-setup/config-elma365.txt | sort -u"
    finding INFO context setup_config "Найден конфигурационный файл установки" "/opt/elma365-setup/config-elma365.txt" ""
  fi

  if [ -n "$ELMA_CONTAINER" ]; then
    metric env.elma_container "$ELMA_CONTAINER" "docker ps"
  fi
  metric env.kube_ok "$KUBE_OK" "kubectl"
  metric env.kubectl "$KUBECTL" "detect"
}

s_host() {
  section "1. Хост"
  caps host_disk 20 'df -hT; echo; df -i'
  caps host_mem 20 'free -h; echo; cat /proc/meminfo | head -25'
  caps host_cpu 20 'nproc; echo; grep -m1 "model name" /proc/cpuinfo; echo; uptime'
  caps host_swap 10 'swapon --show 2>/dev/null; echo; vmstat 1 3 2>/dev/null'
  caps host_top_mem 20 'ps -eo pid,ppid,pcpu,pmem,rss,etime,comm --sort=-rss 2>/dev/null | head -20'
  caps host_top_cpu 20 'ps -eo pid,ppid,pcpu,pmem,rss,etime,comm --sort=-pcpu 2>/dev/null | head -20'

  # --- диск ---
  local root_pct inode_pct
  root_pct=$(df -P / 2>/dev/null | awk 'NR==2{gsub("%","",$5); print $5}')
  inode_pct=$(df -Pi / 2>/dev/null | awk 'NR==2{gsub("%","",$5); print $5}')
  [ -n "${root_pct:-}" ] && metric host.disk_root_used_pct "$root_pct" "df"
  [ -n "${inode_pct:-}" ] && metric host.disk_inode_used_pct "$inode_pct" "df -i"
  if [ -n "${root_pct:-}" ]; then
    if [ "$root_pct" -ge 90 ]; then
      finding FAIL host disk_root "Корневой раздел заполнен на ${root_pct}%" "df / → ${root_pct}%" "du -xhd1 / | sort -h | tail; docker system df"
    elif [ "$root_pct" -ge 80 ]; then
      finding WARN host disk_root "Корневой раздел заполнен на ${root_pct}%" "df / → ${root_pct}%" "du -xhd1 / | sort -h | tail"
    else
      finding OK host disk_root "Место на корневом разделе в норме (${root_pct}%)" "" ""
    fi
  else
    finding SKIP host disk_root "Не удалось определить заполнение корневого раздела" "" "df -h"
  fi
  if [ -n "${inode_pct:-}" ] && [ "$inode_pct" -ge 80 ]; then
    finding WARN host disk_inode "Исчерпание inode: ${inode_pct}%" "df -i / → ${inode_pct}%" "find / -xdev -printf '%h\n' | sort | uniq -c | sort -rn | head"
  fi

  # --- /var/lib/docker ---
  if [ -d /var/lib/docker ]; then
    caps host_docker_disk 25 'du -sh /var/lib/docker 2>/dev/null; echo; du -sh /var/lib/docker/* 2>/dev/null | sort -h | tail -8'
    local du_out
    du_out=$(awk 'NR==1{print $1}' "$RAW_DIR/host_docker_disk.txt" 2>/dev/null)
    if [ -n "${du_out:-}" ]; then
      metric host.docker_dir_size "$du_out" "du"
      case "$du_out" in
        *T) finding WARN host docker_disk "Каталог Docker занимает $du_out" "/var/lib/docker" "docker system df -v" ;;
        *)
          local gb; gb=$(printf '%s' "$du_out" | sed -n 's/^\([0-9]*\)\(\.[0-9]*\)\?G$/\1/p')
          if [ -n "${gb:-}" ] && [ "$gb" -ge 50 ]; then
            finding WARN host docker_disk "Каталог Docker занимает $du_out" "/var/lib/docker" "docker system df -v"
          fi ;;
      esac
    fi
  fi

  # --- память ---
  local mem_total mem_avail avail_pct
  mem_total=$(awk '/MemTotal:/{print $2}' /proc/meminfo 2>/dev/null)
  mem_avail=$(awk '/MemAvailable:/{print $2}' /proc/meminfo 2>/dev/null)
  if [ -n "${mem_total:-}" ] && [ -n "${mem_avail:-}" ] && [ "$mem_total" -gt 0 ]; then
    avail_pct=$(( mem_avail * 100 / mem_total ))
    metric host.mem_total_kb "$mem_total" "/proc/meminfo"
    metric host.mem_available_kb "$mem_avail" "/proc/meminfo"
    metric host.mem_available_pct "$avail_pct" "/proc/meminfo"
    if [ "$avail_pct" -lt 7 ]; then
      finding FAIL host memory "Свободной памяти ${avail_pct}% ($((mem_avail/1024)) МБ из $((mem_total/1024)) МБ)" "MemAvailable" "ps aux --sort=-rss | head; dmesg | grep -i oom"
    elif [ "$avail_pct" -lt 15 ]; then
      finding WARN host memory "Свободной памяти ${avail_pct}% ($((mem_avail/1024)) МБ)" "MemAvailable" "ps aux --sort=-rss | head"
    else
      finding OK host memory "Свободная память: ${avail_pct}% ($((mem_avail/1024)) МБ)" "" ""
    fi
  fi

  # --- load ---
  local load1 ncpu load_pct
  load1=$(awk '{print $1}' /proc/loadavg 2>/dev/null)
  ncpu=$(nproc 2>/dev/null || echo 1)
  if [ -n "${load1:-}" ] && [ "${ncpu:-1}" -gt 0 ]; then
    load_pct=$(awk -v l="$load1" -v c="$ncpu" 'BEGIN{printf "%d", (l/c)*100}')
    metric host.load1 "$load1" "/proc/loadavg"
    metric host.cpu_count "$ncpu" "nproc"
    metric host.load_pct "$load_pct" "loadavg/nproc"
    if [ "$load_pct" -ge 300 ]; then
      finding FAIL host load "Load average $load1 при $ncpu CPU (${load_pct}% нормы)" "/proc/loadavg" "top -b -n1 | head -20"
    elif [ "$load_pct" -ge 150 ]; then
      finding WARN host load "Load average $load1 при $ncpu CPU (${load_pct}% нормы)" "/proc/loadavg" "top -b -n1 | head -20"
    fi
  fi

  # --- OOM ---
  caps host_dmesg_oom 25 "dmesg -T 2>/dev/null | grep -iE 'killed process|out of memory|oom-kill' | tail -40"
  local oom_n=0
  if [ -f "$RAW_DIR/host_dmesg_oom.txt" ]; then
    oom_n=$(awk 'END{print NR+0}' "$RAW_DIR/host_dmesg_oom.txt" 2>/dev/null)
  fi
  metric host.oom_events "$oom_n" "dmesg"
  if [ "${oom_n:-0}" -gt 0 ]; then
    finding FAIL host oom "Ядро убивало процессы из-за нехватки памяти ($oom_n записей)" "$(head -3 "$RAW_DIR/host_dmesg_oom.txt" 2>/dev/null | tr '\n' ';')" "dmesg -T | grep -i 'killed process'"
  else
    finding OK host oom "Признаков OOM в dmesg не найдено" "" ""
  fi

  caps host_journal_err 25 "journalctl -k -p err --since \"$JOURNAL_SINCE\" --no-pager 2>/dev/null | tail -60"
  caps host_psi 10 'cat /proc/pressure/memory /proc/pressure/io /proc/pressure/cpu 2>/dev/null'
  local psi_mem
  psi_mem=$(awk '/^some/{match($0,/avg10=([0-9.]+)/,a); if(a[1]!="")print a[1]}' "$RAW_DIR/host_psi.txt" 2>/dev/null | head -1)
  if [ -n "${psi_mem:-}" ]; then
    metric host.psi_memory_avg10 "$psi_mem" "/proc/pressure/memory"
    awk -v v="$psi_mem" 'BEGIN{exit !(v>=30)}' && finding FAIL host psi_mem "Давление на память: PSI some avg10=${psi_mem}" "/proc/pressure/memory" "free -h; ps aux --sort=-rss | head"
    awk -v v="$psi_mem" 'BEGIN{exit !(v>=30)}' || awk -v v="$psi_mem" 'BEGIN{exit !(v>=10)}' && finding WARN host psi_mem "Заметное давление на память: PSI some avg10=${psi_mem}" "/proc/pressure/memory" ""
  fi

  caps host_limits 15 'ulimit -n; echo; cat /proc/sys/fs/file-nr; echo; sysctl vm.swappiness vm.overcommit_memory vm.max_map_count net.core.somaxconn fs.file-max 2>/dev/null'
  local mapcount
  mapcount=$(awk -F'= *' '/vm.max_map_count/{print $2}' "$RAW_DIR/host_limits.txt" 2>/dev/null | tr -d ' ')
  if [ -n "${mapcount:-}" ]; then
    metric host.vm_max_map_count "$mapcount" "sysctl"
    if [ "$mapcount" -lt 262144 ]; then
      finding WARN host vm_max_map_count "vm.max_map_count=$mapcount, для MongoDB рекомендуется ≥262144" "sysctl vm.max_map_count" "sysctl -w vm.max_map_count=262144 (изменение!)"
    fi
  fi

  caps host_network 20 'cat /etc/resolv.conf 2>/dev/null; echo; ip route 2>/dev/null; echo; ss -s 2>/dev/null; echo; ss -nlptu 2>/dev/null | head -40'
  caps host_firewall 15 'ufw status 2>/dev/null; echo; iptables -S 2>/dev/null | head -30; echo; nft list ruleset 2>/dev/null | head -30'
  caps host_reboots 15 'last -x reboot shutdown 2>/dev/null | head -10'
  caps host_time 15 'timedatectl 2>/dev/null; echo; chronyc tracking 2>/dev/null; echo; cat /etc/timezone 2>/dev/null'

  local ntp_skew
  ntp_skew=$(awk '/System time/{print $4}' "$RAW_DIR/host_time.txt" 2>/dev/null)
  if [ -n "${ntp_skew:-}" ]; then
    metric host.clock_offset_s "$ntp_skew" "chronyc"
    awk -v v="$ntp_skew" 'BEGIN{exit !(v>=60)}' && finding WARN host clock "Смещение часов ${ntp_skew} с" "chronyc tracking" "systemctl restart systemd-timesyncd"
  fi

  # сервисы
  if command -v systemctl >/dev/null 2>&1; then
    caps host_systemd_failed 20 'systemctl --failed --no-pager 2>/dev/null; echo; systemctl list-units --state=failed --no-legend --no-pager 2>/dev/null | wc -l'
    local failed_units
    failed_units=$(systemctl list-units --state=failed --no-legend --no-pager 2>/dev/null | wc -l | tr -d ' ')
    [ -n "${failed_units:-}" ] && metric host.systemd_failed "$failed_units" "systemctl"
    if [ "${failed_units:-0}" -gt 0 ]; then
      finding WARN host systemd_failed "Есть упавшие systemd-юниты: $failed_units" "systemctl --failed" "systemctl status <unit>; journalctl -u <unit> -n 100"
    fi
  fi
}

s_docker() {
  section "2. Docker"
  if ! command -v docker >/dev/null 2>&1; then
    finding SKIP docker docker "Docker не найден на хосте" "" ""
    return 0
  fi
  caps docker_version 15 'docker version 2>&1 | head -40'
  caps docker_info 25 'docker info 2>&1'
  caps docker_daemon_json 10 'cat /etc/docker/daemon.json 2>/dev/null'
  caps docker_ps 25 'docker ps -a --format "{{.Names}}\t{{.Status}}\t{{.Image}}" 2>&1'
  caps docker_df 25 'docker system df -v 2>&1 | head -60'
  caps docker_networks 15 'docker network ls 2>&1'
  caps docker_images_dangling 20 'docker images -f dangling=true --format "{{.ID}} {{.Repository}}:{{.Tag}} {{.Size}}" 2>&1 | head -30'
  caps docker_events 20 "docker events --since 1h --until 0s --filter type=container --format '{{.Time}} {{.Action}} {{.Actor.Attributes.name}}' 2>&1 | tail -40"

  # контейнер ELMA
  if [ -n "$ELMA_CONTAINER" ]; then
    caps docker_elma_status 15 \
      "docker inspect --format 'name={{.Name}} image={{.Config.Image}} state={{.State.Status}} restarts={{.RestartCount}} oom={{.State.OOMKilled}} started={{.State.StartedAt}} memlimit={{.HostConfig.Memory}}' $ELMA_CONTAINER 2>&1"
    local restarts oom
    restarts=$(sed -n 's/.*restarts=\([0-9]*\).*/\1/p' "$RAW_DIR/docker_elma_status.txt" 2>/dev/null)
    oom=$(sed -n 's/.*oom=\([a-z]*\).*/\1/p' "$RAW_DIR/docker_elma_status.txt" 2>/dev/null)
    [ -n "${restarts:-}" ] && metric docker.elma_restarts "$restarts" "docker inspect"
    if [ "${restarts:-0}" -gt 5 ]; then
      finding WARN docker elma_restarts "Контейнер ELMA перезапускался $restarts раз" "docker inspect $ELMA_CONTAINER" "docker logs --tail 300 $ELMA_CONTAINER"
    fi
    [ "$oom" = "true" ] && finding FAIL docker elma_oom "Контейнер ELMA был убит из-за нехватки памяти" "State.OOMKilled=true" "увеличить память или найти утечку"

    caps docker_elma_logs 25 "docker logs --tail 300 $ELMA_CONTAINER 2>&1"

    # внутренний docker и runtime
    caps inner_ps 25 "docker exec $ELMA_CONTAINER sh -c 'docker ps -a --format \"{{.Names}}\t{{.Status}}\"' 2>&1"
    caps inner_docker_info 25 "docker exec $ELMA_CONTAINER sh -c 'docker info 2>&1 | head -40' 2>&1"
    caps inner_processes 20 "docker exec $ELMA_CONTAINER sh -c 'ps aux | head -30' 2>&1"
    caps inner_pids 10 "docker exec $ELMA_CONTAINER sh -c 'ls -la /var/run/docker.pid /var/run/containerd/containerd.pid 2>&1' 2>&1"
    caps inner_disk 20 "docker exec $ELMA_CONTAINER sh -c 'df -h; echo; du -sh /var/lib/docker 2>/dev/null' 2>&1"

    local inner_down
    inner_down=$(grep -c 'dockerd\|containerd' "$RAW_DIR/inner_processes.txt" 2>/dev/null || true)
    if [ "${inner_down:-0}" -eq 0 ]; then
      finding WARN docker inner_runtime "Внутри контейнера ELMA не видно процессов dockerd/containerd" "ps aux внутри контейнера" "docker exec $ELMA_CONTAINER ps aux"
    fi
  else
    finding SKIP docker elma_container "Контейнер ELMA365 не найден" "docker ps" "указать --container"
  fi
}

s_k8s_supported() {
  if [ "$KUBE_OK" -ne 1 ]; then
    finding SKIP k8s core "Kubernetes недоступен: нет kubectl/helm и нет контейнера ELMA365" "KUBECTL='${KUBECTL:-}'" "запустить из-под root на хосте ELMA365"
    return 1
  fi
  return 0
}

s_k8s_core() {
  section "3. Kubernetes: ядро"
  s_k8s_supported || return 0

  caps k8s_version 20 "$KUBECTL version 2>&1 | head -20"
  caps k8s_readyz 20 "$KUBECTL get --raw='/readyz?verbose' 2>&1 | tail -30"
  caps k8s_certs 30 "$KUBECTL get --raw='/healthz/etcd' 2>&1; echo; kubeadm certs check-expiration 2>&1 | head -20"

  kcaps k8s_nodes 30 "get nodes -o wide"
  kcaps k8s_nodes_json 30 "get nodes -o jsonpath='{range .items[*]}{.metadata.name}{\"\\t\"}{.status.conditions[?(@.type==\"Ready\")].status}{\"\\t\"}{.spec.taints[*].key}{\"\\t\"}{.status.nodeInfo.kubeletVersion}{\"\\t\"}{.status.nodeInfo.containerRuntimeVersion}{\"\\n\"}{end}'"

  local nodes_ready
  nodes_ready=$(kout "$KUBECTL get nodes -o jsonpath='{range .items[*]}{.metadata.name}={.status.conditions[?(@.type==\"Ready\")].status}{\"\\n\"}{end}'")
  local total notready
  total=$(printf '%s\n' "$nodes_ready" | awk 'END{print NR+0}')
  notready=$(printf '%s\n' "$nodes_ready" | grep -c '=False' || true)
  metric k8s.nodes_total "$total" "kubectl get nodes"
  metric k8s.nodes_not_ready "$notready" "kubectl get nodes"
  if [ "${notready:-0}" -gt 0 ]; then
    finding FAIL k8s-core nodes "Узлов не в состоянии Ready: $notready из $total" "$(printf '%s' "$nodes_ready" | grep '=False' | tr '\n' ' ')" "kubectl describe node <node>; journalctl -u kubelet"
  else
    finding OK k8s-core nodes "Все узлы Ready ($total)" "" ""
  fi

  kcaps k8s_describe_nodes 40 "describe nodes"
  kcaps k8s_ns 20 "get ns"
  kcaps k8s_system_pods 30 "get pods -n kube-system -o wide"
  kcaps k8s_system_restarts 30 "get pods -n kube-system -o jsonpath='{range .items[*]}{.metadata.name}{\"\\t\"}{.status.phase}{\"\\t\"}{.status.containerStatuses[*].restartCount}{\"\\n\"}{end}'"
  kcaps k8s_coredns_cm 20 "get cm -n kube-system coredns -o yaml"
  kcaps k8s_coredns_logs 25 "logs -n kube-system -l k8s-app=kube-dns --tail=100 --since=1h"

  caps k8s_kubelet_log 25 "journalctl -u kubelet --since \"$JOURNAL_SINCE\" --no-pager 2>/dev/null | grep -iE 'error|failed|unhealthy' | tail -40"
}

s_k8s_workloads() {
  section "4. Kubernetes: нагрузки"
  s_k8s_supported || return 0

  kcaps k8s_pods 40 "get pods -A -o wide"
  kcaps k8s_pod_laststate 30 "get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{\"|\"}{.metadata.name}{\"|\"}{.status.containerStatuses[*].lastState.terminated.finishedAt}{\"|\"}{.status.containerStatuses[*].state.waiting.reason}{\"\\n\"}{end}'"
  local pods_json
  pods_json=$(kout "$KUBECTL get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{\"|\"}{.metadata.name}{\"|\"}{.status.phase}{\"|\"}{.status.containerStatuses[*].restartCount}{\"|\"}{.status.containerStatuses[*].lastState.terminated.reason}{\"|\"}{.status.containerStatuses[*].state.waiting.reason}{\"|\"}{.spec.nodeName}{\"|\"}{.spec.containers[*].image}{\"\\n\"}{end}'")

  local ns name phase restarts lastreason waiting node image rmax
  local not_running=0 total_pods=0
  while IFS='|' read -r ns name phase restarts lastreason waiting node image; do
    [ -n "${name:-}" ] || continue
    total_pods=$((total_pods + 1))
    rmax=0
    local r
    for r in $restarts; do [ "${r:-0}" -gt "$rmax" ] 2>/dev/null && rmax=$r; done
    local reason="${lastreason:-}"
    [ -n "${waiting:-}" ] && reason="$waiting"
    entity pod "$ns" "$name" "$phase" "$rmax" "" "node=$node reason=$reason"
    case "$phase" in
      Running|Succeeded) ;;
      *) not_running=$((not_running + 1)) ;;
    esac
    case "$waiting" in
      CrashLoopBackOff|ImagePullBackOff|ErrImagePull|CreateContainerConfigError|RunContainerError)
        finding FAIL k8s-workloads "pod_wait_$ns.$name" "Под не может запуститься: $ns/$name ($waiting)" "restarts=$rmax phase=$phase" "kubectl -n $ns describe pod $name; kubectl -n $ns logs $name --previous" ;;
      *) ;;
    esac
    if [ -n "${lastreason:-}" ] && [ "$lastreason" != "" ]; then
      case "$lastreason" in
        OOMKilled)
          finding FAIL k8s-workloads "pod_oom_$ns.$name" "Под убит по памяти: $ns/$name" "lastState=OOMKilled restarts=$rmax" "kubectl -n $ns describe pod $name; kubectl top pod -n $ns $name" ;;
        Error|ContainerCannotRun)
          finding WARN k8s-workloads "pod_err_$ns.$name" "Под падал с ошибкой: $ns/$name" "lastState=$lastreason restarts=$rmax" "kubectl -n $ns logs $name --previous --tail=200" ;;
      esac
    fi
    if [ "${rmax:-0}" -ge 50 ]; then
      finding FAIL k8s-workloads "pod_restarts_$ns.$name" "Крайне много рестартов: $ns/$name ($rmax)" "restarts=$rmax phase=$phase" "kubectl -n $ns logs $name --previous --tail=200"
    elif [ "${rmax:-0}" -ge 5 ]; then
      finding WARN k8s-workloads "pod_restarts_$ns.$name" "Много рестартов: $ns/$name ($rmax)" "restarts=$rmax phase=$phase" "kubectl -n $ns describe pod $name"
    fi
  done <<EOF
$pods_json
EOF

  metric k8s.pods_total "$total_pods" "kubectl get pods -A"
  metric k8s.pods_not_running "$not_running" "kubectl get pods -A"

  if [ "${not_running:-0}" -gt 0 ]; then
    finding WARN k8s-workloads pods_not_running "Подов не в Running/Succeeded: $not_running из $total_pods" "kubectl get pods -A" "kubectl get pods -A | grep -vE 'Running|Completed'"
  else
    finding OK k8s-workloads pods_not_running "Все поды в Running/Succeeded ($total_pods)" "" ""
  fi

  kcaps k8s_events 30 "get events -A --sort-by=.lastTimestamp"
  kcaps k8s_deployments 30 "get deploy -A"
  kcaps k8s_statefulsets 25 "get sts -A"
  kcaps k8s_daemonsets 20 "get ds -A"
  kcaps k8s_jobs 25 "get jobs -A"
  kcaps k8s_pvc 25 "get pvc -A"
  kcaps k8s_pv 20 "get pv"

  local pvc_pending
  pvc_pending=$(kout "$KUBECTL get pvc -A --no-headers" | awk '$3!="Bound"' | awk 'END{print NR+0}')
  metric k8s.pvc_pending "$pvc_pending" "kubectl get pvc -A"
  if [ "${pvc_pending:-0}" -gt 0 ]; then
    finding FAIL k8s-workloads pvc "PVC не в состоянии Bound: $pvc_pending" "$(kout "$KUBECTL get pvc -A --no-headers" | awk '$3!="Bound"{print $1"/"$2" "$3}' | head -5 | tr '\n' ';')" "kubectl -n <ns> describe pvc <name>"
  else
    finding OK k8s-workloads pvc "Все PVC в состоянии Bound" "" ""
  fi

  # события Warning
  local warn_events
  warn_events=$(grep -c 'Warning' "$RAW_DIR/k8s_events.txt" 2>/dev/null || true)
  metric k8s.warning_events "$warn_events" "kubectl get events -A"
  if [ "${warn_events:-0}" -gt 20 ]; then
    finding WARN k8s-workloads events "Много предупреждений в событиях кластера: $warn_events" "kubectl get events -A --sort-by=.lastTimestamp" "kubectl get events -A | grep Warning | tail -20"
  fi

  caps k8s_top_pods 20 "$KUBECTL top pods -A 2>&1 | head -25"
  caps k8s_top_nodes 20 "$KUBECTL top nodes 2>&1 | head -10"
}

s_applets() {
  section "4.1 Переносимые сервисы (elma365-applets)"
  s_k8s_supported || return 0

  local ans="elma365-applets"
  if ! kout "$KUBECTL get ns $ans --no-headers" | grep -q .; then
    finding SKIP k8s-workloads applets "Namespace $ans отсутствует: расширения не развёрнуты" "" ""
    return 0
  fi

  caps applet_deployments 25 "$KUBECTL get deploy -n $ans -o wide 2>&1"
  caps applet_babysitter_cfg 20 "$KUBECTL get cm elma365-babysitter-config -n $ans -o yaml 2>&1"
  caps applet_secrets 20 "$KUBECTL get secrets -n $ans --no-headers 2>&1"

  # Секреты, которые babysitter прокидывает сервисам, задаются картой
  # secretMappings в этом ConfigMap. Пустая карта = сервис не получит env.
  local mappings=0
  if ! grep -qiE 'NotFound|not found|Error from server' "$RAW_DIR/applet_babysitter_cfg.txt" 2>/dev/null; then
    mappings=$(awk '
      /^data:/ {d=1; next}
      d && /^[^ ]/ {d=0}
      d && /^  [A-Za-z0-9_.-]+:/ {
        v=$0; sub(/^  [A-Za-z0-9_.-]+: */, "", v)
        if (v != "" && v != "\"\"" && v != "{}" && v != "null") n++
      }
      END {print n+0}' "$RAW_DIR/applet_babysitter_cfg.txt" 2>/dev/null)
  fi

  # у переносимого сервиса не должно быть пусто в env и envFrom
  local total=0 with_env=0 p envnames
  for p in $(awk -F'\t' '$1=="pod" && $2=="elma365-applets" {print $3}' "$ENTITIES" 2>/dev/null | head -20); do
    total=$((total + 1))
    envnames=$(kout "$KUBECTL get pod $p -n $ans -o jsonpath='{.spec.containers[*].env[*].name}{.spec.containers[*].envFrom[*].secretRef.name}{.spec.containers[*].envFrom[*].configMapRef.name}'" | tr -d '\n')
    if [ -n "$envnames" ]; then
      with_env=$((with_env + 1))
    else
      finding WARN k8s-workloads "applet_no_env_$p" "Переносимому сервису не передаются переменные окружения: $p" "env и envFrom в спецификации пода пусты" "kubectl -n $ans get pod $p -o yaml; сверить с cm/elma365-babysitter-config"
    fi
  done

  metric applets.count "$total" "kubectl get pods -n $ans"
  metric applets.without_env "$((total - with_env))" "kubectl get pod -o jsonpath"
  metric applets.secret_mappings "$mappings" "kubectl get cm elma365-babysitter-config"

  if [ "$total" -eq 0 ]; then
    finding OK k8s-workloads applets "Переносимых сервисов нет" "" ""
    return 0
  fi

  if [ "$mappings" -eq 0 ] && [ "$((total - with_env))" -gt 0 ]; then
    finding FAIL k8s-workloads applet_secret_mappings \
      "Сервисам расширений не назначено ни одного секрета: elma365-babysitter-config пуст" \
      "подов: $total, из них без env: $((total - with_env)), secretMappings: 0" \
      "добавить secretMappings в cm/elma365-babysitter-config (elma365.com/ru/help/platform/configmap-secrets.html)"
  elif [ "$mappings" -eq 0 ]; then
    finding WARN k8s-workloads applet_secret_mappings \
      "В elma365-babysitter-config нет ни одного secretMappings" \
      "подов: $total, secretMappings: 0" \
      "проверить, не нужны ли сервисам секреты (БД, SMTP, ключи)"
  else
    finding OK k8s-workloads applet_secret_mappings "Сервисам расширений назначено секретов: $mappings" "" ""
  fi
}

s_elma() {
  section "5. Приложение ELMA365"
  s_k8s_supported || return 0

  if [ -n "$HELM" ]; then
    caps elma_helm_list 25 "$HELM list -A 2>&1"
    caps elma_helm_json 20 "$HELM list -A -o json 2>&1"
    metric elma.app_namespace "${APP_NS:-unknown}" "helm list"
    if [ -n "$APP_NS" ]; then
      caps elma_helm_status 25 "$HELM status elma365 -n $APP_NS 2>&1"
      metric elma.helm_revision "$(awk '/^REVISION:/{print $2}' "$RAW_DIR/elma_helm_status.txt" 2>/dev/null)" "helm status"
      metric elma.helm_status "$(awk '/^STATUS:/{print $2}' "$RAW_DIR/elma_helm_status.txt" 2>/dev/null)" "helm status"
      local hst
      hst=$(awk '/^STATUS:/{print $2}' "$RAW_DIR/elma_helm_status.txt" 2>/dev/null)
      if [ -n "${hst:-}" ] && [ "$hst" != "deployed" ]; then
        finding FAIL elma helm "Релиз helm elma365 в состоянии $hst" "helm status -n $APP_NS" "helm history elma365 -n $APP_NS"
      fi
    fi
    caps elma_helm_dbs 25 "$HELM -n $DEPS_NS status elma365-dbs 2>&1"
  fi

  if [ -z "$APP_NS" ]; then
    finding FAIL elma app_namespace "Namespace приложения не найден: ELMA365 не развёрнута или релиз сломан" "helm list -A | grep elma365; kubectl get ns | grep elma365-" "проверить установку ELMA365"
    return 0
  fi
  finding INFO elma app_namespace "Namespace приложения: $APP_NS" "" ""

  kcaps elma_deploy 25 "-n $APP_NS get deploy"
  kcaps elma_pods 30 "-n $APP_NS get pods -o wide"
  kcaps elma_sts 20 "-n $APP_NS get sts"
  kcaps elma_jobs 20 "-n $APP_NS get jobs"

  local dep_total dep_ready
  dep_total=$(kout "$KUBECTL -n $APP_NS get deploy --no-headers" | awk 'END{print NR+0}')
  dep_ready=$(kout "$KUBECTL -n $APP_NS get deploy --no-headers" | awk '{split($2,a,"/"); if(a[1]==a[2]) print}' | awk 'END{print NR+0}')
  metric elma.deployments_total "$dep_total" "kubectl get deploy"
  metric elma.deployments_ready "$dep_ready" "kubectl get deploy"
  if [ "${dep_total:-0}" -gt 0 ] && [ "${dep_ready:-0}" -lt "${dep_total:-0}" ]; then
    local bad
    bad=$(kout "$KUBECTL -n $APP_NS get deploy --no-headers" | awk '{split($2,a,"/"); if(a[1]!=a[2]) print $1" "$2}' | head -6 | tr '\n' ';')
    if [ $(( dep_total - dep_ready )) -ge 3 ]; then
      finding FAIL elma deployments "Не готовы $((dep_total-dep_ready)) из $dep_total деплойментов" "$bad" "kubectl -n $APP_NS describe deploy <name>"
    else
      finding WARN elma deployments "Не готовы $((dep_total-dep_ready)) из $dep_total деплойментов" "$bad" "kubectl -n $APP_NS describe deploy <name>"
    fi
  elif [ "${dep_total:-0}" -gt 0 ]; then
    finding OK elma deployments "Все деплойменты готовы ($dep_total)" "" ""
  fi

  # версия
  local img
  img=$(kout "$KUBECTL -n $APP_NS get deploy -o jsonpath='{range .items[*]}{.spec.template.spec.containers[0].image}{\"\\n\"}{end}'" | grep -m1 elma365)
  [ -n "${img:-}" ] && metric elma.image "$img" "kubectl get deploy"
  metric elma.helm_chart "$(tr '}' '\n' <"$RAW_DIR/elma_helm_json.txt" 2>/dev/null | grep -E '"name": *"elma365"' | sed -n 's/.*"chart": *"\([^"]*\)".*/\1/p' | head -1)" "helm list"

  # deploy-под: миграции
  local deploy_pod
  deploy_pod=$(kout "$KUBECTL -n $APP_NS get pods -o name" | sed -n 's#pod/deploy-.*#&#p' | head -1)
  if [ -n "${deploy_pod:-}" ]; then
    local dp; dp=${deploy_pod#pod/}
    kcaps elma_deploy_logs 30 "-n $APP_NS logs $dp --tail=200"
    caps elma_migration_states 25 \
      "$KUBECTL -n $APP_NS exec $dp -c deploy -- sh -c 'wget -qO- http://localhost:3000/migration/states 2>/dev/null || curl -s --max-time 5 http://localhost:3000/migration/states' 2>&1"
    if grep -qiE '"?(status|state)"?[^:]*:[^,}]*"(failed|error|in_progress)"' "$RAW_DIR/elma_migration_states.txt" 2>/dev/null; then
      finding FAIL elma migration "Миграции не завершены или с ошибкой" "$(head -c 300 "$RAW_DIR/elma_migration_states.txt" 2>/dev/null | tr '\n' ' ')" "kubectl -n $APP_NS logs $dp --tail=300"
    fi
  fi

  # job миграции БД
  kcaps elma_db_job 20 "-n $DEPS_NS get pods -l job-name -o wide"

  # ошибки в логах приложения
  caps elma_errors 40 \
    "$KUBECTL -n $APP_NS logs -l tier=elma365 --since=$SINCE --tail=200 --all-containers 2>&1 | grep -iE 'fatal|panic|error|exception|traceback' | tail -80"
  local err_n
  err_n=$(awk 'END{print NR+0}' "$RAW_DIR/elma_errors.txt" 2>/dev/null)
  metric elma.error_lines "$err_n" "kubectl logs"
  if [ "${err_n:-0}" -gt 40 ]; then
    finding WARN elma log_errors "Много ошибок в журналах приложения: $err_n строк" "$(head -2 "$RAW_DIR/elma_errors.txt" 2>/dev/null | cut -c1-160 | tr '\n' ';')" "kubectl -n $APP_NS logs <pod> --tail=300"
  elif [ "${err_n:-0}" -gt 0 ]; then
    finding INFO elma log_errors "В журналах приложения есть ошибки: $err_n строк" "" ""
  fi
}

s_deps() {
  section "6. Зависимости"
  s_k8s_supported || return 0

  # --- PostgreSQL ---
  local pg
  pg=$(kout "$KUBECTL -n $DEPS_NS get pods -l app.kubernetes.io/name=postgresql -o name" | head -1)
  [ -z "${pg:-}" ] && pg=$(kout "$KUBECTL -n $DEPS_NS get pods -o name" | grep postgres | head -1)
  if [ -n "${pg:-}" ]; then
    PG_POD=${pg#pod/}
    caps dep_pg_status 15 "$KUBECTL -n $DEPS_NS get pod $PG_POD -o wide 2>&1"

    # SQL передаётся через stdin: не нужно экранировать кавычки и не светится пароль
    pg_sql dep_pg_version "select version();"
    pg_sql dep_pg_settings "select name||'='||setting from pg_settings where name in ('max_connections','superuser_reserved_connections','shared_buffers','work_mem','maintenance_work_mem','effective_cache_size','max_wal_size','checkpoint_completion_target','autovacuum','log_min_duration_statement','fsync','synchronous_commit');"
    pg_sql dep_pg_activity "select count(*) filter (where state='active')||' active|'||count(*) filter (where state='idle in transaction')||' idle_in_txn|'||count(*)||' total' from pg_stat_activity;"
    pg_sql dep_pg_longxact "select (now()-xact_start)::text||' | '||state||' | '||left(query,80) from pg_stat_activity where xact_start is not null order by xact_start limit 5;"
    pg_sql dep_pg_dbsize "select datname||' '||pg_size_pretty(pg_database_size(datname)) from pg_database order by pg_database_size(datname) desc limit 10;"
    pg_sql dep_pg_deadtuples "select relname||'|'||n_live_tup||'|'||n_dead_tup from pg_stat_user_tables order by n_dead_tup desc limit 10;"
    pg_sql dep_pg_replication "select client_addr||' '||state||' '||sent_lsn||' '||replay_lsn from pg_stat_replication;"
    pg_sql dep_pg_locks "select count(*) from pg_locks where not granted;"
    pg_sql dep_pg_tablesize "select relname||' '||pg_size_pretty(pg_total_relation_size(relid)) from pg_catalog.pg_statio_user_tables order by pg_total_relation_size(relid) desc limit 8;"
    caps dep_pg_logs 25 "$KUBECTL -n $DEPS_NS logs $PG_POD --tail=200"

    local maxc totalc
    maxc=$(sed -n 's/^max_connections=\([0-9]*\).*/\1/p' "$RAW_DIR/dep_pg_settings.txt" 2>/dev/null)
    totalc=$(sed -n 's/.*|\([0-9][0-9]*\) total.*/\1/p' "$RAW_DIR/dep_pg_activity.txt" 2>/dev/null | head -1)
    [ -n "${maxc:-}" ] && metric pg.max_connections "$maxc" "pg_settings"
    [ -n "${totalc:-}" ] && metric pg.connections "$totalc" "pg_stat_activity"
    if [ -n "${maxc:-}" ] && [ -n "${totalc:-}" ] && [ "$maxc" -gt 0 ]; then
      local pct=$(( totalc * 100 / maxc ))
      metric pg.connections_pct "$pct" "pg_stat_activity"
      if [ "$pct" -ge 95 ]; then
        finding FAIL deps pg_connections "Занято ${pct}% соединений PostgreSQL ($totalc из $maxc)" "pg_stat_activity" "select state,count(*) from pg_stat_activity group by 1; проверить утечки коннектов"
      elif [ "$pct" -ge 80 ]; then
        finding WARN deps pg_connections "Занято ${pct}% соединений PostgreSQL ($totalc из $maxc)" "pg_stat_activity" "select state,count(*) from pg_stat_activity group by 1"
      else
        finding OK deps pg_connections "Соединения PostgreSQL: ${pct}% ($totalc из $maxc)" "" ""
      fi
    else
      finding SKIP deps pg_connections "Не удалось получить метрики соединений PostgreSQL" "$(head -2 "$RAW_DIR/dep_pg_settings.txt" 2>/dev/null | tr '\n' ' ')" "kubectl -n $DEPS_NS exec $PG_POD -- psql -U postgres -c 'show max_connections'"
    fi

    local dead_total
    dead_total=$(awk -F'|' 'NF>=3{s+=$3} END{print s+0}' "$RAW_DIR/dep_pg_deadtuples.txt" 2>/dev/null)
    [ -n "${dead_total:-}" ] && metric pg.dead_tuples_total "$dead_total" "pg_stat_user_tables"
    if [ "${dead_total:-0}" -gt 500000 ]; then
      finding WARN deps pg_bloat "Много мёртвых строк в PostgreSQL: $dead_total" "pg_stat_user_tables" "проверить autovacuum; VACUUM — отдельным решением"
    fi

    local ungranted
    ungranted=$(tr -cd '0-9' <"$RAW_DIR/dep_pg_locks.txt" 2>/dev/null | head -c 9)
    if [ -n "${ungranted:-}" ] && [ "$ungranted" -gt 0 ] 2>/dev/null; then
      finding WARN deps pg_locks "Ожидающих блокировок в PostgreSQL: $ungranted" "pg_locks" "select * from pg_locks where not granted"
    fi

    if grep -qiE 'FATAL|PANIC|no space left|corrupt' "$RAW_DIR/dep_pg_logs.txt" 2>/dev/null; then
      finding FAIL deps pg_logs "В журнале PostgreSQL есть критичные ошибки" "$(grep -iE 'FATAL|PANIC|no space left|corrupt' "$RAW_DIR/dep_pg_logs.txt" | tail -2 | cut -c1-160 | tr '\n' ';')" "kubectl -n $DEPS_NS logs $PG_POD --tail=300"
    fi
  else
    finding SKIP deps pg "PostgreSQL не найден в namespace $DEPS_NS" "" "kubectl get pods -A | grep postgres"
  fi

  # --- MongoDB ---
  local mg
  mg=$(kout "$KUBECTL -n $DEPS_NS get pods -l app.kubernetes.io/name=mongodb -o name" | head -1)
  [ -z "${mg:-}" ] && mg=$(kout "$KUBECTL -n $DEPS_NS get pods -o name" | grep mongo | head -1)
  if [ -n "${mg:-}" ]; then
    MG_POD=${mg#pod/}
    caps dep_mongo_status 15 "$KUBECTL -n $DEPS_NS get pod $MG_POD -o wide 2>&1"
    caps dep_mongo_server 30 "$KUBECTL -n $DEPS_NS exec $MG_POD -- sh -c 'mongosh -u \"\$MONGODB_ROOT_USER\" -p \"\$(cat \"\$MONGODB_ROOT_PASSWORD_FILE\")\" --authenticationDatabase admin --quiet --eval \"var s=db.serverStatus(); print(JSON.stringify({uptime:s.uptime,cur:s.connections.current,avail:s.connections.available,used:s.mem.resident,opq:s.opcounters.query,opc:s.opcounters.command,ins:s.opcounters.insert,upd:s.opcounters.update,dela:s.opcounters.delete}))\"' 2>&1"
    caps dep_mongo_repl 25 "$KUBECTL -n $DEPS_NS exec $MG_POD -- sh -c 'mongosh -u \"\$MONGODB_ROOT_USER\" -p \"\$(cat \"\$MONGODB_ROOT_PASSWORD_FILE\")\" --authenticationDatabase admin --quiet --eval \"rs.status().ok\"' 2>&1"
    caps dep_mongo_logs 25 "$KUBECTL -n $DEPS_NS logs $MG_POD --tail=200"

    local mconn
    mconn=$(sed -n 's/.*"cur":\([0-9]*\).*/\1/p' "$RAW_DIR/dep_mongo_server.txt" 2>/dev/null | head -1)
    [ -n "${mconn:-}" ] && metric mongo.connections "$mconn" "serverStatus"
    if [ -z "${mconn:-}" ]; then
      finding SKIP deps mongo "Не удалось получить serverStatus MongoDB" "$(head -2 "$RAW_DIR/dep_mongo_server.txt" 2>/dev/null | tr '\n' ' ')" "kubectl -n $DEPS_NS exec $MG_POD -- mongosh --eval 'db.serverStatus()'"
    fi
    # только ошибки уровня E/F, обычные WiredTiger-чекпоинты — не ошибка
    if grep -E '"s":"[EF]"' "$RAW_DIR/dep_mongo_logs.txt" 2>/dev/null | grep -qiE 'corrupt|invariant|WiredTiger error|PANIC|fatal'; then
      finding FAIL deps mongo_logs "В журнале MongoDB есть критичные записи" "$(grep -E '\"s\":\"[EF]\"' "$RAW_DIR/dep_mongo_logs.txt" | grep -iE 'corrupt|invariant|WiredTiger error|PANIC|fatal' | tail -2 | cut -c1-160 | tr '\n' ';')" "kubectl -n $DEPS_NS logs $MG_POD --tail=300"
    fi
  else
    finding SKIP deps mongo "MongoDB не найден в namespace $DEPS_NS" "" ""
  fi


  # --- RabbitMQ ---
  local rq
  rq=$(kout "$KUBECTL -n $DEPS_NS get pods -l app.kubernetes.io/name=rabbitmq -o name" | head -1)
  [ -z "${rq:-}" ] && rq=$(kout "$KUBECTL -n $DEPS_NS get pods -o name" | grep rabbit | head -1)
  if [ -n "${rq:-}" ]; then
    local rqp=${rq#pod/}
    caps dep_rq_status 15 "$KUBECTL -n $DEPS_NS get pod $rqp -o wide 2>&1"
    caps dep_rq_queues 30 "$KUBECTL -n $DEPS_NS exec $rqp -- rabbitmqctl list_queues name messages messages_ready messages_unacknowledged consumers 2>&1 | head -40"
    caps dep_rq_alarms 20 "$KUBECTL -n $DEPS_NS exec $rqp -- rabbitmqctl status 2>&1 | head -60"
    caps dep_rq_logs 25 "$KUBECTL -n $DEPS_NS logs $rqp --tail=200"

    if grep -qiE 'disk_free_alarm|mem_alarm' "$RAW_DIR/dep_rq_alarms.txt" 2>/dev/null; then
      finding FAIL deps rabbitmq_alarm "RabbitMQ в состоянии тревоги (диск/память)" "$(grep -iE 'alarm' "$RAW_DIR/dep_rq_alarms.txt" | head -2 | cut -c1-160 | tr '\n' ';')" "проверить место на диске и лимит памяти RabbitMQ"
    fi
    local dq
    dq=$(awk 'NF>=2 && $1!="name" && $1!="Timeout:" && $1!="Listing" {print $1"="$2}' "$RAW_DIR/dep_rq_queues.txt" 2>/dev/null | head -3 | tr '\n' ' ')
    [ -n "${dq:-}" ] && metric rabbitmq.queues "$dq" "rabbitmqctl"
    if grep -qiE 'econnrefused|connection refused|crashed|error' "$RAW_DIR/dep_rq_logs.txt" 2>/dev/null; then
      finding WARN deps rabbitmq_logs "В журнале RabbitMQ есть ошибки" "$(grep -iE 'error|crash' "$RAW_DIR/dep_rq_logs.txt" | tail -2 | cut -c1-160 | tr '\n' ';')" "kubectl -n $DEPS_NS logs $rqp --tail=300"
    fi
  else
    finding SKIP deps rabbitmq "RabbitMQ не найден в namespace $DEPS_NS" "" ""
  fi

  # --- MinIO ---
  local mn
  mn=$(kout "$KUBECTL -n $DEPS_NS get pods -l app.kubernetes.io/name=minio -o name" | head -1)
  [ -z "${mn:-}" ] && mn=$(kout "$KUBECTL -n $DEPS_NS get pods -o name" | grep minio | head -1)
  if [ -n "${mn:-}" ]; then
    local mnp=${mn#pod/}
    caps dep_minio_status 15 "$KUBECTL -n $DEPS_NS get pod $mnp -o wide 2>&1"
    caps dep_minio_data 25 "$KUBECTL -n $DEPS_NS exec $mnp -- sh -c 'ls -la /data 2>/dev/null; echo; du -sh /data/* 2>/dev/null | head -20' 2>&1"
    caps dep_minio_logs 25 "$KUBECTL -n $DEPS_NS logs $mnp --tail=150"
    if grep -qiE 'no space|disk full|insufficient storage|I/O error' "$RAW_DIR/dep_minio_logs.txt" 2>/dev/null; then
      finding FAIL deps minio_disk "MinIO сообщает о проблемах с диском" "$(grep -iE 'no space|insufficient|I/O error' "$RAW_DIR/dep_minio_logs.txt" | tail -2 | cut -c1-160 | tr '\n' ';')" "df -h; du -sh /var/lib/docker/volumes"
    fi
  else
    finding SKIP deps minio "MinIO не найден в namespace $DEPS_NS" "" ""
  fi

  # --- Valkey / Redis ---
  local vk
  vk=$(kout "$KUBECTL -n $DEPS_NS get pods -l app.kubernetes.io/name=valkey -o name" | head -1)
  [ -z "${vk:-}" ] && vk=$(kout "$KUBECTL -n $DEPS_NS get pods -o name" | grep -E 'valkey|redis' | head -1)
  if [ -n "${vk:-}" ]; then
    local vkp=${vk#pod/}
    caps dep_valkey_status 15 "$KUBECTL -n $DEPS_NS get pod $vkp -o wide 2>&1"
    caps dep_valkey_info 30 "$KUBECTL -n $DEPS_NS exec $vkp -- redis-cli INFO 2>&1 | head -60"
    caps dep_valkey_logs 25 "$KUBECTL -n $DEPS_NS logs $vkp --tail=150"

    local used maxm evicted
    used=$(sed -n 's/^used_memory:\([0-9]*\).*/\1/p' "$RAW_DIR/dep_valkey_info.txt" 2>/dev/null)
    maxm=$(sed -n 's/^maxmemory:\([0-9]*\).*/\1/p' "$RAW_DIR/dep_valkey_info.txt" 2>/dev/null)
    evicted=$(sed -n 's/^evicted_keys:\([0-9]*\).*/\1/p' "$RAW_DIR/dep_valkey_info.txt" 2>/dev/null)
    [ -n "${used:-}" ] && metric valkey.used_memory "$used" "INFO"
    [ -n "${maxm:-}" ] && metric valkey.maxmemory "$maxm" "INFO"
    [ -n "${evicted:-}" ] && metric valkey.evicted_keys "$evicted" "INFO"
    if [ -n "${maxm:-}" ] && [ "$maxm" -gt 0 ] && [ -n "${used:-}" ]; then
      local vpct=$(( used * 100 / maxm ))
      metric valkey.memory_pct "$vpct" "INFO"
      if [ "$vpct" -ge 95 ]; then
        finding FAIL deps valkey_memory "Память Valkey заполнена на ${vpct}%" "used_memory/maxmemory" "увеличить лимит или проверить TTL ключей"
      elif [ "$vpct" -ge 85 ]; then
        finding WARN deps valkey_memory "Память Valkey заполнена на ${vpct}%" "used_memory/maxmemory" ""
      fi
    fi
    if [ -n "${evicted:-}" ] && [ "$evicted" -gt 0 ]; then
      finding WARN deps valkey_evicted "Valkey вытесняет ключи: evicted_keys=$evicted" "INFO" "увеличить maxmemory; проверить TTL"
    fi
    if grep -qiE 'Can.t save in background|MISCONF|OOM command not allowed' "$RAW_DIR/dep_valkey_logs.txt" 2>/dev/null; then
      finding FAIL deps valkey_logs "Valkey не может сохранять данные или не хватает памяти" "$(grep -iE 'MISCONF|OOM command' "$RAW_DIR/dep_valkey_logs.txt" | tail -2 | cut -c1-160 | tr '\n' ';')" "проверить диск и maxmemory"
    fi
  else
    finding SKIP deps valkey "Valkey/Redis не найден в namespace $DEPS_NS" "" ""
  fi
}

s_backup_update() {
  section "7. Бэкапы и обновления"
  local bdir="${ELMA365_BACKUP_DIR:-/opt/elma365/backups}"
  caps backup_listing 20 "ls -la $bdir 2>/dev/null | tail -20"
  caps backup_files 20 "find $bdir -maxdepth 1 -type f -name '*.zip' -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -5"

  local newest
  newest=$(awk 'NR==1{print $1}' "$RAW_DIR/backup_files.txt" 2>/dev/null | grep -E '^[0-9]{9,}' || true)
  if [ -n "${newest:-}" ]; then
    local age_h
    age_h=$(( ( $(date +%s) - ${newest%.*} ) / 3600 ))
    metric backup.age_hours "$age_h" "$bdir"
    if [ "$age_h" -gt 72 ]; then
      finding WARN backup freshness "Последний бэкап старше ${age_h} ч" "$bdir" "проверить планировщик бэкапов ELMA365"
    else
      finding OK backup freshness "Последний бэкап ${age_h} ч назад" "" ""
    fi
  else
    finding SKIP backup freshness "Не удалось найти бэкапы" "$bdir" "проверить ELMA365_BACKUP_DIR и cron"
  fi
}

s_http() {
  section "8. HTTP"
  command -v curl >/dev/null 2>&1 || { finding SKIP http curl "curl не найден" "" ""; return 0; }

  local ip="$TARGET_IP" port="${TARGET_PORT:-443}" host="${HOST_HEADER:-}"
  if [ -z "$ip" ]; then
    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  fi
  [ -n "$ip" ] && metric http.target_ip "$ip" "hostname -I"
  [ -z "$ip" ] && { finding SKIP http target "Не удалось определить адрес для проверки" "" "--target-ip"; return 0; }

  local scheme="https"
  if [ "$port" = "80" ]; then scheme="http"; fi

  local url="${scheme}://${ip}:${port}/"
  local hdr=()
  [ -n "$host" ] && hdr=(-H "Host: $host")
  caps http_root 20 "curl -k -s -o /dev/null -w 'code=%{http_code} time=%{time_total} connect=%{time_connect}\n' --max-time 10 ${hdr[*]:-} $url 2>&1"
  local code
  code=$(sed -n 's/.*code=\([0-9]*\).*/\1/p' "$RAW_DIR/http_root.txt" 2>/dev/null)
  [ -n "${code:-}" ] && metric http.code "$code" "curl"
  if [ -z "${code:-}" ] || [ "$code" = "000" ]; then
    finding FAIL http root "Приложение не отвечает по $url" "$(head -2 "$RAW_DIR/http_root.txt" 2>/dev/null | tr '\n' ' ')" "ss -nlptu | grep $port; kubectl -n ingress-nginx get pods"
  elif [ "$code" -ge 500 ]; then
    finding FAIL http root "Приложение отвечает ошибкой $code по $url" "curl" "kubectl -n ingress-nginx logs"
  elif [ "$code" -ge 400 ]; then
    finding WARN http root "Приложение отвечает $code по $url" "curl" "проверить Host-заголовок (--host-header)"
  else
    finding OK http root "Приложение отвечает $code по $url" "" ""
  fi

  caps http_headers 20 "curl -k -sI --max-time 10 ${hdr[*]:-} $url 2>&1 | head -20"
  caps http_dns 15 "getent hosts $host 2>&1; echo; cat /etc/hosts"
}

s_logs() {
  section "9. Журналы проблемных подов"
  s_k8s_supported || return 0
  local n=0
  # Сначала те, кто падал чаще всех: сортировка по числу рестартов, чтобы
  # лимит не съедали поды control-plane с их постоянными 28 рестартами.
  while IFS=$'\t' read -r kind ns name status restarts age extra; do
    [ "$kind" = "pod" ] || continue
    [ "${restarts:-0}" -ge 5 ] || continue
    n=$((n+1))
    [ "$n" -gt 12 ] && break
    kcaps "podlog_${ns}_${name}" 25 "-n $ns logs $name --tail=120 --previous"
  done < <(awk -F'\t' '$1=="pod" && ($5+0) >= 5' "$ENTITIES" 2>/dev/null | sort -t$'\t' -k5,5nr)
  if [ "$n" -eq 0 ]; then
    # поды в CrashLoopBackOff могли не попасть в entities с рестартами
    while IFS=$'\t' read -r ns name; do
      [ -n "${ns:-}" ] || continue
      n=$((n+1))
      [ "$n" -gt 12 ] && break
      kcaps "podlog_${ns}_${name}" 25 "-n $ns logs $name --tail=120 --previous"
    done < <(awk -F'\t' '$3 ~ /^pod_wait_/ {sub(/^pod_wait_/,"",$3); i=index($3,"."); if (i>0) print substr($3,1,i-1)"\t"substr($3,i+1)}' "$FINDINGS" 2>/dev/null)
  fi
  if [ "$n" -eq 0 ]; then
    finding OK logs podlogs "Подозрительных подов для снятия журналов нет" "" ""
  fi
}

# =============================================================================
# Кросс-правила и гипотезы (bash-режим)
# =============================================================================

cross_rules() {
  # правила, которые видны только по совокупности
  local mem_pct oom pod_oom
  mem_pct=$(mnum host.mem_available_pct)
  oom=$(awk -F'\t' '$1=="k8s-workloads" && $3 ~ /^pod_oom_/ {c++} END{print c+0}' "$FINDINGS" 2>/dev/null)
  pod_oom=${oom:-0}

  if [ -n "${mem_pct:-}" ] && [ "$mem_pct" -lt 15 ] && [ "$pod_oom" -gt 0 ]; then
    finding FAIL correlation mem_pressure "Нехватка памяти на хосте выглядит корневой причиной: поды убиваются по OOM, свободно ${mem_pct}%" "MemAvailable ${mem_pct}%; OOM-подов: $pod_oom" "free -h; kubectl top nodes; проверить лимиты подов и утечки"
  fi

  local disk_pct pvc_pending
  disk_pct=$(mnum host.disk_root_used_pct)
  pvc_pending=$(mnum k8s.pvc_pending)
  if [ -n "${disk_pct:-}" ] && [ "$disk_pct" -ge 85 ] && [ "${pvc_pending:-0}" -eq 0 ]; then
    finding WARN correlation disk_root_vs_data "Корневой раздел заполнен (${disk_pct}%), но PVC в порядке — данные, вероятно, на другом разделе" "df / ${disk_pct}%; PVC bound" "df -hT; du -xhd1 / | sort -h | tail"
  fi

  local node_notready app_ns
  node_notready=$(mnum k8s.nodes_not_ready)
  if [ "${node_notready:-0}" -gt 0 ]; then
    finding FAIL correlation node_causes "Проблемы подов могут быть следствием: узел не в Ready" "nodes_not_ready=$node_notready" "сначала восстановить узел, потом разбирать поды"
  fi

  local http_code dep_down
  http_code=$(mnum http.code)
  dep_down=$(awk -F'\t' '$1=="deps" && $2=="FAIL"{c++} END{print c+0}' "$FINDINGS" 2>/dev/null)
  if [ "${http_code:-0}" -ge 500 ] && [ "${dep_down:-0}" -gt 0 ]; then
    finding WARN correlation http_vs_deps "Ошибка HTTP при неисправных зависимостях — причина, скорее всего, в них, а не в ingress" "http=$http_code, FAIL в deps=$dep_down" "начать с зависимостей"
  fi

  # Переносимый сервис падает, потому что ему не передали секреты:
  # лог упирается в локальную БД, а карта secretMappings пуста.
  local applet_wait applet_maps applet_logs
  applet_wait=$(awk -F'\t' '$3 ~ /^pod_wait_elma365-applets\./ {c++} END{print c+0}' "$FINDINGS" 2>/dev/null)
  applet_maps=$(mnum applets.secret_mappings)
  applet_maps=${applet_maps:-0}
  if [ "${applet_wait:-0}" -gt 0 ]; then
    applet_logs=$(grep -lE 'fail connect to db|dial tcp [^ ]*:(5432|27017|5672|6379).*(connection refused|no such host)' "$RAW_DIR"/podlog_elma365-applets_*.txt 2>/dev/null | awk 'END{print NR+0}')
    if [ "${applet_logs:-0}" -gt 0 ] && [ "$applet_maps" -eq 0 ]; then
      finding FAIL correlation applet_missing_secrets \
        "Сервису расширения не переданы секреты: контейнер ищет БД на localhost, а secretMappings в elma365-babysitter-config пуст" \
        "подов в CrashLoop в elma365-applets: $applet_wait; журналов с отказом подключения: $applet_logs; secretMappings: 0" \
        "создать Secret в elma365-applets и прописать secretMappings; шаги: elma365.com/ru/help/platform/configmap-secrets.html"
    elif [ "${applet_logs:-0}" -gt 0 ]; then
      finding WARN correlation applet_db_unreachable \
        "Сервис расширения не может подключиться к БД" \
        "журналов с отказом подключения: $applet_logs; secretMappings: $applet_maps" \
        "проверить адрес БД в env сервиса и доступность postgres-0"
    fi
  fi
}

build_hypotheses() {
  local tmp="$REPORT/.hyp.tmp"
  : >"$tmp"
  awk -F'\t' '
    BEGIN { OFS="\t" }
    $1=="FAIL" || $1=="WARN" {
      level=$1; sec=$2; chk=$3; msg=$4; ev=$5; hint=$6
      w = (level=="FAIL") ? 100 : 40
      if (sec=="correlation") pri=50
      else if (sec=="host") pri=30
      else if (sec=="docker") pri=28
      else if (sec=="k8s-core") pri=26
      else if (sec=="k8s-workloads") pri=24
      else if (sec=="deps") pri=22
      else if (sec=="elma") pri=20
      else if (sec=="backup") pri=16
      else if (sec=="http") pri=12
      else pri=8
      conf = (level=="FAIL") ? "high" : "medium"
      if (sec=="correlation") conf="high"
      printf "%d\t%s\t%s\t%s\t%s\t%s\n", w+pri, conf, msg, ev, hint, chk >> "/dev/stdout"
    }' "$FINDINGS" | sort -t"$(printf '\t')" -k1,1nr | awk -F'\t' -v OFS='\t' '{ $1=NR; print }' >"$tmp"
  mv "$tmp" "$HYPOTHESES"

  if [ ! -s "$HYPOTHESES" ]; then
    printf '1\tlow\tКритичных отклонений не найдено\tСбор выполнен, FAIL/WARN нет\tЕсли проблема есть, запустить с --since 24h и проверить логи приложения\n' >"$HYPOTHESES"
  fi
}

# =============================================================================
# Отчёт (bash-рендер)
# =============================================================================

count_level() { awk -F'\t' -v l="$1" '$1==l{c++} END{print c+0}' "$FINDINGS"; }

render_report_bash() {
  local out="$REPORT/report.md"
  local nf nw ns ni
  nf=$(count_level FAIL); nw=$(count_level WARN); ns=$(count_level SKIP); ni=$(count_level OK)

  {
    echo "# Диагностика ELMA365 — $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo
    echo "- Хост: \`$(mget host.hostname)\`"
    echo "- elmadiag: $VERSION"
    echo "- Kubernetes: $([ "$KUBE_OK" -eq 1 ] && echo "доступен (\`$KUBECTL\`)" || echo "недоступен")"
    echo "- Namespace приложения: \`${APP_NS:-не определён}\`"
    echo "- Версия ELMA: \`${APP_NS:+$(mget elma.helm_chart)}\`"
    echo "- Анализ: bash-правила$([ -n "$PYTHON_BIN" ] && echo "" || echo " (python3 не найден)")"
    echo
    echo "## Итог"
    echo
    echo "| FAIL | WARN | SKIP | OK |"
    echo "|------|------|------|----|"
    echo "| $nf | $nw | $ns | $ni |"
    echo
    if [ "$nf" -eq 0 ] && [ "$nw" -eq 0 ]; then
      echo "**Критичных отклонений не обнаружено.**"
    elif [ "$nf" -gt 0 ]; then
      echo "**Провалено проверок (FAIL): $nf.** Гипотезы ниже сводят их к вероятным причинам."
    else
      echo "**Критичных отклонений нет, но есть предупреждения: $nw.**"
    fi
    echo
    echo "## Гипотезы"
    echo
    local i=0 conf title ev nxt
    while IFS=$'\t' read -r rank conf title ev nxt chk; do
      i=$((i+1))
      case "$conf" in
        high)   echo "### $i. [$conf] $title" ;;
        medium) echo "### $i. [$conf] $title" ;;
        *)      echo "### $i. [$conf] $title" ;;
      esac
      echo
      [ -n "${ev:-}" ] && echo "- Доказательство: $ev"
      [ -n "${nxt:-}" ] && echo "- Что делать: \`$nxt\`"
      echo
    done <"$HYPOTHESES"

    echo "## Отклонения по разделам"
    echo
    local sec
    for sec in host docker k8s-core k8s-workloads elma deps backup http logs correlation; do
      local rows
      rows=$(awk -F'\t' -v s="$sec" '$2==s && $1!="OK"{print}' "$FINDINGS")
      [ -z "$rows" ] && continue
      echo "### $sec"
      echo
      while IFS=$'\t' read -r lvl sec chk msg ev hint; do
        local mark="?"
        case "$lvl" in FAIL) mark="FAIL";; WARN) mark="WARN";; SKIP) mark="SKIP";; INFO) mark="INFO";; OK) mark="OK";; esac
        echo "- **$mark** \`$chk\` — $msg"
        [ -n "${ev:-}" ] && echo "  - evidence: $ev"
      done <<<"$rows"
      echo
    done

    echo "## Пропущенные проверки"
    echo
    if [ "$ns" -eq 0 ]; then
      echo "Нет."
    else
      awk -F'\t' '$1=="SKIP"{printf "- `%s` — %s%s\n", $3, $4, ($5==""?"":" ("$5")")}' "$FINDINGS"
    fi
    echo
    echo "## Файлы"
    echo
    echo "- \`findings.tsv\` — все проверки"
    echo "- \`metrics.tsv\` — числовые метрики"
    echo "- \`entities.tsv\` — поды и объекты"
    echo "- \`hypotheses.tsv\` — гипотезы"
    echo "- \`raw/\` — сырые выводы (чувствительные)"
  } >"$out"
}

# =============================================================================
# Анализ
# =============================================================================

analyze_dir() {
  local dir="$1" py="$2"
  [ -d "$dir" ] || die "нет каталога отчёта: $dir"
  FINDINGS="$dir/findings.tsv"
  REPORT="$dir"
  if [ -n "$py" ] && [ -f "$py" ]; then
    if "$py" "$py" --report-dir "$dir" 2>&1; then
      return 0
    fi
    warnmsg "анализатор завершился с ошибкой, остаётся bash-режим"
  fi
  [ -f "$FINDINGS" ] || die "в каталоге нет findings.tsv: $dir"
  build_hypotheses
  render_report_bash
  log "Отчёт (bash-правила): $dir/report.md"
}

# =============================================================================
# Основной поток сбора
# =============================================================================

prepare_report_dir() {
  if [ -z "$REPORT_DIR" ]; then
    local root="${OUTPUT_ROOT:-./elmadiag-reports}"
    REPORT_DIR="$root/$(date '+%Y-%m-%d_%H-%M-%S')"
  fi
  mkdir -p "$REPORT_DIR/raw" || die "не удалось создать $REPORT_DIR"

  local lockdir="$REPORT_DIR/.lock"
  if command -v flock >/dev/null 2>&1; then
    exec 9>"$REPORT_DIR/.lockfile"
    flock -n 9 || die "уже выполняется другой экземпляр (lock)"
  else
    mkdir "$lockdir" 2>/dev/null || die "уже выполняется другой экземпляр (lock)"
    trap 'rmdir "$lockdir" 2>/dev/null' EXIT
  fi

  FINDINGS="$REPORT_DIR/findings.tsv"
  METRICS="$REPORT_DIR/metrics.tsv"
  ENTITIES="$REPORT_DIR/entities.tsv"
  HYPOTHESES="$REPORT_DIR/hypotheses.tsv"
  CMDLOG="$REPORT_DIR/commands.tsv"
  RAW_DIR="$REPORT_DIR/raw"
  REPORT="$REPORT_DIR"
  : >"$FINDINGS"; : >"$METRICS"; : >"$ENTITIES"; : >"$CMDLOG"
}

prune_old_reports() {
  local root="$1"
  [ "$RETENTION_DAYS" -gt 0 ] || return 0
  [ -d "$root" ] || return 0
  find "$root" -mindepth 1 -maxdepth 1 -type d -name '20??-??-??_??-??-??' -mtime +"$RETENTION_DAYS" -print 2>/dev/null | while read -r d; do
    case "$d" in "$REPORT_DIR") continue ;; esac
    rm -rf -- "$d" 2>/dev/null && vlog "удалён старый отчёт: $d"
  done
  return 0
}

print_banner() {
  [ "$QUIET" -eq 1 ] && return 0
  printf '%s\n' "${C_B}elmadiag $VERSION${C_0} — диагностика ELMA365 (read-only)"
  printf '%s\n' "${C_D}отчёт: $REPORT_DIR${C_0}"
  printf '\n'
}

main() {
  detect_environment
  detect_analyzer

  if [ "$FETCH_ANALYZER" -eq 1 ]; then
    fetch_analyzer || true
    detect_analyzer
  fi

  if [ -n "$ANALYZE_ONLY" ]; then
    local dir="$ANALYZE_ONLY"
    [ "$dir" = "auto" ] && die "укажите каталог: --analyze DIR"
    analyze_dir "$dir" "$ANALYZER"
    exit 0
  fi

  prepare_report_dir
  print_banner

  detect_namespaces

  s_context
  s_host
  s_docker
  s_k8s_core
  s_k8s_workloads
  s_applets
  s_elma
  s_deps
  s_backup_update
  s_http
  s_logs

  cross_rules
  build_hypotheses
  render_report_bash
  REPORT_MODE="bash"

  # python-анализ, если доступен
  if [ -n "$PYTHON_BIN" ] && [ -n "$ANALYZER" ] && [ -f "$ANALYZER" ]; then
    if "$PYTHON_BIN" "$ANALYZER" --report-dir "$REPORT_DIR" >>"$REPORT_DIR/analyzer.log" 2>&1; then
      REPORT_MODE="python"
      log "${C_D}анализ: python ($ANALYZER)${C_0}"
    else
      warnmsg "анализатор python завершился с ошибкой; см. analyzer.log, остаётся bash-режим"
    fi
  elif [ "$NO_PYTHON" -eq 0 ]; then
    if [ -z "$PYTHON_BIN" ]; then
      log "${C_D}анализ: bash-правила (python3 не найден)${C_0}"
      log "${C_D}  для углублённого анализа: установите python3 и повторите --analyze $REPORT_DIR${C_0}"
    elif [ -z "$ANALYZER" ]; then
      log "${C_D}анализ: bash-правила (анализатор не найден)${C_0}"
      log "${C_D}  скачать: $0 --fetch-analyzer --analyze $REPORT_DIR${C_0}"
    fi
  fi

  [ "$ARCHIVE" -eq 1 ] && tar -czf "$REPORT_DIR.tar.gz" -C "$(dirname "$REPORT_DIR")" "$(basename "$REPORT_DIR")" 2>/dev/null \
    && log "Архив: $REPORT_DIR.tar.gz"

  prune_old_reports "${OUTPUT_ROOT:-$(dirname "$REPORT_DIR")}"

  # итог и код выхода
  local nf nw nskip
  nf=$(count_level FAIL); nw=$(count_level WARN); nskip=$(count_level SKIP)
  [ "$QUIET" -eq 1 ] || {
    printf '\n'
    printf 'Результат: %sFAIL=%s%s %sWARN=%s%s %sSKIP=%s%s\n' "$C_R" "$nf" "$C_0" "$C_Y" "$nw" "$C_0" "$C_D" "$nskip" "$C_0"
    printf 'Отчёт: %s\n' "$REPORT_DIR/report.md"
  }

  if [ "$nf" -gt 0 ] || [ "$nw" -gt 0 ]; then exit 1; fi
  if [ "$nskip" -gt 0 ]; then exit 3; fi
  exit 0
}

main "$@"
