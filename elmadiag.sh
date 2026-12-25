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

VERSION="3.0.1"

# --- пороги (единый источник для bash и python) ------------------------------
TH_MEM_AVAIL_CRIT=10          # % доступной памяти
TH_MEM_AVAIL_WARN=15
TH_DISK_WARN=80               # % занятого места на разделе
TH_DISK_CRIT=90
TH_PG_CONN_WARN=80            # % от max_connections
TH_PG_CONN_CRIT=95
TH_PG_IDLE_TXN_WARN=5         # минут в idle in transaction
TH_PG_IDLE_TXN_CRIT=30
TH_PG_LONG_XACT_WARN=5        # минут
TH_VALKEY_WARN=85             # % used/maxmemory
TH_VALKEY_CRIT=95
TH_MONGO_CONN_WARN=80         # % от доступных соединений
TH_MONGO_CONN_CRIT=90
TH_ULIMIT_MIN=65535           # открытых файлов для dockerd
TH_PKI_WARN_DAYS=30
TH_PKI_CRIT_DAYS=7
TH_TLS_WARN_DAYS=30
TH_TLS_CRIT_DAYS=7
TH_BACKUP_HOURS=72
TH_BACKUP_INSTANCE_DAYS=7
TH_PVC_WARN=80                # % заполнения тома
TH_PVC_CRIT=90
TH_ETCD_WARN=80               # % от лимита 2 ГБ
TH_ETCD_CRIT=90
TH_ETCD_LIMIT_MB=2048
TH_ETCD_FSYNC_WARN=0.1        # секунд, средний wal_fsync
TH_RESTART_FAIL=50
TH_RESTART_WARN=5
TH_RESTART_RECENT_H=24        # рестарты моложе — актуальны
TH_RESTART_AGE_H=168          # под старше недели
TH_VAR_MIN_GB=50              # требование вендора к /var
TH_DOCKER_GB=50
TH_EVENTS_FAIL=5              # одинаковых Warning-событий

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
INCOMPLETE=0
KUBE_RC=127
DPS_RC=0
DPS_NAMES=""
KUBECTL_WHY=""
APPLETS_NS=""
APP_RELEASE=""
APP_NS_SRC=""
APP_NS=""
DEPS_NS="default"
DEPS_NS_SRC=""
ELMA_VERSION=""
CHART_VERSION=""
KIND_NODE=""
PYTHON_BIN=""
ELMA_HOST=""
DIFF_BASE=""
DIFF=0
ONLY=""
SKIP_SECTIONS=""
THRESHOLDS_FILE=""
NO_RAW=0
EXPLAIN=""
INCIDENT=""
INCIDENT_WINDOW=60
SHARE=0
JOURNAL_UNTIL=""
LOG_SINCE_OPT=""
DOCKER_SINCE="1h"
DOCKER_UNTIL="0s"

# слой правды: от имени кого запущены и что поэтому не видно
PRIV_UID=""
PRIV_ROOT=0
PRIV_DOCKER=0
PRIV_DMESG=0
PRIV_JOURNAL=0
PRIV_NOTES=""
NODE_CONTAINER=""
ELMA_CHART=""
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
      --incident TS       время инцидента: все окна выравниваются вокруг него
    --incident-window M половина окна вокруг инцидента, мин (60)
    --share             собрать пакет для передачи (без raw/)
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
  --diff [DIR]        сравнить с предыдущим отчётом
      --no-raw            не сохранять сырые данные (raw/) в отчёте
      --only LIST         собрать только указанные разделы, через запятую:
                          context,host,docker,k8s-core,k8s-workloads,applets,elma,deps,backup,http,logs
      --skip LIST         исключить разделы из сбора (тот же список)
      --thresholds FILE   переопределить пороги: строки key=value (см. thresholds.tsv)
      --explain [CHECK]   показать, что проверяет каждая проверка и при каком пороге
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
Зачем нужен python3
  Скрипт работает и без него: bash собирает данные, проставляет уровни
  OK/WARN/FAIL/SKIP и рисует отчёт по простым правилам.
  Анализатор (analyze/elmadiag_analyze.py) добавляет то, чего правила не умеют:
    * сводит десяток находок к одной причине — «шесть подов упали в 14:07,
      это ребут хоста», а не шесть отдельных отказов;
    * снимает производные симптомы, когда точная причина уже найдена;
    * сопоставляет слои: память + OOMKilled, диск + Pending-PVC, HTTP + зависимости;
    * считает пороги из thresholds.tsv, а не из зашитых чисел.
  Итог: меньше строк, которые надо читать, и один ответ вместо семи гипотез.
  Если python3 нет — скрипт предложит скачать анализатор: --fetch-analyzer.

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
    -e '/^Defaulted container .* out of: .*$/d' \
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
  local line
  line=$(printf '%s\t%s\t%s\t%s\t%s\t%s' \
    "$level" "$section" "$check" "$(tsv_clean "$msg")" "$(tsv_clean "$ev")" "$(tsv_clean "$hint")")
  # Одна и та же находка не должна повторяться: разделы K8s спрашивают
  # окружение по несколько раз, и без этого одна причина даёт пять строк.
  if [ -s "$FINDINGS" ] && grep -qxF "$line" "$FINDINGS" 2>/dev/null; then
    return 0
  fi
  printf '%s\n' "$line" >>"$FINDINGS"
}

metric() { # key value [source]
  printf '%s\t%s\t%s\n' "$1" "$(tsv_clean "${2:-}")" "$(tsv_clean "${3:-}")" >>"$METRICS"
}

cap_rc() { # вернуть код возврата последнего cap с этим id
  awk -F'\t' -v i="$1" '$1==i{r=$2} END{if(r=="")print "-1"; else print r}' "$CMDLOG" 2>/dev/null
}

# Худший уровень среди проверок секции (опционально — с префиксом check_id).
# FAIL > WARN > SKIP > OK; пусто = таких проверок не было.
worst_level() { # section [check_prefix] [ignore_levels]
  awk -F'\t' -v s="$1" -v p="${2:-}" -v ig="${3:-}" '
    function rank(l){ return l=="FAIL"?4:(l=="WARN"?3:(l=="SKIP"?2:(l=="OK"?1:0))) }
    $2==s && (p=="" || index($3,p)==1) && (ig=="" || index(ig,$1)==0) { r=rank($1); if (r>best) best=r; n++ }
    END { if (n==0) print ""; else print (best==4?"FAIL":best==3?"WARN":best==2?"SKIP":"OK") }' \
    "$FINDINGS" 2>/dev/null
}

# Агрегат по всему разделу: SKIP отдельной проверки не делает раздел «не собранным».
# Иначе одна опциональная проверка (например, MinIO maintenance/) красит весь раздел.
svc_verdict_section() { # section check ok_message [hint]
  local section="$1" check="$2" okmsg="$3" hint="${4:-}"
  local w nskip
  w=$(worst_level "$section" "" "SKIP")
  nskip=$(awk -F'\t' -v s="$section" '$2==s && $1=="SKIP"{n++} END{print n+0}' "$FINDINGS" 2>/dev/null)
  if [ -z "${w:-}" ]; then
    finding INFO "$section" "$check" "В разделе не было проверок — судить не о чем" "" "$hint"
    return 0
  fi
  case "${w:-}" in
    FAIL) finding FAIL "$section" "$check" "Есть отказ: см. проверки раздела" "агрегат: есть FAIL" "$hint" ;;
    WARN) finding WARN "$section" "$check" "Есть отклонения: см. проверки раздела" "агрегат: есть WARN" "$hint" ;;
    *)    if [ "${nskip:-0}" -gt 0 ]; then
            finding OK "$section" "$check" "$okmsg; не выполнено проверок: $nskip (это не норма)" "" ""
          else
            finding OK "$section" "$check" "$okmsg" "" ""
          fi ;;
  esac
}

# Агрегат по группе проверок: не может быть зеленее худшей из них.
svc_verdict() { # section check_id prefix ok_message [hint]
  local section="$1" check="$2" prefix="$3" okmsg="$4" hint="${5:-}"
  local w grp; w=$(worst_level "$section" "$prefix")
  if [ -z "$prefix" ]; then grp="раздел $section"; else grp="проверки ${prefix}*"; fi
  case "${w:-}" in
    FAIL) finding FAIL "$section" "$check" "Есть отказ: см. $grp" "агрегат: есть FAIL" "$hint" ;;
    WARN) finding WARN "$section" "$check" "Есть отклонения: см. $grp" "агрегат: есть WARN" "$hint" ;;
    SKIP) finding SKIP "$section" "$check" "Собрано неполно: часть проверок не выполнена ($grp)" "агрегат: есть SKIP" "$hint" ;;
    OK)   finding OK   "$section" "$check" "$okmsg" "" "" ;;
    # Ни одной проверки не совпало: числа в okmsg были бы выдуманными.
    *)    finding INFO "$section" "$check" "Проверок по группе не было: $grp" "" "$hint" ;;
  esac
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

nlines() { # число непустых строк во входе (пусто = 0, а не 1)
  printf '%s\n' "${1:-}" | grep -c . || true
}
KOUT_RC=0
kout() { # выполнить kubectl-команду и вернуть stdout; код — в KOUT_RC
  local out
  out=$(timeout "$CMD_TIMEOUT" sh -c "$1" 2>/dev/null)
  KOUT_RC=$?
  # ELMADIAG_DEBUG=1 показывает, что именно запускалось и сколько вернулось.
  if [ "${ELMADIAG_DEBUG:-0}" = "1" ]; then
    printf 'kout rc=%s bytes=%s cmd=%s\n' "$KOUT_RC" "${#out}" "$1" >&2
  fi
  printf '%s' "$out"
  # Без этого функция всегда возвращала 0: последний printf перекрывал код.
  return "$KOUT_RC"
}

pg_sql() { # id "SQL" — запрос передаётся через stdin, пароль не попадает в аргументы
  local id="$1" q="${2:-}" tmp="${TMPDIR:-/tmp}/.elmadiag.sql.$$"
  printf '%s\n' "$q" >"$tmp"
  cap "$id" "$CMD_TIMEOUT" sh -c "$KUBECTL -n $DEPS_NS exec -i $PG_POD -- sh -c 'PGPASSWORD=\$(cat \"\$POSTGRES_PASSWORD_FILE\") psql -U postgres -h 127.0.0.1 -d \"\${POSTGRES_DATABASE:-postgres}\" -tA -f -'" <"$tmp"
  rm -f "$tmp"
}

kcaps() { # id timeout "kubectl args"
  caps "$1" "${2:-$CMD_TIMEOUT}" "$KUBECTL ${3:-}"
}

# HTTP-запрос внутрь пода deploy через port-forward.
# kubectl run не используем: он создаёт объект в кластере, а диагностика read-only.
http_via_portforward() { # id path
  local id="$1" path="${2:-/}" port=18765
  local inner="kubectl -n $APP_NS port-forward deploy/deploy $port:3000 >/dev/null 2>&1 & pf=\$!; sleep 3; curl -s --max-time 6 'http://127.0.0.1:$port$path'; kill \$pf 2>/dev/null"
  if [ -n "$ELMA_CONTAINER" ]; then
    caps "$id" 30 "docker exec $ELMA_CONTAINER sh -c '$inner' 2>&1"
  else
    caps "$id" 30 "sh -c '$inner' 2>&1"
  fi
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
    --incident)         INCIDENT="${2:-}"; shift 2 ;;
    --incident-window)  INCIDENT_WINDOW="${2:-60}"; shift 2 ;;
    --share)            SHARE=1; NO_RAW=1; shift ;;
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
    --diff)
      DIFF=1
      if [ $# -ge 2 ] && [ "${2#-}" = "$2" ] && [ -d "${2:-}" ]; then
        DIFF_BASE="$2"; shift 2
      else
        shift
      fi ;;
    --fetch-analyzer)   FETCH_ANALYZER=1; shift ;;
    --no-raw)           NO_RAW=1; shift ;;
    --only)             ONLY="${2:-}"; shift 2 ;;
    --skip)             SKIP_SECTIONS="${2:-}"; shift 2 ;;
    --thresholds)       THRESHOLDS_FILE="${2:-}"; shift 2 ;;
    --explain)
      if [ $# -ge 2 ] && [ "${2#-}" = "$2" ]; then
        EXPLAIN="$2"; shift 2
      else
        EXPLAIN="all"; shift
      fi ;;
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

# окно наблюдения: по умолчанию «последние N часов», в режиме --incident —
# вокруг названной точки, потому что о поломке обычно сообщают на следующий день
if [ -n "$INCIDENT" ]; then
  inc_ts=$(date -d "$INCIDENT" +%s 2>/dev/null) || inc_ts=""
  case "${inc_ts:-}" in
    ''|*[!0-9]*) die "не разобрать время инцидента: '$INCIDENT' (пример: --incident \"2026-12-04 14:05\")" ;;
  esac
  INC_FROM_TS=$(( inc_ts - INCIDENT_WINDOW * 60 ))
  INC_TO_TS=$(( inc_ts + INCIDENT_WINDOW * 60 ))
  JOURNAL_SINCE=$(date -d "@$INC_FROM_TS" '+%Y-%m-%d %H:%M:%S')
  JOURNAL_UNTIL=$(date -d "@$INC_TO_TS" '+%Y-%m-%d %H:%M:%S')
  DOCKER_SINCE="$INC_FROM_TS"
  DOCKER_UNTIL="$INC_TO_TS"
  LOG_SINCE_OPT="--since-time=$(date -u -d "@$INC_FROM_TS" '+%Y-%m-%dT%H:%M:%SZ')"
else
  LOG_SINCE_OPT="--since=$SINCE"
fi
JOURNAL_ARGS="--since \"$JOURNAL_SINCE\""
[ -n "$JOURNAL_UNTIL" ] && JOURNAL_ARGS="$JOURNAL_ARGS --until \"$JOURNAL_UNTIL\""

case "$TOTAL_TIMEOUT" in ''|*[!0-9]*) die "--timeout должен быть числом" ;; esac
case "$CMD_TIMEOUT" in ''|*[!0-9]*) die "--cmd-timeout должен быть числом" ;; esac
[ "$CMD_TIMEOUT" -lt 1 ] && CMD_TIMEOUT=1
[ "$TOTAL_TIMEOUT" -gt 0 ] && DEADLINE=$((RAN_START + TOTAL_TIMEOUT))

# =============================================================================
# Окружение
# =============================================================================

SCRIPT_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo ".")

detect_privileges() {
  PRIV_UID=$(id -u 2>/dev/null)
  [ "${PRIV_UID:-1}" = "0" ] && PRIV_ROOT=1
  command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && PRIV_DOCKER=1
  # dmesg читается только с CAP_SYSLOG или при kernel.dmesg_restrict=0
  dmesg -T >/dev/null 2>&1 && PRIV_DMESG=1
  # journal требует членства в systemd-journal или root
  journalctl -n 1 --no-pager >/dev/null 2>&1 && PRIV_JOURNAL=1

  local n=""
  [ "$PRIV_ROOT" -eq 0 ] && n="${n}root=нет; "
  [ "$PRIV_DOCKER" -eq 0 ] && n="${n}docker=нет; "
  [ "$PRIV_DMESG" -eq 0 ] && n="${n}dmesg=нет; "
  [ "$PRIV_JOURNAL" -eq 0 ] && n="${n}journal=нет; "
  PRIV_NOTES="uid=${PRIV_UID:-?}, docker=$([ "$PRIV_DOCKER" -eq 1 ] && echo да || echo нет), dmesg=$([ "$PRIV_DMESG" -eq 1 ] && echo да || echo нет), journal=$([ "$PRIV_JOURNAL" -eq 1 ] && echo да || echo нет)"
}

detect_environment() {
  local inside=0
  [ -f /.dockerenv ] && inside=1
  [ "${KUBERNETES_SERVICE_HOST:-}" != "" ] && inside=1

  # контейнер ELMA365
  if [ -z "$ELMA_CONTAINER" ]; then
    if command -v docker >/dev/null 2>&1; then
      local c
      DPS_NAMES=$(docker ps --format '{{.Names}}' 2>/dev/null)
      DPS_RC=$?
      for c in $DPS_NAMES; do
        case "$c" in
          elma365|*elma365*) ELMA_CONTAINER="$c"; break ;;
        esac
      done
      # запасной путь: контейнер могли переименовать — ищем по образу
      if [ -z "$ELMA_CONTAINER" ]; then
        c=$(docker ps --format '{{.Names}}\t{{.Image}}' 2>/dev/null \
            | awk -F'\t' 'tolower($2) ~ /elma365/ {print $1; exit}')
        [ -n "$c" ] && ELMA_CONTAINER="$c"
      fi
    else
      DPS_RC=127
    fi
  fi

  # Выбор kubectl: наличие бинарника ещё не значит, что есть доступ к кластеру.
  # Пробуем кандидатов по очереди и берём первого, кто реально отвечает.
  # Порядок важен: на Standard кластер живёт внутри контейнера ELMA365,
  # а хостовый kubectl, если он есть, обычно без доступа к нему.
  # Без -i: stdin в скрипте может быть закрыт, и docker exec -i падает.
  local cand cand_err=""
  for cand in \
      "${ELMA_CONTAINER:+docker exec $ELMA_CONTAINER kubectl}" \
      "${ELMA_CONTAINER:+docker exec -i $ELMA_CONTAINER kubectl}" \
      "kubectl"; do
    [ -z "$cand" ] && continue
    if kout "$cand get ns" >/dev/null 2>&1; then
      KUBECTL="$cand"
      break
    fi
    [ -z "$cand_err" ] && cand_err="$cand -> $(kout "$cand get ns" 2>&1 | head -1 | cut -c1-120)"
  done
  KUBECTL_WHY="${cand_err:-}"
  if [ -z "$KUBECTL" ] && [ "$inside" -eq 1 ] && command -v kubectl >/dev/null 2>&1; then
    KUBECTL="kubectl"
  fi

  # helm
  if command -v helm >/dev/null 2>&1; then
    HELM="helm"
  elif [ -n "$ELMA_CONTAINER" ]; then
    HELM="docker exec $ELMA_CONTAINER helm"
  fi

  if [ -n "$KUBECTL" ]; then
    kout "$KUBECTL get ns" >/dev/null 2>&1
    KUBE_RC=$?
  else
    # не подменяем настоящую причину на 127: если пробные вызовы что-то
    # ответили, это и есть причина
    KUBE_RC=127
  fi
  if [ "${KUBE_RC:-1}" -eq 0 ]; then KUBE_OK=1; else KUBE_OK=0; fi

  # python3
  if [ "$NO_PYTHON" -eq 0 ]; then
    if command -v python3 >/dev/null 2>&1; then
      PYTHON_BIN=$(command -v python3)
    fi
  fi
}

# Домен, по которому ELMA открывается в браузере. Нужен для проверки резолва
# и TLS: на Standard сертификат терминируется вне кластера, и проверять его
# можно только снаружи.
detect_elma_host() {
  local h=""
  if [ -r /opt/elma365-setup/config-elma365.txt ]; then
    h=$(sed -n 's/^APP_HOST=//p' /opt/elma365-setup/config-elma365.txt 2>/dev/null | tr -d '\r"' | head -1)
  fi
  if [ -z "$h" ] && [ -n "$ELMA_CONTAINER" ] && [ "$PRIV_DOCKER" -eq 1 ]; then
    h=$(kout "docker exec $ELMA_CONTAINER printenv APP_HOST" 2>/dev/null | head -1)
  fi
  [ -z "$h" ] && h="${ELMA365_HOST:-}"
  case "$h" in
    ""|*[!a-zA-Z0-9.-]*) h="" ;;
  esac
  ELMA_HOST="$h"
}

detect_namespaces() {
  # Имена namespace и релизов у каждого свои, поэтому ищем по метке:
  # поды приложения ELMA365 помечены tier=elma365.
  local bylabel=""
  if [ -n "${KUBECTL:-}" ] && [ "${KUBE_OK:-0}" -eq 1 ]; then
    bylabel=$(kout "$KUBECTL get pods -A -l tier=elma365 -o jsonpath='{range .items[*]}{.metadata.namespace}{\"\n\"}{end}'" 2>/dev/null \
      | sed '/^$/d' | sort -u | head -1)
  fi
  [ "$KUBE_OK" -eq 1 ] || return 0
  local ns=""
  [ -n "$bylabel" ] && { ns="$bylabel"; APP_NS_SRC="найден по метке tier=elma365"; }
  # Метка важнее имени релиза: имя релиза задаёт человек, метку — платформа.
  if [ -z "$ns" ] && [ -n "$HELM" ]; then
    # Релиз приложения — тот, что не является релизом зависимостей.
    ns=$(kout "$HELM list -A 2>/dev/null" | awk 'NR>1 && $1 ~ /^elma365/ && $1 !~ /dbs/ {print $2; exit}')
    [ -n "$ns" ] && APP_NS_SRC="найден по helm-релизу в namespace $ns"
  fi
  if [ -z "$ns" ]; then
    # Служебные сервисы платформы: имена постоянны, namespace — нет.
    ns=$(kout "$KUBECTL get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{\" \"}{.metadata.name}{\"\\n\"}{end}'" 2>/dev/null \
      | awk '$2 ~ /^(deploy|front|auth|babysitter|crm|docflow|event-bus|diskjockey)-/ {print $1; exit}')
    [ -n "$ns" ] && APP_NS_SRC="найден по поду платформенного сервиса в namespace $ns"
  fi
  if [ -z "$ns" ]; then
    # Первый namespace, начинающийся с elma365: суффикс у каждого свой.
    ns=$(kout "$KUBECTL get ns -o name" 2>/dev/null | sed -n 's#^namespace/##p' \
      | grep -i '^elma365' | grep -viE 'applets|dbs' | head -1)
    [ -n "$ns" ] && APP_NS_SRC="найден по имени namespace $ns"
  fi
  APP_NS="$ns"
  if [ -n "$APP_NS" ] && [ -n "${HELM:-}" ]; then
    APP_RELEASE=$(kout "$HELM list -n $APP_NS 2>/dev/null" | awk 'NR>1{print $1; exit}')
  fi

  # Зависимости. На Standard они в `default`, на Enterprise — в namespace
  # релиза `elma365-dbs` или прямо в namespace приложения. Ошибка здесь
  # обнуляет весь раздел 6 молча, поэтому проверяем несколько мест.
  local deps_re='postgres|mongodb|minio|rabbitmq|valkey'
  local dbs_ns=""
  if [ -n "$HELM" ]; then
    dbs_ns=$(kout "$HELM list -A 2>/dev/null" | awk '$1=="elma365-dbs"{print $2; exit}')
  fi
  if [ -z "$dbs_ns" ]; then
    dbs_ns=$(kout "$KUBECTL get ns -o name" | sed -n 's#^namespace/\(elma365-dbs\)$#\1#p' | head -1)
  fi
  local cand
  # Имена релизов и namespace на каждом стенде свои: сначала ищем по факту —
  # где реально работают поды зависимостей, и только потом по догадкам.
  cand=$(kout "$KUBECTL get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{\" \"}{.metadata.name}{\"\n\"}{end}'" 2>/dev/null \
    | awk -v re="$deps_re" '$2 ~ re {print $1; exit}')
  if [ -n "${cand:-}" ]; then
    DEPS_NS="$cand"
    DEPS_NS_SRC="найден по поду зависимостей в namespace $cand"
  fi
  for cand in "$dbs_ns" "$ns" "default"; do
    [ -n "${DEPS_NS_SRC:-}" ] && break
    [ -n "${cand:-}" ] || continue
    if kout "$KUBECTL get pods -n $cand -o name" 2>/dev/null | grep -Eq "$deps_re"; then
      DEPS_NS="$cand"
      DEPS_NS_SRC="поды зависимостей в namespace $cand"
      break
    fi
  done
  if [ -z "$DEPS_NS_SRC" ]; then
    # последняя попытка: любой namespace, где есть postgres
    cand=$(kout "$KUBECTL get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{\" \"}{.metadata.name}{\"\n\"}{end}'" 2>/dev/null \
      | awk -v re="$deps_re" '$2 ~ re {print $1; exit}')
    if [ -n "${cand:-}" ]; then
      DEPS_NS="$cand"
      DEPS_NS_SRC="найден по поду зависимостей в namespace $cand"
    else
      DEPS_NS_SRC=""
    fi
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

  case "$h" in
    "") : ;;
    *[A-Z]*|*" "*|*_*)
      finding WARN context host_hostname_case \
        "Имя хоста непригодно для Kubernetes: $h" \
        "заглавные буквы, пробелы и подчёркивания в hostname ломают установку (Waiting for disk provisioner)" \
        "переименовать в нижний регистр [a-z0-9-]" ;;
    *) finding OK context host_hostname_case "Имя хоста корректно: $h" "$h" "" ;;
  esac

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

  metric priv.uid "${PRIV_UID:-}" "id -u"
  metric priv.dmesg "$PRIV_DMESG" "dmesg"
  metric priv.journal "$PRIV_JOURNAL" "journalctl"
  if [ "$PRIV_ROOT" -eq 0 ] || [ "$PRIV_DOCKER" -eq 0 ]; then
    finding WARN context context_privileges \
      "Диагностика запущена без полных прав: часть проверок недоступна" \
      "$PRIV_NOTES" \
      "запустить от root: sudo $0 — иначе пустой раздел означает «не прочитано», а не «в норме»"
  else
    finding OK context context_privileges "Диагностика запущена с полными правами" "$PRIV_NOTES" ""
  fi

  # Где лежат зависимости. Ошибка здесь молча обнуляет весь раздел 6.
  metric env.app_ns "${APP_NS:-}" "helm list -A"
  metric env.deps_ns "${DEPS_NS:-}" "detect_namespaces"
  if [ -z "${APP_NS:-}" ]; then
    finding WARN context context_app_ns \
      "Не удалось определить namespace приложения ELMA365" \
      "метка tier=elma365, helm list -A, kubectl get ns" \
      "проверить: kubectl get pods -A | grep -i elma365"
  else
    finding OK context context_app_ns \
      "Namespace приложения: $APP_NS" \
      "${APP_NS_SRC:-источник неизвестен}${APP_RELEASE:+; релиз $APP_RELEASE}" ""
  fi
  if [ -z "${DEPS_NS_SRC:-}" ]; then
    finding SKIP context context_deps_ns \
      "Namespace с зависимостями не определён" \
      "искали postgres/mongodb/minio/rabbitmq/valkey в elma365-dbs, $APP_NS, default" \
      "раздел «Зависимости» будет неполным — это SKIP, а не норма"
  else
    finding OK context context_deps_ns \
      "Зависимости найдены: namespace $DEPS_NS" \
      "$DEPS_NS_SRC" ""
  fi

  # Инцидент: все окна времени выравниваются вокруг указанной точки.
  if [ -n "${INCIDENT:-}" ]; then
    metric env.incident "$INCIDENT" "--incident"
    finding INFO context context_incident \
      "Окно наблюдения — вокруг инцидента $INCIDENT (±$INCIDENT_WINDOW мин)" \
      "с $JOURNAL_SINCE по $JOURNAL_UNTIL" \
      "если инцидент был раньше — увеличить --incident-window; если не было — запускать без --incident"
  fi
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
    if [ "$root_pct" -ge "$TH_DISK_CRIT" ]; then
      finding FAIL host disk_root "Корневой раздел заполнен на ${root_pct}%" "df / → ${root_pct}%" "du -xhd1 / | sort -h | tail; docker system df"
    elif [ "$root_pct" -ge "$TH_DISK_WARN" ]; then
      finding WARN host disk_root "Корневой раздел заполнен на ${root_pct}%" "df / → ${root_pct}%" "du -xhd1 / | sort -h | tail"
    else
      finding OK host disk_root "Место на корневом разделе в норме (${root_pct}%)" "" ""
    fi
  else
    finding SKIP host disk_root "Не удалось определить заполнение корневого раздела" "" "df -h"
  fi
  if [ -n "${inode_pct:-}" ] && [ "$inode_pct" -ge "$TH_DISK_WARN" ]; then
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
          if [ -n "${gb:-}" ] && [ "$gb" -ge "$TH_DOCKER_GB" ]; then
            finding WARN host docker_disk "Каталог Docker занимает $du_out" "/var/lib/docker" "docker system df -v"
          fi ;;
      esac
    fi
  fi

  # --- registry установщика и свободное место на /var ---
  # Образы прошлых версий копятся в registry; вендор требует ≥50 ГБ на /var.
  local reg_dir=""
  for reg_dir in /opt/elma365/registry /opt/elma365-setup/registry /var/lib/elma365/registry; do
    [ -d "$reg_dir" ] && break
    reg_dir=""
  done
  if [ -n "$reg_dir" ]; then
    caps host_registry_size 40 "du -sh $reg_dir 2>/dev/null"
    local reg_sz var_avail_g
    reg_sz=$(awk 'NR==1{print $1}' "$RAW_DIR/host_registry_size.txt" 2>/dev/null)
    var_avail_g=$(df -Pk /var 2>/dev/null | awk 'NR==2{printf "%d", $4/1048576}')
    [ -n "${reg_sz:-}" ] && metric host.registry_size "$reg_sz" "du $reg_dir"
    [ -n "${var_avail_g:-}" ] && metric host.var_available_gb "$var_avail_g" "df /var"
    if [ -n "${var_avail_g:-}" ] && [ "$var_avail_g" -lt 50 ]; then
      finding WARN host registry_size "На /var свободно ${var_avail_g} ГБ (нужно ≥50): обновление может не встать" "registry: ${reg_sz:-?}" "docker rmi старые образы; elma365-docker --garbage-collect"
    else
      finding OK host registry_size "Место под образы в норме" "registry=${reg_sz:-нет}, /var свободно=${var_avail_g:-?} ГБ" ""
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
    if [ "$avail_pct" -lt "$TH_MEM_AVAIL_CRIT" ]; then
      finding FAIL host memory "Свободной памяти ${avail_pct}% ($((mem_avail/1024)) МБ из $((mem_total/1024)) МБ)" "MemAvailable" "ps aux --sort=-rss | head; dmesg | grep -i oom"
    elif [ "$avail_pct" -lt "$TH_MEM_AVAIL_WARN" ]; then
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
  # Пустой dmesg без прав — это «не прочитано», а не «OOM не было».
  caps host_dmesg_probe 10 "dmesg -T 2>&1 | head -3"
  local dmesg_ok=0
  if [ "$PRIV_DMESG" -eq 1 ] && ! grep -qiE 'operation not permitted|permission denied|read kernel buffer failed' "$RAW_DIR/host_dmesg_probe.txt" 2>/dev/null; then
    dmesg_ok=1
  fi
  if [ "$dmesg_ok" -eq 1 ]; then
    caps host_dmesg_oom 25 "dmesg -T | grep -iE 'killed process|out of memory|oom-kill' | tail -40"
    local oom_n dmesg_lines
    oom_n=$(awk 'END{print NR+0}' "$RAW_DIR/host_dmesg_oom.txt" 2>/dev/null)
    dmesg_lines=$(kout "dmesg -T 2>/dev/null" | awk 'END{print NR+0}')
    metric host.oom_events "${oom_n:-0}" "dmesg"
    metric host.dmesg_lines "${dmesg_lines:-0}" "dmesg"
    if [ "${oom_n:-0}" -gt 0 ]; then
      finding FAIL host oom "Ядро убивало процессы из-за нехватки памяти ($oom_n записей)" "$(head -3 "$RAW_DIR/host_dmesg_oom.txt" 2>/dev/null | tr '\n' ';')" "dmesg -T | grep -i 'killed process'"
    else
      finding OK host oom "OOM в журнале ядра не зафиксирован (прочитано строк: ${dmesg_lines:-0})" "" ""
    fi
  else
    finding SKIP host oom "Журнал ядра недоступен: утверждать, что OOM не было, нельзя" "$(head -1 "$RAW_DIR/host_dmesg_probe.txt" 2>/dev/null)" "запустить от root или разрешить dmesg (kernel.dmesg_restrict=0)"
  fi

  caps host_journal_err 25 "journalctl -k -p err $JOURNAL_ARGS --no-pager 2>/dev/null | tail -60"
  caps host_psi 10 'cat /proc/pressure/memory /proc/pressure/io /proc/pressure/cpu 2>/dev/null'
  local psi_mem
  # без трёхаргументного match(): он есть только в gawk, на mawk это syntax error
  psi_mem=$(awk '/^some/{for(i=1;i<=NF;i++) if($i ~ /^avg10=/){split($i,a,"="); print a[2]; exit}}' "$RAW_DIR/host_psi.txt" 2>/dev/null | head -1)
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

  # --- лимит открытых файлов: смотреть у сервиса, а не у своего шелла ---
  local nl_nl="" nl_src="" nl_shell
  nl_shell=$(ulimit -n 2>/dev/null || echo "")
  if [ -n "$ELMA_CONTAINER" ] && [ "$PRIV_DOCKER" -eq 1 ]; then
    nl_nl=$(kout "docker inspect --format '{{range .HostConfig.Ulimits}}{{.Name}}={{.Soft}} {{end}}' $ELMA_CONTAINER" 2>/dev/null | tr ' ' '\n' | sed -n 's/^nofile=//p' | head -1)
    [ -n "${nl_nl:-}" ] && nl_src="container $ELMA_CONTAINER"
  fi
  if [ -z "${nl_nl:-}" ]; then
    local dpid
    dpid=$(pgrep -x dockerd 2>/dev/null | head -1 || true)
    if [ -n "${dpid:-}" ] && [ -r "/proc/$dpid/limits" ]; then
      nl_nl=$(awk '/Max open files/{print $4}' "/proc/$dpid/limits" 2>/dev/null)
      [ -n "${nl_nl:-}" ] && nl_src="dockerd pid $dpid"
    fi
  fi
  if [ -z "${nl_nl:-}" ] && [ -n "${nl_shell:-}" ]; then
    nl_nl=$nl_shell; nl_src="оболочка диагностики"
  fi
  if [ -n "${nl_nl:-}" ] && [ "$nl_nl" != "unlimited" ]; then
    metric host.ulimit_n "$nl_nl" "$nl_src"
    if [ "$nl_nl" -lt 65535 ]; then
      finding WARN host host_ulimit_n "На низком пределе открытых файлов (nofile=$nl_nl)" "$nl_src" "поднять лимит: LimitNOFILE в docker.service; при обновлении возможны «too many open files»"
    else
      finding OK host host_ulimit_n "Предел открытых файлов достаточный (nofile=$nl_nl)" "$nl_src" ""
    fi
  else
    finding SKIP host host_ulimit_n "Предел открытых файлов определить не удалось" "${nl_src:-источник не найден}" ""
  fi

  caps host_network 20 'cat /etc/resolv.conf 2>/dev/null; echo; ip route 2>/dev/null; echo; ss -s 2>/dev/null; echo; ss -nlptu 2>/dev/null | head -40'
  caps host_firewall 15 'ufw status 2>/dev/null; echo; iptables -S 2>/dev/null | head -30; echo; nft list ruleset 2>/dev/null | head -30'
  caps host_reboots 15 'last -x reboot shutdown 2>/dev/null | head -10'
  caps host_time 15 'timedatectl 2>/dev/null; echo; chronyc tracking 2>/dev/null; echo; cat /etc/timezone 2>/dev/null'

  # --- резолв домена ELMA и поисковые домены ---
  # Нерезолвящийся ELMA365_HOST оставляет diskjockey в CrashLoop и вешает установку.
  if [ -n "${ELMA_HOST:-}" ]; then
    caps host_elma_host_resolve 15 "getent hosts $ELMA_HOST 2>&1"
    local rh
    rh=$(awk 'NR==1{print}' "$RAW_DIR/host_elma_host_resolve.txt" 2>/dev/null)
    if [ -z "${rh:-}" ] || ! printf '%s' "$rh" | grep -qE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'; then
      finding FAIL host elma_host_resolve "Домен $ELMA_HOST не резолвится на хосте" "${rh:-пусто}" "проверить /etc/hosts и DNS; diskjockey будет в CrashLoop"
    else
      finding OK host elma_host_resolve "Домен $ELMA_HOST резолвится" "$rh" ""
    fi
  else
    finding SKIP host elma_host_resolve "Домен ELMA не определён (нет APP_HOST в config-elma365.txt)" "" "--host-header / ELMA365_HOST"
  fi

  local search_domains nsearch
  search_domains=$(awk '/^search[[:space:]]/{for(i=2;i<=NF;i++) printf "%s ", $i}' /etc/resolv.conf 2>/dev/null)
  nsearch=$(printf '%s' "$search_domains" | wc -w | tr -d ' ')
  if [ "${nsearch:-0}" -gt 1 ]; then
    finding WARN host resolv_search "В /etc/resolv.conf несколько search-доменов: $search_domains" "они протекают в DNS кластера, запросы тормозят" "оставить один домен"
  elif [ "${nsearch:-0}" -eq 1 ]; then
    finding OK host resolv_search "search-домен в resolv.conf один ($search_domains)" "" ""
  fi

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

  # --- политика journald: переживёт ли журнал инцидент ---
  if [ -f /etc/systemd/journald.conf ]; then
    caps host_journald_conf 10 "grep -vE '^[[:space:]]*(#|$)' /etc/systemd/journald.conf"
    local j_use j_rate j_storage
    j_use=$(awk -F= '/^SystemMaxUse=/{gsub(/[" ]/,"",$2); print $2}' "$RAW_DIR/host_journald_conf.txt" 2>/dev/null | tail -1)
    j_rate=$(awk -F= '/^RateLimitBurst=/{gsub(/[" ]/,"",$2); print $2}' "$RAW_DIR/host_journald_conf.txt" 2>/dev/null | tail -1)
    j_storage=$(awk -F= '/^Storage=/{gsub(/[" ]/,"",$2); print $2}' "$RAW_DIR/host_journald_conf.txt" 2>/dev/null | tail -1)
    metric host.journald_system_max_use "${j_use:-default}" "journald.conf"
    if [ "${j_storage:-}" = "volatile" ]; then
      finding WARN host host_journald "journald хранит журналы только в памяти (Storage=volatile)" "Storage=volatile" "журнал не переживёт перезагрузку — разбирать инцидент будет не по чему"
    elif [ -z "${j_use:-}" ] && [ -z "${j_rate:-}" ]; then
      finding INFO host host_journald "Политика journald на значениях по умолчанию (10% ФС, 10000 сообщений / 30 с)" "SystemMaxUse и RateLimit* не заданы" "ограничить явно, если нужна длинная история: SystemMaxUse=4G"
    elif [ -n "${j_use:-}" ]; then
      case "$j_use" in
        *K|*k) j_mb=$(printf '%s' "$j_use" | tr -dc '0-9'); j_mb=$(( ${j_mb:-0} / 1024 )) ;;
        *M|*m) j_mb=$(printf '%s' "$j_use" | tr -dc '0-9') ;;
        *G|*g) j_mb=$(( $(printf '%s' "$j_use" | tr -dc '0-9') * 1024 )) ;;
        *)     j_mb=0 ;;
      esac
      if [ "${j_mb:-0}" -lt 512 ]; then
        finding WARN host host_journald "Журнал journald ограничен ${j_use} — история инцидента может не сохраниться" "SystemMaxUse=$j_use" "поднять до 4G или включить внешнюю отправку журналов"
      else
        finding OK host host_journald "Журнал journald ограничен ${j_use}" "SystemMaxUse=$j_use" ""
      fi
    fi
  fi

  # --- swap: только в паре с симптомом, иначе это вечный шум ---
  local swap_kb oom_n evict_n
  swap_kb=$(awk '/^SwapTotal:/{print $2}' /proc/meminfo 2>/dev/null)
  oom_n=$(grep -c . "$RAW_DIR/host_dmesg_oom.txt" 2>/dev/null || true)
  # eviction считаем не здесь: s_host идёт раньше s_k8s_workloads, и $ENTITIES
  # на этот момент пуст. Смотрим только OOM из своего же журнала ядра.
  if [ -n "${swap_kb:-}" ]; then
    metric host.swap_kb "$swap_kb" "/proc/meminfo"
    if [ "${swap_kb:-0}" -gt 0 ] && [ "${oom_n:-0}" -gt 0 ]; then
      finding WARN host host_swap "Swap включён ($((swap_kb / 1024)) МБ) при признаках нехватки памяти" "swap + OOM/eviction" "для Kubernetes и MongoDB swap отключают: swapoff -a"
    elif [ "${swap_kb:-0}" -gt 0 ]; then
      finding INFO host host_swap "Swap включён ($((swap_kb / 1024)) МБ), признаков нехватки памяти нет" "swap на K8s не рекомендуется, но симптомов пока нет" ""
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
  caps docker_daemon_json 10 'cat /etc/docker/daemon.json 2>/dev/null || echo "(файла нет — настройки Docker по умолчанию)"'
  caps docker_ps 25 'docker ps -a --format "{{.Names}}\t{{.Status}}\t{{.Image}}" 2>&1'
  caps docker_df 25 'docker system df -v 2>&1 | head -60'
  caps docker_networks 15 'docker network ls 2>&1'
  caps docker_images_dangling 20 'docker images -f dangling=true --format "{{.ID}} {{.Repository}}:{{.Tag}} {{.Size}}" 2>&1 | head -30'
  caps docker_events 20 "docker events --since $DOCKER_SINCE --until $DOCKER_UNTIL --filter type=container --format '{{.Time}} {{.Action}} {{.Actor.Attributes.name}}' 2>&1 | tail -40"
  if [ -n "${ELMA_CONTAINER:-}" ] && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$ELMA_CONTAINER"; then
    caps docker_events_inner 20 "docker exec $ELMA_CONTAINER docker events --since $DOCKER_SINCE --until $DOCKER_UNTIL --filter type=container --format '{{.Time}} {{.Action}} {{.Actor.Attributes.name}}' 2>&1 | tail -40"
  fi

  # --- демон ---
  local dver ddriver info_rc
  info_rc=$(cap_rc docker_info)
  dver=$(sed -n 's/^ *Server Version: *//p' "$RAW_DIR/docker_info.txt" 2>/dev/null | head -1)
  ddriver=$(sed -n 's/.*Cgroup Driver: *\([A-Za-z0-9]*\).*/\1/p' "$RAW_DIR/docker_info.txt" 2>/dev/null | head -1)
  local dcgroupv
  dcgroupv=$(sed -n 's/.*Cgroup Version: *\([0-9]*\).*/\1/p' "$RAW_DIR/docker_info.txt" 2>/dev/null | head -1)
  [ -n "${dver:-}" ] && metric docker.version "$dver" "docker info"
  [ -n "${ddriver:-}" ] && metric docker.cgroup_driver "$ddriver" "docker info"
  [ -n "${dcgroupv:-}" ] && metric docker.cgroup_version "$dcgroupv" "docker info"
  if [ "${info_rc:-1}" = "0" ]; then
    finding OK docker docker_daemon "Docker отвечает: ${dver:-версия неизвестна}, cgroup driver ${ddriver:-?}${dcgroupv:+ (v$dcgroupv)}" "docker info" ""
  else
    finding FAIL docker docker_daemon "Docker не отвечает: демон не запущен или нет прав на сокет" "$(head -2 "$RAW_DIR/docker_info.txt" 2>/dev/null | tr '\n' ' ')" "systemctl status docker; journalctl -u docker -n 100"
  fi

  # --- контейнеры хоста ---
  local c_total=0 c_running=0 c_exited=0 c_unhealthy=0
  c_total=$(awk 'END{print NR+0}' "$RAW_DIR/docker_ps.txt" 2>/dev/null)
  c_running=$(grep -c '	Up ' "$RAW_DIR/docker_ps.txt" 2>/dev/null || true)
  c_exited=$(grep -c '	Exited ' "$RAW_DIR/docker_ps.txt" 2>/dev/null || true)
  c_unhealthy=$(grep -c '(unhealthy)' "$RAW_DIR/docker_ps.txt" 2>/dev/null || true)
  metric docker.containers_total "${c_total:-0}" "docker ps -a"
  metric docker.containers_running "${c_running:-0}" "docker ps -a"
  metric docker.containers_exited "${c_exited:-0}" "docker ps -a"
  metric docker.containers_unhealthy "${c_unhealthy:-0}" "docker ps -a"

  local c_evidence="всего=${c_total:-0}, running=${c_running:-0}, exited=${c_exited:-0}, unhealthy=${c_unhealthy:-0}"
  if [ -n "$ELMA_CONTAINER" ]; then
    if [ "${c_unhealthy:-0}" -gt 0 ] || [ "${c_exited:-0}" -gt 0 ]; then
      finding WARN docker docker_containers \
        "Есть остановленные или нездоровые контейнеры (${c_exited:-0} exited, ${c_unhealthy:-0} unhealthy)" \
        "$c_evidence" "docker ps -a --filter status=exited; docker logs --tail=100 <name>"
    else
      finding OK docker docker_containers "Контейнеры хоста в норме, включая $ELMA_CONTAINER ($c_evidence)" "" ""
    fi
  elif [ "$KUBE_OK" -eq 1 ]; then
    finding SKIP docker docker_containers \
      "Контейнера elma365 нет, хотя Kubernetes доступен: похоже на внешний кластер (Enterprise)" \
      "$c_evidence" "для Standard KinD контейнер elma365 обязателен; указать --container"
  else
    finding FAIL docker docker_containers "Контейнер ELMA365 не найден среди контейнеров хоста" "$c_evidence" "docker ps -a; проверить установку"
  fi

  # --- место ---
  local dsize dangling_n dangling_err=0
  dsize=$(awk -F'\t' '$1=="host.docker_dir_size"{v=$2} END{print v}' "$METRICS" 2>/dev/null)
  # метрика пишется разделом хоста: при --only docker её может не быть
  [ -n "${dsize:-}" ] || dsize="не измерено (раздел хоста не запускался)"
  grep -qiE 'error|denied|cannot connect' "$RAW_DIR/docker_images_dangling.txt" 2>/dev/null && dangling_err=1
  dangling_n=$(awk 'END{print NR+0}' "$RAW_DIR/docker_images_dangling.txt" 2>/dev/null)
  [ "$dangling_err" -eq 1 ] && dangling_n=""
  [ -n "${dangling_n:-}" ] && metric docker.dangling_images "$dangling_n" "docker images -f dangling=true"
  local dspace_bad=0
  case "${dsize:-}" in
    *T) dspace_bad=1 ;;
    *)
      local dgb; dgb=$(printf '%s' "${dsize:-}" | sed -n 's/^\([0-9][0-9]*\)\(\.[0-9]*\)\?G$/\1/p')
      [ -n "${dgb:-}" ] && [ "$dgb" -ge "$TH_DOCKER_GB" ] && dspace_bad=1 ;;
  esac
  if [ "$dangling_err" -eq 1 ]; then
    finding SKIP docker docker_space "Не удалось оценить образы Docker" "$(head -1 "$RAW_DIR/docker_images_dangling.txt" 2>/dev/null)" "docker images -f dangling=true"
  elif [ "$dspace_bad" -eq 1 ] || [ "${dangling_n:-0}" -gt 0 ]; then
    finding WARN docker docker_space \
      "Docker занимает ${dsize:-?}, незанятых образов: ${dangling_n:-0}" \
      "/var/lib/docker, dangling=${dangling_n:-0}" \
      "docker image prune — только по решению владельца стенда"
  else
    finding OK docker docker_space "Docker занимает ${dsize:-?}, незанятых образов ${dangling_n:-0}" "" ""
  fi

  # --- события внутреннего демона: рестарты подов KinD ---
  if [ -f "$RAW_DIR/docker_events_inner.txt" ]; then
    local ei_die ei_kill ei_restart
    ei_die=$(awk '$2=="die"{n++} END{print n+0}' "$RAW_DIR/docker_events_inner.txt" 2>/dev/null)
    ei_kill=$(awk '$2=="kill"{n++} END{print n+0}' "$RAW_DIR/docker_events_inner.txt" 2>/dev/null)
    ei_restart=$(awk '$2=="restart"{n++} END{print n+0}' "$RAW_DIR/docker_events_inner.txt" 2>/dev/null)
    metric docker.inner_die_1h "${ei_die:-0}" "docker events (внутренний демон)"
    if [ $(( ${ei_die:-0} + ${ei_kill:-0} )) -ge 3 ]; then
      finding WARN docker docker_events_inner \
        "Внутренний Docker за час: остановок ${ei_die:-0}, kill ${ei_kill:-0}, рестартов ${ei_restart:-0}" \
        "$(grep -E ' (die|kill|restart)( |$)' "$RAW_DIR/docker_events_inner.txt" 2>/dev/null | tail -3 | tr '\n' ';')" \
        "сопоставить время с рестартами подов: kubectl get events -A"
    else
      finding OK docker docker_events_inner "Внутренний Docker за час: остановок ${ei_die:-0}, рестартов ${ei_restart:-0} — в пределах нормы" "docker events (внутренний демон)" ""
    fi
  fi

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
    caps inner_pids 10 "docker exec $ELMA_CONTAINER sh -c 'ls -la /var/run/docker.pid /var/run/containerd/containerd.pid 2>&1 || true' 2>&1"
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
    local why
    if [ -n "${ELMA_CONTAINER:-}" ] && command -v docker >/dev/null 2>&1 \
       && ! docker inspect --type container "$ELMA_CONTAINER" >/dev/null 2>&1; then
      why="контейнер $ELMA_CONTAINER не найден"
    elif [ "${KUBE_RC:-1}" -eq 127 ] && [ -z "${ELMA_CONTAINER:-}" ]; then
      if [ "${DPS_RC:-0}" -eq 0 ] && [ -z "${DPS_NAMES:-}" ]; then
        why="на хосте нет запущенных контейнеров"
      else
        why="нет kubectl на хосте и не найден контейнер ELMA365 (docker ps rc=${DPS_RC:-?})"
      fi
    elif [ "${KUBE_RC:-1}" -eq 127 ]; then
      why="контейнер ${ELMA_CONTAINER} найден, но kubectl внутри него недоступен"
    else
      why="kubectl есть, но не отвечает (rc=${KUBE_RC:-?})"
    fi
    finding SKIP k8s core "Kubernetes недоступен: $why" \
      "KUBECTL='${KUBECTL:-}' ELMA_CONTAINER='${ELMA_CONTAINER:-}' docker_ps_rc=${DPS_RC:-?} kube_rc=${KUBE_RC:-?} ${KUBECTL_WHY:+probe: $KUBECTL_WHY}" \
      "проверить вручную: docker ps | grep elma365; docker exec -i ${ELMA_CONTAINER:-elma365} kubectl get ns"
    return 1
  fi
  return 0
}

s_k8s_core() {
  section "3. Kubernetes: ядро"
  s_k8s_supported || return 0

  caps k8s_version 20 "$KUBECTL version 2>&1 | head -20"
  caps k8s_readyz 20 "$KUBECTL get --raw='/readyz?verbose' 2>&1 | tail -30"
  caps k8s_etcd_healthz 20 "$KUBECTL get --raw='/healthz/etcd' 2>&1"
  local etcd_hz
  etcd_hz=$(head -1 "$RAW_DIR/k8s_etcd_healthz.txt" 2>/dev/null | tr -d '[:space:]')
  if [ "$etcd_hz" = "ok" ]; then
    finding OK k8s-core etcd_healthz "etcd отвечает ok" "" ""
  elif [ -n "${etcd_hz:-}" ]; then
    finding FAIL k8s-core etcd_healthz "etcd нездоров" "$(head -1 "$RAW_DIR/k8s_etcd_healthz.txt" 2>/dev/null)" "kubectl -n kube-system logs etcd-<node> --tail=100"
  else
    finding SKIP k8s-core etcd_healthz "Не удалось опросить etcd" "" ""
  fi

  # --- etcd: размер БД и задержка запросов ---
  # >90% лимита (2 ГБ) — кластер переходит в read-only, при этом все поды Running.
  # Размер берём из etcdctl внутри пода (метрик etcd в /metrics apiserver нет),
  # запасной путь — du по файлу БД в node-контейнере.
  local etcd_pod edb_bytes etcd_src
  etcd_pod=$(kout "$KUBECTL -n kube-system get pods -o name" 2>/dev/null | sed -n 's#^pod/\(etcd-.*\)$#\1#p' | head -1)
  edb_bytes=""; etcd_src=""
  if [ -n "${etcd_pod:-}" ]; then
    kcaps k8s_etcd_status 25 "-n kube-system exec $etcd_pod -- etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key endpoint status -w json"
    edb_bytes=$(sed -n 's/.*"dbSize":\([0-9][0-9]*\).*/\1/p' "$RAW_DIR/k8s_etcd_status.txt" 2>/dev/null | head -1)
    [ -n "${edb_bytes:-}" ] && etcd_src="etcdctl endpoint status ($etcd_pod)"
  fi
  if [ -z "${edb_bytes:-}" ] && [ -n "${NODE_CONTAINER:-}" ] && [ "$NODE_CONTAINER" != "host" ]; then
    caps k8s_etcd_dbsize 20 "docker exec $ELMA_CONTAINER docker exec $NODE_CONTAINER du -sb /var/lib/etcd/member/snap/db 2>/dev/null | awk '{print \$1}'"
    edb_bytes=$(head -1 "$RAW_DIR/k8s_etcd_dbsize.txt" 2>/dev/null | tr -dc '0-9')
    [ -n "${edb_bytes:-}" ] && etcd_src="размер файла БД в $NODE_CONTAINER"
  fi
  if [ -n "${edb_bytes:-}" ] && [ "${edb_bytes:-0}" -gt 0 ]; then
    local edb_mb edb_pct
    edb_mb=$(( edb_bytes / 1048576 ))
    edb_pct=$(( edb_bytes * 100 / (TH_ETCD_LIMIT_MB * 1048576) ))
    metric k8s.etcd_db_size_mb "$edb_mb" "$etcd_src"
    metric k8s.etcd_db_pct "$edb_pct" "от лимита ${TH_ETCD_LIMIT_MB} МБ"
    if [ "$edb_pct" -ge "$TH_ETCD_CRIT" ]; then
      finding FAIL k8s-core etcd_db_size "База etcd ${edb_mb} МБ = ${edb_pct}% лимита: кластер уйдёт в read-only" "$etcd_src" "kubectl -n kube-system exec <etcd> -- etcdctl defrag; разобрать рост объектов"
    elif [ "$edb_pct" -ge "$TH_ETCD_WARN" ]; then
      finding WARN k8s-core etcd_db_size "База etcd ${edb_mb} МБ = ${edb_pct}% лимита" "$etcd_src" "следить за дефрагментацией"
    else
      finding OK k8s-core etcd_db_size "База etcd ${edb_mb} МБ (${edb_pct}% лимита)" "$etcd_src" ""
    fi
  else
    finding SKIP k8s-core etcd_db_size "Размер etcd не прочитан" "нет ни etcdctl, ни доступа к node-контейнеру" "kubectl -n kube-system exec <etcd> -- etcdctl endpoint status"
  fi

  # Задержка: клиентская сторона apiserver → etcd (серверные метрики etcd наружу не отдаются).
  kcaps k8s_etcd_metrics 25 "get --raw='/metrics' 2>/dev/null | grep -E '^etcd_request_duration_seconds_(sum|count)'"
  local req_sum req_cnt req_avg
  req_sum=$(awk '/_sum/{s+=$2} END{print s+0}' "$RAW_DIR/k8s_etcd_metrics.txt" 2>/dev/null)
  req_cnt=$(awk '/_count/{s+=$2} END{print s+0}' "$RAW_DIR/k8s_etcd_metrics.txt" 2>/dev/null)
  if [ "${req_cnt:-0}" -gt 0 ]; then
    req_avg=$(awk -v s="$req_sum" -v c="$req_cnt" 'BEGIN{printf "%.4f", (c>0? s/c : 0)}')
    metric k8s.etcd_request_avg_s "$req_avg" "apiserver /metrics"
    if awk -v v="$req_avg" 'BEGIN{exit !(v>=0.1)}'; then
      finding WARN k8s-core etcd_latency "Средний запрос apiserver→etcd ${req_avg} с: медленно" "порог 0.1 с" "проверить IOPS диска; iostat -x 1"
    else
      finding OK k8s-core etcd_latency "Средний запрос apiserver→etcd ${req_avg} с" "" ""
    fi
  else
    finding SKIP k8s-core etcd_latency "Задержка etcd не измерена" "в /metrics нет etcd_request_duration_seconds" ""
  fi

  kcaps k8s_nodes 30 "get nodes -o wide"
  kcaps k8s_nodes_json 30 "get nodes -o jsonpath='{range .items[*]}{.metadata.name}{\"\\t\"}{.status.conditions[?(@.type==\"Ready\")].status}{\"\\t\"}{.spec.taints[*].key}{\"\\t\"}{.status.nodeInfo.kubeletVersion}{\"\\t\"}{.status.nodeInfo.containerRuntimeVersion}{\"\\n\"}{end}'"

  local nodes_ready
  nodes_ready=$(kout "$KUBECTL get nodes -o jsonpath='{range .items[*]}{.metadata.name}={.status.conditions[?(@.type==\"Ready\")].status}{\"\\n\"}{end}'")
  local total notready
  total=$(nlines "$nodes_ready")
  notready=$(printf '%s\n' "$nodes_ready" | grep -c '=False' || true)
  metric k8s.nodes_total "$total" "kubectl get nodes"
  metric k8s.nodes_not_ready "$notready" "kubectl get nodes"
  if [ "${total:-0}" -eq 0 ]; then
    finding SKIP k8s-core nodes "Список узлов не получен — кластер не ответил" "kubectl get nodes" "проверить доступ к кластеру: kubectl get nodes -o wide"
  elif [ "${notready:-0}" -gt 0 ]; then
    finding FAIL k8s-core nodes "Узлов не в состоянии Ready: $notready из $total" "$(printf '%s' "$nodes_ready" | grep '=False' | tr '\n' ' ')" "kubectl describe node <node>; journalctl -u kubelet"
  else
    finding OK k8s-core nodes "Все узлы Ready ($total)" "" ""
  fi

  # На многоузловом кластере часть проверок идёт только по одному узлу.
  if [ "${total:-0}" -gt 1 ]; then
    local first_node
    first_node=$(printf '%s\n' "$nodes_ready" | sed -n '1s/=.*//p')
    finding INFO k8s-core nodes_scope \
      "Кластер из $total узлов: проверки уровня узла и kubelet выполнены только для $first_node" \
      "остальные узлы: $(printf '%s\n' "$nodes_ready" | sed -n '2,$s/=.*//p' | tr '\n' ' ')" \
      "многоузловой кластер обслуживают отдельно: остальные узлы здесь не проверялись"
  fi

  # --- Условия узлов: давление, которого не видно в Ready ---
  # MemoryPressure не переводит узел в NotReady: kubelet тихо вытесняет поды.
  kcaps k8s_node_pressure 25 "get nodes -o jsonpath='{range .items[*]}{.metadata.name}{\"|\"}{.status.conditions[?(@.type==\"MemoryPressure\")].status}{\"/\"}{.status.conditions[?(@.type==\"DiskPressure\")].status}{\"/\"}{.status.conditions[?(@.type==\"PIDPressure\")].status}{\"\n\"}{end}'"
  local np_bad np_line
  np_bad=$(awk -F'|' '{split($2,c,"/"); if (c[1]=="True"||c[2]=="True"||c[3]=="True") n++} END{print n+0}' "$RAW_DIR/k8s_node_pressure.txt" 2>/dev/null)
  np_line=$(awk -F'|' '{split($2,c,"/"); if (c[1]=="True"||c[2]=="True"||c[3]=="True") printf "%s(mem=%s,disk=%s,pid=%s) ", $1, c[1], c[2], c[3]}' "$RAW_DIR/k8s_node_pressure.txt" 2>/dev/null)
  metric k8s.nodes_under_pressure "${np_bad:-0}" "kubectl get nodes"
  if [ "$np_bad" -gt 0 ]; then
    finding FAIL k8s-core node_pressure "Узел под давлением: поды вытесняются" "$np_line" "kubectl describe node <node>; посмотреть Limits и evicted-поды"
  elif [ -s "$RAW_DIR/k8s_node_pressure.txt" ]; then
    finding OK k8s-core node_pressure "Давления на узлах нет (Memory/Disk/PID = False)" "" ""
  else
    finding SKIP k8s-core node_pressure "Условия узлов прочитать не удалось" "" ""
  fi

  kcaps k8s_describe_nodes 40 "describe nodes"
  kcaps k8s_ns 20 "get ns"
  kcaps k8s_system_pods 30 "get pods -n kube-system -o wide"
  kcaps k8s_system_restarts 30 "get pods -n kube-system -o jsonpath='{range .items[*]}{.metadata.name}{\"\\t\"}{.status.phase}{\"\\t\"}{.status.containerStatuses[*].restartCount}{\"\\n\"}{end}'"
  kcaps k8s_coredns_cm 20 "get cm -n kube-system coredns -o yaml"
  kcaps k8s_coredns_logs 25 "logs -n kube-system -l k8s-app=kube-dns --tail=100 $LOG_SINCE_OPT"

  # --- PKI кластера ---
  # На Standard KinD kubeadm и /etc/kubernetes/pki есть только в node-контейнере,
  # на Enterprise — на самом узле. Путь выбираем по факту, не по типу установки.
  local pki_exec=""
  resolve_node_container
  if [ -n "${NODE_CONTAINER:-}" ] && [ "$NODE_CONTAINER" != "host" ] && [ "$PRIV_DOCKER" -eq 1 ]; then
    pki_exec="docker exec $ELMA_CONTAINER docker exec $NODE_CONTAINER"
  fi
  if [ -z "$pki_exec" ] && [ -d /etc/kubernetes/pki ]; then
    pki_exec=""
    NODE_CONTAINER="host"
  fi

  if [ -n "$pki_exec" ] || [ -d /etc/kubernetes/pki ]; then
    caps k8s_pki_list 20 "$pki_exec sh -c 'ls -1 /etc/kubernetes/pki/*.crt /etc/kubernetes/pki/etcd/*.crt 2>/dev/null' 2>&1"
    local crt id end_ts end_s days soonest=99999 soonest_name="" bad_list="" checked=0
    now_ts=$(date +%s)
    while IFS= read -r crt; do
      [ -n "${crt:-}" ] || continue
      case "$crt" in /*) ;; *) continue ;; esac
      id="pki_$(printf '%s' "$crt" | tr '/' '_')"
      caps "$id" 15 "$pki_exec openssl x509 -in $crt -noout -enddate 2>&1"
      end_s=$(sed -n 's/^notAfter=//p' "$RAW_DIR/$id.txt" 2>/dev/null | head -1)
      [ -n "${end_s:-}" ] || continue
      end_ts=$(date -d "${end_s%% GMT*}" +%s 2>/dev/null || date -d "$end_s" +%s 2>/dev/null)
      [ -n "${end_ts:-}" ] || continue
      checked=$((checked + 1))
      days=$(( (end_ts - now_ts) / 86400 ))
      if [ "$days" -lt "$soonest" ]; then soonest=$days; soonest_name=$crt; fi
      if [ "$days" -lt 30 ]; then bad_list="${bad_list}${crt##*/}=${days}д; "; fi
    done <"$RAW_DIR/k8s_pki_list.txt"

    if [ "$checked" -eq 0 ]; then
      finding SKIP k8s-core k8s_pki_certs "Сертификаты PKI не прочитаны" "$(head -1 "$RAW_DIR/k8s_pki_list.txt" 2>/dev/null)" "проверить доступ к $NODE_CONTAINER"
    else
      metric k8s.pki_certs_checked "$checked" "openssl"
      metric k8s.pki_min_days "$soonest" "openssl"
      if [ "$soonest" -lt 7 ]; then
        finding FAIL k8s-core k8s_pki_certs "Сертификат PKI истекает или истёк: ${soonest_name##*/} ($soonest дн)" "$bad_list" "kubeadm certs renew all — требует простоя; согласовать с владельцем"
      elif [ "$soonest" -lt 30 ]; then
        finding WARN k8s-core k8s_pki_certs "Сертификаты PKI скоро истекут: минимум $soonest дн" "$bad_list" "планировать ротацию: kubeadm certs renew all"
      else
        finding OK k8s-core k8s_pki_certs "Сертификаты PKI в порядке: проверено $checked, ближайший через $soonest дн (${soonest_name##*/})" "" ""
      fi
    fi
  else
    finding SKIP k8s-core k8s_pki_certs "Не найден node-контейнер кластера и /etc/kubernetes/pki" "" "указать --container; проверить тип установки"
  fi

  # --- kubelet ---
  if [ -n "$pki_exec" ]; then
    caps k8s_kubelet_log 30 "$pki_exec journalctl -u kubelet $JOURNAL_ARGS --no-pager 2>&1 | grep -iE 'error|failed|unhealthy' | tail -40"
    local kl kl_n
    kl=$(head -2 "$RAW_DIR/k8s_kubelet_log.txt" 2>/dev/null | tr '\n' ' ')
    kl_n=$(awk 'END{print NR+0}' "$RAW_DIR/k8s_kubelet_log.txt" 2>/dev/null)
    if printf '%s' "$kl" | grep -qiE 'no journal files|not found|failed to get journal|No such file'; then
      finding SKIP k8s-core k8s_kubelet_log "Журнал kubelet недоступен в контейнере узла" "$kl" "kind export logs; journalctl -u kubelet на узле"
    elif [ "${kl_n:-0}" -gt 0 ]; then
      local kl_pods kl_top kl_known
      kl_pods=$(sed -n 's/.*pod="\([^"]*\)".*/\1/p' "$RAW_DIR/k8s_kubelet_log.txt" 2>/dev/null | sort -u | awk 'END{print NR+0}')
      kl_top=$(sed -n 's/.*pod="\([^"]*\)".*/\1/p' "$RAW_DIR/k8s_kubelet_log.txt" 2>/dev/null | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')
      # если kubelet ругается только на поды, которые уже разобраны выше, — это не новая причина
      if [ "${kl_pods:-0}" -le 1 ] && [ -n "${kl_top:-}" ] && grep -qF "pod_wait_${kl_top%%/*}" "$FINDINGS" 2>/dev/null; then
        finding INFO k8s-core k8s_kubelet_log "kubelet сообщает о том же поде, что уже разобран выше" "$kl_top" ""
      else
        finding WARN k8s-core k8s_kubelet_log "В журнале kubelet ошибки по $kl_pods под(ам)" "$(printf '%s' "${kl_top:-?}" | cut -c1-160); всего строк: $kl_n" "kubectl describe node; проверить eviction и CNI"
      fi
    else
      finding OK k8s-core k8s_kubelet_log "В журнале kubelet ошибок нет" "journalctl -u kubelet" ""
    fi
  else
    finding SKIP k8s-core k8s_kubelet_log "Журнал kubelet не собирался: узел недоступен" "" ""
  fi
}

s_k8s_workloads() {
  section "4. Kubernetes: нагрузки"
  s_k8s_supported || return 0

  kcaps k8s_pods 40 "get pods -A -o wide"
  kcaps k8s_pod_laststate 30 "get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{\"|\"}{.metadata.name}{\"|\"}{.status.containerStatuses[*].lastState.terminated.finishedAt}{\"|\"}{.status.containerStatuses[*].state.waiting.reason}{\"\\n\"}{end}'"
  local pods_json
  pods_json=$(kout "$KUBECTL get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{\"|\"}{.metadata.name}{\"|\"}{.status.phase}{\"|\"}{.status.containerStatuses[*].restartCount}{\"|\"}{.status.containerStatuses[*].lastState.terminated.reason}{\"|\"}{.status.containerStatuses[*].state.waiting.reason}{\"|\"}{.spec.nodeName}{\"|\"}{.metadata.creationTimestamp}{\"|\"}{.spec.containers[*].image}{\"\\n\"}{end}'")

  # Когда случился последний рестарт (часы назад). Нужен, чтобы не считать
  # вечным шумом рестарты, которые прекратились неделю назад.
  # Плоская карта «ns/name часы» вместо ассоциативного массива: работает и на bash 4.0.
  local recency_map="" now_ts
  now_ts=$(date +%s)
  if [ -f "$RAW_DIR/k8s_pod_laststate.txt" ]; then
    local lns lname lfin lwait lts rh
    while IFS='|' read -r lns lname lfin lwait; do
      [ -n "${lfin:-}" ] || continue
      lts=$(date -d "$lfin" +%s 2>/dev/null || echo 0)
      [ "${lts:-0}" -gt 0 ] || continue
      rh=$(( (now_ts - lts) / 3600 ))
      recency_map="${recency_map}${lns}/${lname} ${rh}
"
    done <"$RAW_DIR/k8s_pod_laststate.txt"
  fi

  local ns name phase restarts lastreason waiting node created image rmax
  local not_running=0 total_pods=0
  while IFS='|' read -r ns name phase restarts lastreason waiting node created image; do
    [ -n "${name:-}" ] || continue
    total_pods=$((total_pods + 1))
    rmax=0
    local r
    for r in $restarts; do [ "${r:-0}" -gt "$rmax" ] 2>/dev/null && rmax=$r; done

    # возраст пода в часах — для нормировки рестартов
    local age_h="" cts
    cts=$(date -d "${created:-}" +%s 2>/dev/null || echo 0)
    [ "${cts:-0}" -gt 0 ] && age_h=$(( (now_ts - cts) / 3600 ))

    local reason="${lastreason:-}"
    [ -n "${waiting:-}" ] && reason="$waiting"
    entity pod "$ns" "$name" "$phase" "$rmax" "${age_h:-}" "node=$node reason=$reason"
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
      local pe_rc pe_stale=0
      pe_rc=$(printf '%s' "$recency_map" | awk -v k="$ns/$name" '$1==k{print $2; exit}')
      # Падал давно и с тех пор стабилен — это история, а не инцидент.
      [ -n "${pe_rc:-}" ] && [ "${pe_rc:-0}" -gt "$TH_RESTART_RECENT_H" ] && pe_stale=1
      case "$lastreason" in
        OOMKilled)
          if [ "$pe_stale" -eq 1 ] && [ "$phase" = "Running" ]; then
            finding INFO k8s-workloads "pod_oom_$ns.$name" "Под был убит по памяти ${pe_rc} ч назад, сейчас работает: $ns/$name" "lastState=OOMKilled restarts=$rmax" "если повторится — kubectl top pod -n $ns $name"
          else
            finding FAIL k8s-workloads "pod_oom_$ns.$name" "Под убит по памяти: $ns/$name" "lastState=OOMKilled restarts=$rmax" "kubectl -n $ns describe pod $name; kubectl top pod -n $ns $name"
          fi ;;
        Error|ContainerCannotRun)
          if [ "$pe_stale" -eq 1 ] && [ "$phase" = "Running" ]; then
            finding INFO k8s-workloads "pod_err_$ns.$name" "Под падал ${pe_rc} ч назад, сейчас работает: $ns/$name" "lastState=$lastreason restarts=$rmax" "kubectl -n $ns logs $name --previous --tail=200"
          else
            finding WARN k8s-workloads "pod_err_$ns.$name" "Под падал с ошибкой: $ns/$name" "lastState=$lastreason restarts=$rmax" "kubectl -n $ns logs $name --previous --tail=200"
          fi ;;
      esac
    fi

    # Рестарты: важна не абсолютная цифра, а «падает ли сейчас».
    # 28 рестартов за полгода — не инцидент; 5 за сутки — инцидент.
    if [ "${rmax:-0}" -ge "$TH_RESTART_WARN" ]; then
      local rc_h
      rc_h=$(printf '%s' "$recency_map" | awk -v k="$ns/$name" '$1==k{print $2; exit}')
      if [ -n "${rc_h:-}" ] && [ "$rc_h" -gt "$TH_RESTART_RECENT_H" ]; then
        finding INFO k8s-workloads "pod_restarts_$ns.$name" \
          "Рестарты были, но прекратились: $ns/$name ($rmax, последний ${rc_h}ч назад)" \
          "restarts=$rmax last=$rc_h h ago age=${age_h:-?} h" ""
      elif [ "${rmax:-0}" -ge "$TH_RESTART_FAIL" ]; then
        finding FAIL k8s-workloads "pod_restarts_$ns.$name" \
          "Крайне много рестартов: $ns/$name ($rmax${rc_h:+, последний ${rc_h}ч назад})" \
          "restarts=$rmax last=${rc_h:-?} h ago age=${age_h:-?} h" \
          "kubectl -n $ns logs $name --previous --tail=200"
      elif [ -n "${rc_h:-}" ] || { [ -n "${age_h:-}" ] && [ "$age_h" -le 168 ]; }; then
        finding WARN k8s-workloads "pod_restarts_$ns.$name" \
          "Много рестартов: $ns/$name ($rmax${rc_h:+, последний ${rc_h}ч назад})" \
          "restarts=$rmax last=${rc_h:-?} h ago age=${age_h:-?} h" \
          "kubectl -n $ns describe pod $name"
      else
        finding WARN k8s-workloads "pod_restarts_$ns.$name" \
          "Много рестартов с начала жизни пода: $ns/$name ($rmax за ${age_h:-?}ч)" \
          "restarts=$rmax age=${age_h:-?} h (когда — неизвестно)" \
          "kubectl -n $ns describe pod $name"
      fi
    fi
  done <<EOF
$pods_json
EOF

  metric k8s.pods_total "$total_pods" "kubectl get pods -A"
  metric k8s.pods_not_running "$not_running" "kubectl get pods -A"

  if [ "${not_running:-0}" -gt 0 ]; then
    finding WARN k8s-workloads pods_not_running "Подов не в Running/Succeeded: $not_running из $total_pods" "kubectl get pods -A" "kubectl get pods -A | grep -vE 'Running|Completed'"
  else
    if [ "$total_pods" -eq 0 ]; then
      finding SKIP k8s-workloads pods_not_running "Список подов не получен — кластер не ответил" "kubectl get pods -A" "проверить доступ к кластеру"
    else
      finding OK k8s-workloads pods_not_running "Все поды в Running/Succeeded ($total_pods)" "" ""
    fi
  fi

  kcaps k8s_events 30 "get events -A --sort-by=.lastTimestamp"
  kcaps k8s_deployments 30 "get deploy -A"
  kcaps k8s_statefulsets 25 "get sts -A"
  kcaps k8s_daemonsets 20 "get ds -A"
  kcaps k8s_jobs 25 "get jobs -A"
  kcaps k8s_pvc 25 "get pvc -A"
  kcaps k8s_pv 20 "get pv"

  local pvc_pending
  local pvc_raw pvc_pending
  pvc_raw=$(kout "$KUBECTL get pvc -A --no-headers")
  pvc_pending=$(printf '%s\n' "$pvc_raw" | awk 'NF && $3!="Bound"' | awk 'END{print NR+0}')
  metric k8s.pvc_pending "$pvc_pending" "kubectl get pvc -A"
  if [ -z "$pvc_raw" ]; then
    finding SKIP k8s-workloads pvc "Список PVC не получен — кластер не ответил" "kubectl get pvc -A" "проверить доступ к кластеру"
  elif [ "${pvc_pending:-0}" -gt 0 ]; then
    finding FAIL k8s-workloads pvc "PVC не в состоянии Bound: $pvc_pending" "$(kout "$KUBECTL get pvc -A --no-headers" | awk '$3!="Bound"{print $1"/"$2" "$3}' | head -5 | tr '\n' ';')" "kubectl -n <ns> describe pvc <name>"
  else
    finding OK k8s-workloads pvc "Все PVC в состоянии Bound" "" ""
  fi

  # События: считаем не «сколько всего», а по конкретным причинам.
  # Общий счётчик Warning — не гипотеза, его нельзя проверить.
  local ev_json ev_reason ev_summary ev_n whitelist
  whitelist="BackOff|FailedMount|FailedScheduling|Evicted|Unhealthy|FailedCreate|FailedAttachVolume|FailedCreatePodSandBox"
  ev_json=$(kout "$KUBECTL get events -A -o jsonpath='{range .items[*]}{.type}{\"|\"}{.reason}{\"|\"}{.involvedObject.namespace}{\"/\"}{.involvedObject.name}{\"\\n\"}{end}'")
  local warn_events=0
  warn_events=$(printf '%s\n' "$ev_json" | awk -F'|' '$1=="Warning"' | awk 'END{print NR+0}')
  metric k8s.warning_events "${warn_events:-0}" "kubectl get events -A (окно = TTL кластера)"
  local ev_total=0
  ev_total=$(printf '%s\n' "$ev_json" | awk -F'|' '$1=="Warning" && $2 ~ /'"$whitelist"'/' | awk 'END{print NR+0}')
  if [ "${ev_total:-0}" -gt 0 ]; then
    ev_reason=$(printf '%s\n' "$ev_json" | awk -F'|' '$1=="Warning" && $2 ~ /'"$whitelist"'/ {c[$2]++} END{for (r in c) printf "%s=%d ", r, c[r]}')
    ev_summary="${ev_reason% }"
    local ev_worst=0 ev_wname="" ev_rname=""
    while IFS='=' read -r ev_n ev_rname; do
      [ -n "${ev_n:-}" ] || continue
      if [ "$ev_n" -gt "$ev_worst" ]; then ev_worst=$ev_n; ev_wname="$ev_rname"; fi
    done <<EOF
$(printf '%s' "$ev_reason" | tr ' ' '\n' | awk -F= 'NF>1{print $2"="$1}')
EOF
    [ "${ev_worst:-0}" -ge "$TH_EVENTS_FAIL" ] && finding FAIL k8s-workloads k8s_events_by_reason \
      "События указывают на отказ: $ev_wname ×$ev_worst" "$ev_summary" \
      "kubectl get events -A --field-selector type=Warning | grep '$ev_wname'"
    [ "${ev_worst:-0}" -ge 1 ] && [ "${ev_worst:-0}" -lt "$TH_EVENTS_FAIL" ] && finding WARN k8s-workloads k8s_events_by_reason \
      "Есть события-отказы: $ev_summary" "окно = TTL кластера (обычно 1ч)" \
      "kubectl get events -A --field-selector type=Warning"
    metric k8s.events_failure "${ev_total:-0}" "whitelist reason"
  else
    finding OK k8s-workloads k8s_events_by_reason \
      "Событий-отказов нет (Warning всего: ${warn_events:-0})" "окно = TTL кластера" ""
  fi

  # Вытесненные поды: их уже нет в списке, поэтому только через события и describe.
  local evicted
  evicted=$(kout "$KUBECTL get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{\"/\"}{.metadata.name}{\"|\"}{.status.reason}{\"\n\"}{end}'" \
    | awk -F'|' '$2=="Evicted"' | awk 'END{print NR+0}')
  metric k8s.pods_evicted "${evicted:-0}" "kubectl get pods -A"
  [ "${evicted:-0}" -gt 0 ] && finding WARN k8s-workloads k8s_evicted \
    "Есть вытесненные поды: ${evicted}" "$(kout "$KUBECTL get pods -A --field-selector status.phase=Failed -o wide" | head -5 | tr '\n' ';')" \
    "kubectl get pods -A --field-selector status.phase=Failed; проверить давления на узле"

  # Условия деплойментов: ready/total не говорит, почему rollout встал.
  local dep_cond
  dep_cond=$(kout "$KUBECTL get deploy -A -o jsonpath='{range .items[*]}{.metadata.namespace}{\"/\"}{.metadata.name}{\"|\"}{range .status.conditions[*]}{.type}{\"=\"}{.status}{\":\"}{.reason}{\" \"}{end}{\"|ready=\"}{.status.readyReplicas}{\"/\"}{.status.replicas}{\"\n\"}{end}'")
  local dep_bad=""
  dep_bad=$(printf '%s\n' "$dep_cond" | awk -F'|' '
    {
      ns=$1; cond=$2; ready=$3
      if (cond ~ /Available=False/ || cond ~ /Progressing=False/ || cond ~ /ReplicaFailure=True/) print ns " " cond " " ready
    }')
  if [ -n "${dep_bad:-}" ]; then
    local dep_bad_n
    dep_bad_n=$(nlines "$dep_bad")
    finding WARN k8s-workloads k8s_deploy_conditions \
      "Деплойменты не в норме: $dep_bad_n" "$(printf '%s' "$dep_bad" | head -3 | tr '\n' ';')" \
      "kubectl -n <ns> describe deploy <name>"
  elif [ -n "${dep_cond:-}" ]; then
    local dep_tot
    dep_tot=$(nlines "$dep_cond")
    finding OK k8s-workloads k8s_deploy_conditions "Все деплойменты доступны ($dep_tot)" "" ""
  fi

  # Заполнение томов: PVC Bound не значит, что в нём есть место.
  local pvcfill=0 pvcfill_msg="" pvc_checked=0
  local pns pname pmount pct
  for pns in $(kout "$KUBECTL get pvc -A --no-headers" | awk '$3=="Bound"{print $1}' | sort -u); do
    for pname in $(kout "$KUBECTL get pvc -n $pns --no-headers" | awk '$3=="Bound"{print $1}'); do
      # pod и точка монтирования этого PVC
      local pm
      pm=$(kout "$KUBECTL get pods -n $pns -o jsonpath='{range .items[*]}{range .spec.volumes[*]}{.persistentVolumeClaim.claimName}{\"|\"}{.name}{\"\\n\"}{end}{end}'" 2>/dev/null | awk -F'|' -v c="$pname" '$1==c{print $2; exit}')
      [ -n "${pm:-}" ] || continue
      local ppod
      ppod=$(kout "$KUBECTL get pods -n $pns -o jsonpath='{range .items[*]}{.metadata.name}{\"|\"}{range .spec.volumes[*]}{.persistentVolumeClaim.claimName}{\" \"}{end}{\"\\n\"}{end}'" 2>/dev/null | awk -F'|' -v c="$pname" '$2 ~ c{print $1; exit}')
      [ -n "${ppod:-}" ] || continue
      pmount=$(kout "$KUBECTL get pod -n $pns $ppod -o jsonpath='{range .spec.containers[*]}{.name}{\"|\"}{range .volumeMounts[*]}{.mountPath}{\" \"}{end}{\"\\n\"}{end}'" 2>/dev/null | head -1 | cut -d'|' -f2 | awk '{print $1}')
      [ -n "${pmount:-}" ] || continue
      pct=$(kout "$KUBECTL exec -n $pns $ppod -- df -P $pmount 2>/dev/null" | awk 'NR==2{gsub("%","",$5); print $5}')
      [ -n "${pct:-}" ] || continue
      pvc_checked=$((pvc_checked + 1))
      if [ "$pct" -ge "$TH_PVC_CRIT" ]; then
        pvcfill=$((pvcfill + 1)); pvcfill_msg="$pvcfill_msg $pns/$pname=${pct}%"
      elif [ "$pct" -ge "$TH_PVC_WARN" ]; then
        pvcfill_msg="$pvcfill_msg $pns/$pname=${pct}%"
      fi
    done
  done
  if [ "${pvc_checked:-0}" -gt 0 ]; then
    metric k8s.pvc_checked "$pvc_checked" "df внутри пода"
    metric k8s.pvc_shared_fs 1 "local-path: раздел узла, не квота тома"
    if [ "${pvcfill:-0}" -gt 0 ]; then
      finding FAIL k8s-workloads k8s_pvc_usage "Тома заполнены: $pvcfill" "$pvcfill_msg" "df -h внутри пода; очистить старые данные"
    elif [ -n "${pvcfill_msg:-}" ]; then
      finding WARN k8s-workloads k8s_pvc_usage "Тома заполняются:${pvcfill_msg}" "проверено $pvc_checked томов" "df -h внутри пода"
    else
      finding OK k8s-workloads k8s_pvc_usage "Заполнение томов в норме ($pvc_checked проверено)" "" ""
    fi
  else
    finding SKIP k8s-workloads k8s_pvc_usage \
      "Заполнение томов не проверено: ни один под с PVC не удалось опросить" \
      "df внутри пода недоступен, либо PVC не смонтированы в поды" \
      "проверить вручную: kubectl exec <pod> -- df -h"
  fi

  caps k8s_top_pods 20 "$KUBECTL top pods -A 2>&1 | head -25"
  if grep -qi 'Metrics API not available\|metrics not available' "$RAW_DIR/k8s_top_pods.txt" 2>/dev/null; then
    finding SKIP k8s-core k8s_metrics "Метрик CPU/памяти нет: metrics-server не установлен" "kubectl top" "поставить metrics-server, если нужны top-поды"
  fi
  caps k8s_top_nodes 20 "$KUBECTL top nodes 2>&1 | head -10"
}

s_applets() {
  section "4.1 Переносимые сервисы (elma365-applets)"
  s_k8s_supported || return 0

  local ans
  ans=$(kout "$KUBECTL get ns -o name" 2>/dev/null | sed -n 's#^namespace/##p' | grep -i 'applets' | head -1)
  if [ -z "$ans" ]; then
    # namespace расширений мог быть назван иначе — ищем по метке babysitter
    ans=$(kout "$KUBECTL get pods -A -l tier=babysitter-manageable -o jsonpath='{range .items[*]}{.metadata.namespace}{\"\n\"}{end}'" 2>/dev/null | head -1)
  fi
  [ -z "$ans" ] && ans="elma365-applets"
  APPLETS_NS="$ans"
  if ! kout "$KUBECTL get ns $ans --no-headers" 2>/dev/null | grep -q .; then
    finding SKIP k8s-workloads applets "Namespace $ans отсутствует: расширения не развёрнуты" "" ""
    return 0
  fi

  caps applet_deployments 25 "$KUBECTL get deploy -n $ans -o wide 2>&1"
  caps applet_babysitter_cfg 20 "$KUBECTL get cm elma365-babysitter-config -n $ans -o yaml 2>&1"
  caps applet_secrets 20 "$KUBECTL get secrets -n $ans --no-headers 2>&1"

  # Секреты, которые babysitter прокидывает сервисам, задаются картой
  # secretMappings в этом ConfigMap. Пустая карта = сервис не получит env.
  # Конфигурация secretMappings ищется по абсолютному платформенному имени.
  # Если её нет — это надо сказать прямо, а не выдавать «конфиг пуст».
  local cfg_found=1
  if grep -qiE 'NotFound|not found|Error from server' "$RAW_DIR/applet_babysitter_cfg.txt" 2>/dev/null; then
    cfg_found=0
    finding WARN k8s-workloads applet_babysitter_cfg \
      "Конфигурация secretMappings не найдена" \
      "искали по абсолютному имени cm/elma365-babysitter-config в namespace $ans" \
      "посмотреть, какие конфиги есть: kubectl -n $ans get cm"
  fi
  if grep -qiE 'Error from server|forbidden' "$RAW_DIR/applet_secrets.txt" 2>/dev/null; then
    finding SKIP k8s-workloads applet_secrets \
      "Список секретов недоступен: нет прав" \
      "kubectl get secrets -n $ans" \
      "выдать права на чтение secrets в этом namespace"
  fi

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
  # Поды берём из API, а не из $ENTITIES: иначе при запуске с --only applets
  # раздел K8s не собирается, список пуст, и функция врёт «сервисов нет».
  local total=0 with_env=0 p envnames
  local podlist
  podlist=$(kout "$KUBECTL get pods -n $ans -o jsonpath='{range .items[*]}{.metadata.name}{\"\n\"}{end}'" 2>/dev/null | sed '/^$/d')
  for p in $(printf '%s\n' "$podlist" | head -20); do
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
    if [ "${KOUT_RC:-0}" -ne 0 ] || [ -z "${podlist:-}" ]; then
      finding SKIP k8s-workloads applets "Список подов в $ans не получен — раздел не собран" "kubectl get pods -n $ans" "проверить доступ к кластеру"
    else
      finding OK k8s-workloads applets "Переносимых сервисов нет ($ans)" "" ""
    fi
    return 0
  fi

  if [ "${cfg_found:-1}" -eq 0 ]; then
    finding FAIL k8s-workloads applet_secret_mappings \
      "Сервисам расширений не назначено ни одного секрета: конфигурация secretMappings не найдена" \
      "искали cm/elma365-babysitter-config в namespace $ans; подов: $total, из них без env: $((total - with_env))" \
      "создать ConfigMap с secretMappings; шаги: elma365.com/ru/help/platform/configmap-secrets.html"
  elif [ "$mappings" -eq 0 ] && [ "$((total - with_env))" -gt 0 ]; then
    finding FAIL k8s-workloads applet_secret_mappings \
      "Сервисам расширений не назначено ни одного секрета: elma365-babysitter-config пуст" \
      "подов: $total, из них без env: $((total - with_env)), secretMappings: 0" \
      "добавить secretMappings в cm/elma365-babysitter-config (elma365.com/ru/help/platform/configmap-secrets.html)"
  elif [ "$mappings" -eq 0 ]; then
    if [ "${cfg_found:-1}" -eq 0 ]; then
      finding WARN k8s-workloads applet_secret_mappings \
        "Конфигурация secretMappings не найдена: сервисы работают без секретов из неё" \
        "искали по абсолютному имени cm/elma365-babysitter-config в namespace $ans; подов: $total" \
        "проверить, какие конфиги есть: kubectl -n $ans get cm"
    else
      finding WARN k8s-workloads applet_secret_mappings \
        "В elma365-babysitter-config нет ни одного secretMappings" \
        "конфиг найден в namespace $ans, но блок отображений пуст; подов: $total" \
        "проверить, не нужны ли сервисам секреты (БД, SMTP, ключи)"
    fi
  else
    finding OK k8s-workloads applet_secret_mappings "Сервисам расширений назначено секретов: $mappings" "" ""
  fi
}

# Дней до истечения сертификата по строке "notAfter=..."; пусто, если разобрать не удалось
days_until_enddate() { # "notAfter=Nov 26 21:28:25 2027 GMT" -> число дней
  local e ts now
  e="${1:-}"
  e="${e#notAfter=}"
  e="${e%%GMT*}"
  e=$(printf '%s' "$e" | tr -s ' ')
  [ -n "$e" ] || return 0
  # date(1), а не awk mktime(): mktime есть только в gawk и mawk>=1.3.4
  ts=$(date -u -d "$e" +%s 2>/dev/null) || return 0
  [ -n "${ts:-}" ] && [ "$ts" -gt 0 ] 2>/dev/null || return 0
  now=$(date -u +%s)
  printf '%s' $(( (ts - now) / 86400 ))
}

s_elma() {
  section "5. Приложение ELMA365"
  s_k8s_supported || return 0

  if [ -n "$HELM" ]; then
    caps elma_helm_list 25 "$HELM list -A 2>&1"
    caps elma_helm_json 20 "$HELM list -A -o json 2>&1"
    metric elma.app_namespace "${APP_NS:-unknown}" "helm list"
    if [ -n "$APP_NS" ]; then
      caps elma_helm_status 25 "$HELM status ${APP_RELEASE:-elma365} -n $APP_NS 2>&1"
      metric elma.helm_revision "$(awk '/^REVISION:/{print $2}' "$RAW_DIR/elma_helm_status.txt" 2>/dev/null)" "helm status"
      metric elma.helm_status "$(awk '/^STATUS:/{print $2}' "$RAW_DIR/elma_helm_status.txt" 2>/dev/null)" "helm status"
      local hst
      hst=$(awk '/^STATUS:/{print $2}' "$RAW_DIR/elma_helm_status.txt" 2>/dev/null)
      if [ -n "${hst:-}" ] && [ "$hst" != "deployed" ]; then
        finding FAIL elma helm "Релиз helm ${APP_RELEASE:-elma365} в состоянии $hst" "helm status -n $APP_NS" "helm history ${APP_RELEASE:-elma365} -n $APP_NS"
      fi
    fi
    local dbrel
    dbrel=$(kout "$HELM list -n $DEPS_NS 2>/dev/null" | awk 'NR==2{print $1}')
    [ -n "${dbrel:-}" ] && caps elma_helm_dbs 25 "$HELM -n $DEPS_NS status $dbrel 2>&1"
  fi

  if [ -z "$APP_NS" ]; then
    finding SKIP elma app_namespace "Namespace приложения не определён — раздел не собран, это не признак поломки" "helm list -A | grep elma365; kubectl get ns | grep elma365-" "проверить установку ELMA365"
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
  else
    finding SKIP elma deployments "Список деплойментов не получен — кластер не ответил" "kubectl -n $APP_NS get deploy" "проверить доступ к кластеру"
  fi

  # версия
  local img elma_chart
  img=$(kout "$KUBECTL -n $APP_NS get deploy -o jsonpath='{range .items[*]}{.spec.template.spec.containers[0].image}{\"\\n\"}{end}'" | grep -m1 elma365)
  elma_chart=$(tr '}' '\n' <"$RAW_DIR/elma_helm_json.txt" 2>/dev/null | grep -E '"name": *"elma365"' | sed -n 's/.*"chart": *"\([^"]*\)".*/\1/p' | head -1)
  [ -n "${img:-}" ] && metric elma.image "$img" "kubectl get deploy"
  ELMA_CHART="$elma_chart"
  metric elma.helm_chart "$elma_chart" "helm list"

  # deploy-под: миграции
  local deploy_pod
  deploy_pod=$(kout "$KUBECTL -n $APP_NS get pods -o name" | sed -n 's#pod/deploy-.*#&#p' | head -1)
  if [ -n "${deploy_pod:-}" ]; then
    local dp; dp=${deploy_pod#pod/}
    kcaps elma_deploy_logs 30 "-n $APP_NS logs $dp --tail=200"
    caps elma_migration_states 25 \
      "$KUBECTL -n $APP_NS exec $dp -c deploy -- sh -c 'wget -qO- http://localhost:3000/migration/states 2>/dev/null || curl -s --max-time 5 http://localhost:3000/migration/states' 2>&1"
    if [ ! -s "$RAW_DIR/elma_migration_states.txt" ] || grep -qiE 'executable file not found|failed to exec|connection refused' "$RAW_DIR/elma_migration_states.txt" 2>/dev/null; then
      # образ deploy может быть distroless: тогда только port-forward снаружи пода
      http_via_portforward elma_migration_states /migration/states
    fi
    local mig_raw
    mig_raw=$(tr -d '\n' <"$RAW_DIR/elma_migration_states.txt" 2>/dev/null | head -c 600)
    if [ -z "${mig_raw:-}" ] || printf '%s' "$mig_raw" | grep -qiE 'connection refused|command terminated|exec failed|not found|no such file'; then
      finding SKIP elma migration "Состояние миграций прочитать не удалось" "${mig_raw:-пустой ответ}" "kubectl -n $APP_NS exec $dp -c deploy -- wget -qO- http://localhost:3000/migration/states"
    elif printf '%s' "$mig_raw" | grep -qiE '"(status|state)"?[^:]*:[^,}]*"(failed|error)"'; then
      finding FAIL elma migration "Миграции завершились с ошибкой" "$mig_raw" "kubectl -n $APP_NS logs $dp --tail=300"
    elif printf '%s' "$mig_raw" | grep -qiE '"(status|state)"?[^:]*:[^,}]*"(in_progress|pending|running)"'; then
      finding WARN elma migration "Миграции ещё выполняются" "$mig_raw" "дождаться завершения; не перезапускать deploy"
    else
      local mig_pct
      mig_pct=$(printf '%s' "$mig_raw" | sed -n 's/^{"percent":\([0-9]*\).*/\1/p')
      if [ -n "${mig_pct:-}" ]; then
        metric elma.migration_percent "$mig_pct" "/migration/states"
        finding OK elma migration "Миграции: готово ${mig_pct}%" "" ""
      else
        finding OK elma migration "Миграции не в состоянии ошибки" "${mig_raw:0:200}" ""
      fi
    fi
  else
    finding SKIP elma migration "Под deploy не найден: миграции не проверить" "" "kubectl -n $APP_NS get pods | grep deploy"
  fi

  # job миграции БД
  kcaps elma_db_job 20 "-n $DEPS_NS get pods -l job-name -o wide"
  local job_line job_name job_status job_age job_min
  job_line=$(awk 'NR>1 && $0 !~ /No resources/' "$RAW_DIR/elma_db_job.txt" 2>/dev/null | head -1)
  if [ -n "${job_line:-}" ]; then
    job_name=$(printf '%s' "$job_line" | awk '{print $1}')
    job_status=$(printf '%s' "$job_line" | awk '{print $3}')
    job_age=$(printf '%s' "$job_line" | awk '{print $5}')
    job_min=$(printf '%s' "$job_age" | sed -n 's/^\([0-9][0-9]*\)m.*/\1/p')
    case "$job_status" in
      Complete|Completed|Succeeded)
        finding OK elma migration_job "Job миграции БД завершён: $job_name" "$job_status $job_age" "" ;;
      Running)
        if [ -n "${job_min:-}" ] && [ "$job_min" -gt 30 ]; then
          finding WARN elma migration_job "Job миграции БД выполняется слишком долго" "$job_name $job_status $job_age" "kubectl -n $DEPS_NS logs $job_name --tail=200"
        else
          finding INFO elma migration_job "Job миграции БД ещё выполняется" "$job_name $job_status $job_age" "kubectl -n $DEPS_NS logs -f $job_name"
        fi ;;
      *)
        finding WARN elma migration_job "Job миграции БД в состоянии $job_status" "$job_name $job_status $job_age" "kubectl -n $DEPS_NS logs $job_name --tail=200; kubectl -n $DEPS_NS describe pod $job_name" ;;
    esac
  else
    finding INFO elma migration_job "Job миграции БД не найден — миграции не выполнялись" "namespace $DEPS_NS" ""
  fi

  # сверка версий образа и чарта
  local img_tag chart_ver
  img_tag=$(kout "$KUBECTL -n $APP_NS get deploy main -o jsonpath='{.spec.template.spec.containers[0].image}'" 2>/dev/null)
  [ -z "${img_tag:-}" ] && img_tag=$(kout "$KUBECTL -n $APP_NS get deploy -o jsonpath='{range .items[*]}{.spec.template.spec.containers[0].image}{\"\\n\"}{end}'" 2>/dev/null | grep -m1 elma365)
  img_tag=${img_tag##*:}
  chart_ver=$(printf '%s' "${elma_chart:-}" | sed -n 's/^elma365-\([0-9][0-9.]*\)$/\1/p')
  if printf '%s' "$img_tag" | grep -qE '^[0-9]{4}\.[0-9]+\.[0-9]+$' && [ -n "${chart_ver:-}" ]; then
    metric elma.image_version "$img_tag" "deploy/main"
    if [ "$img_tag" = "$chart_ver" ]; then
      finding OK elma elma_versions_consistent "Образ и чарт одной версии: $chart_ver" "" ""
    else
      finding WARN elma elma_versions_consistent "Версия образа и чарта расходятся" "chart=$chart_ver image=$img_tag" "проверить, не остался ли деплоймент от прошлой версии"
    fi
  else
    finding SKIP elma elma_versions_consistent "Не удалось сравнить версии образа и чарта" "image=${img_tag:-?} chart=${chart_ver:-?}" ""
  fi

  # --- JWT-сертификаты платформы ---
  local jwt_name jwt_end jwt_days jwt_min="" jwt_min_name="" jwt_checked=0
  for jwt_name in auth-jwt vahter-jwt; do
    jwt_end=$(kout "$KUBECTL -n $APP_NS get secret $jwt_name -o jsonpath='{.data.tls\.crt}'" 2>/dev/null \
              | base64 -d 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null)
    [ -z "${jwt_end:-}" ] && continue
    jwt_days=$(days_until_enddate "$jwt_end")
    [ -z "${jwt_days:-}" ] && continue
    jwt_checked=$((jwt_checked + 1))
    if [ -z "${jwt_min:-}" ] || [ "$jwt_days" -lt "$jwt_min" ]; then
      jwt_min=$jwt_days; jwt_min_name=$jwt_name
    fi
  done
  if [ "$jwt_checked" -gt 0 ]; then
    metric k8s.jwt_days_left "$jwt_min" "secret $jwt_min_name"
    if [ "$jwt_min" -lt "$TH_PKI_CRIT_DAYS" ]; then
      finding FAIL elma jwt_certs "JWT-сертификат $jwt_min_name истекает через $jwt_min дн — пользователей начнёт разлогинивать" "$jwt_min_name: $jwt_end" "перевыпустить сертификат до истечения; ротация выполняется вручную"
    elif [ "$jwt_min" -lt "$TH_PKI_WARN_DAYS" ]; then
      finding WARN elma jwt_certs "JWT-сертификат $jwt_min_name истекает через $jwt_min дн" "$jwt_min_name: $jwt_end" "запланировать перевыпуск"
    else
      finding OK elma jwt_certs "JWT-сертификаты в порядке: ближайший $jwt_min_name через $jwt_min дн" "$jwt_checked шт." ""
    fi
  else
    finding SKIP elma jwt_certs "JWT-сертификаты не найдены в namespace" "$APP_NS" ""
  fi

  # --- лицензия ---
  finding INFO elma license_status \
    "Срок лицензии не проверяется: в окружении нет данных для этого" \
    "ни в env пода, ни в API нет признака лицензии" \
    "если лицензия истекла — компания замораживается; после смены строки подключения к БД даётся 7 дней на реактивацию"

  # --- базовые сервисы платформы ---
  local core_missing="" core_n=0
  for core_svc in auth main front deploy diskjockey babysitter event-bus; do
    if kout "$KUBECTL -n $APP_NS get deploy $core_svc -o name" >/dev/null 2>&1; then
      core_n=$((core_n + 1))
    else
      core_missing="$core_missing $core_svc"
    fi
  done
  metric elma.core_services "$core_n" "deploy в $APP_NS"
  if [ -n "${core_missing:-}" ]; then
    finding INFO elma elma_core_services "Базовые сервисы платформы отсутствуют:$core_missing" "проверено: auth, main, front, deploy, diskjockey, babysitter, event-bus" "на части поставок набор отличается — это информационно, не отказ"
  else
    finding OK elma elma_core_services "Все базовые сервисы платформы на месте ($core_n)" "" ""
  fi

  # ошибки в логах приложения
  caps elma_errors 40 \
    "$KUBECTL -n $APP_NS logs -l tier=elma365 $LOG_SINCE_OPT --tail=200 --all-containers 2>&1 | grep -iE 'fatal|panic|error|exception|traceback' | tail -80"
  local err_n
  err_n=$(awk 'END{print NR+0}' "$RAW_DIR/elma_errors.txt" 2>/dev/null)
  metric elma.error_lines "$err_n" "kubectl logs"
  if [ "${err_n:-0}" -gt 40 ]; then
    finding WARN elma log_errors "Много ошибок в журналах приложения: $err_n строк" "$(head -2 "$RAW_DIR/elma_errors.txt" 2>/dev/null | cut -c1-160 | tr '\n' ';')" "kubectl -n $APP_NS logs <pod> --tail=300"
  elif [ "${err_n:-0}" -gt 0 ]; then
    finding INFO elma log_errors "В журналах приложения есть ошибки: $err_n строк" "" ""
  else
    # Пустой grep — это ещё не «ошибок нет»: сначала убедимся, что поды выбраны.
    local app_pods
    app_pods=$(nlines "$(kout "$KUBECTL -n $APP_NS get pods -l tier=elma365 --no-headers" 2>/dev/null)")
    if [ "${app_pods:-0}" -eq 0 ]; then
      finding SKIP elma log_errors "Журналы приложения не собраны: поды не выбраны по метке tier=elma365" "kubectl -n $APP_NS get pods -l tier=elma365" "проверить метки подов: kubectl -n $APP_NS get pods --show-labels | head"
    else
      finding OK elma log_errors "Ошибок в журналах приложения не найдено" "просмотрено подов: $app_pods" ""
    fi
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
    pg_sql dep_pg_server_version "show server_version_num;"
    pg_sql dep_pg_extensions "select extname||'='||extversion from pg_extension order by 1;"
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
      if [ "$pct" -ge "$TH_PG_CONN_CRIT" ]; then
        finding FAIL deps pg_connections "Занято ${pct}% соединений PostgreSQL ($totalc из $maxc)" "pg_stat_activity" "select state,count(*) from pg_stat_activity group by 1; проверить утечки коннектов"
      elif [ "$pct" -ge "$TH_PG_CONN_WARN" ]; then
        finding WARN deps pg_connections "Занято ${pct}% соединений PostgreSQL ($totalc из $maxc)" "pg_stat_activity" "select state,count(*) from pg_stat_activity group by 1"
      else
        finding OK deps pg_connections "Соединения PostgreSQL: ${pct}% ($totalc из $maxc)" "" ""
      fi
    else
      finding SKIP deps pg_connections "Не удалось получить метрики соединений PostgreSQL" "$(head -2 "$RAW_DIR/dep_pg_settings.txt" 2>/dev/null | tr '\n' ' ')" "kubectl -n $DEPS_NS exec $PG_POD -- psql -U postgres -c 'show max_connections'"
    fi

    # версия PostgreSQL против требований релиза
    local pg_num pg_major req_major=0 chart_ver_pg
    pg_num=$(tr -dc '0-9' <"$RAW_DIR/dep_pg_server_version.txt" 2>/dev/null | head -c 6)
    chart_ver_pg=$(printf '%s' "${ELMA_CHART:-}" | sed -n 's/^elma365-\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p')
    if [ -n "${chart_ver_pg:-}" ]; then
      local cy cm; cy=$(printf '%s' "$chart_ver_pg" | awk '{print $1}')
      cm=$(printf '%s' "$chart_ver_pg" | awk '{print $2}')
      if [ "${cy:-0}" -gt 2026 ] || { [ "${cy:-0}" -eq 2026 ] && [ "${cm:-0}" -ge 4 ]; }; then req_major=13; fi
    fi
    if [ -n "${pg_num:-}" ]; then
      pg_major=$(( pg_num / 10000 ))
      metric pg.server_version_num "$pg_num" "show server_version_num"
      metric pg.major "$pg_major" "show server_version_num"
      if [ "$req_major" -gt 0 ] && [ "$pg_major" -lt "$req_major" ]; then
        finding FAIL deps pg_version_supported "PostgreSQL $pg_major не поддерживается релизом ${ELMA_CHART:-?} (нужен ≥$req_major)" "server_version_num=$pg_num" "обновить PostgreSQL до $req_major перед апгрейдом ELMA"
      elif [ "$pg_major" -lt 13 ]; then
        finding WARN deps pg_version_supported "PostgreSQL $pg_major устарел (рекомендуется ≥13)" "server_version_num=$pg_num" "планировать обновление PostgreSQL"
      else
        finding OK deps pg_version_supported "PostgreSQL $pg_major поддерживается" "server_version_num=$pg_num" ""
      fi
    else
      finding SKIP deps pg_version_supported "Версию PostgreSQL получить не удалось" "" "psql -c 'show server_version_num'"
    fi

    local pgext
    pgext=$(awk 'NF' "$RAW_DIR/dep_pg_extensions.txt" 2>/dev/null | head -12 | tr '\n' ' ')
    if [ -n "${pgext:-}" ]; then
      finding INFO deps pg_extensions "Расширения PostgreSQL: $pgext" "" ""
    fi

    # зависшие транзакции: соединения кончаются не сами по себе
    local idle_txn long_min
    idle_txn=$(sed -n 's/.*|\([0-9][0-9]*\) idle_in_txn.*/\1/p' "$RAW_DIR/dep_pg_activity.txt" 2>/dev/null | head -1)
    [ -n "${idle_txn:-}" ] && metric pg.idle_in_transaction "$idle_txn" "pg_stat_activity"
    if [ "${idle_txn:-0}" -gt 30 ]; then
      finding FAIL deps pg_idle_in_txn "Слишком много сессий в idle in transaction: $idle_txn" "pg_stat_activity" "select state,count(*) from pg_stat_activity group by 1; искать приложение, не закрывающее транзакции"
    elif [ "${idle_txn:-0}" -gt 5 ]; then
      finding WARN deps pg_idle_in_txn "Сессий в idle in transaction: $idle_txn" "pg_stat_activity" "проверить пул соединений и таймауты приложения"
    elif [ -n "${idle_txn:-}" ]; then
      finding OK deps pg_idle_in_txn "Зависших транзакций нет (idle in transaction: $idle_txn)" "" ""
    fi

    long_min=$(awk -F'|' 'NF>=2 { d=$1; gsub(/[^0-9:.]/,"",d); n=split(d,a,":"); if(n>=3){m=a[1]*60+a[2]; if(m>mx) mx=m} } END{print mx+0}' "$RAW_DIR/dep_pg_longxact.txt" 2>/dev/null)
    [ -n "${long_min:-}" ] && metric pg.longest_xact_min "$long_min" "pg_stat_activity"
    if [ "${long_min:-0}" -gt 30 ]; then
      finding FAIL deps pg_long_xact "Самая долгая транзакция идёт ${long_min} мин" "$(head -2 "$RAW_DIR/dep_pg_longxact.txt" 2>/dev/null | cut -c1-160 | tr '\n' ';')" "select pid,state,now()-xact_start from pg_stat_activity order by 2 desc nulls last"
    elif [ "${long_min:-0}" -gt 5 ]; then
      finding WARN deps pg_long_xact "Долгая транзакция: ${long_min} мин" "$(head -1 "$RAW_DIR/dep_pg_longxact.txt" 2>/dev/null | cut -c1-160)" "проверить план запроса; не убивать без согласования"
    elif [ -n "${long_min:-}" ]; then
      finding OK deps pg_long_xact "Долгих транзакций нет (максимум ${long_min} мин)" "" ""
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

    local pgver pgtxt
    pgtxt=$(grep -m1 -i 'PostgreSQL' "$RAW_DIR/dep_pg_version.txt" 2>/dev/null)
    pgver=$(printf '%s' "$pgtxt" | sed -n 's/^PostgreSQL \([0-9][0-9.]*\).*/\1/p')
    [ -n "${pgver:-}" ] && metric pg.version "$pgver" "select version()"
    svc_verdict deps deps_postgres pg_ \
      "PostgreSQL жив: ${pgver:-версия?}, соединения ${totalc:-?}/${maxc:-?}" \
      "kubectl -n $DEPS_NS exec $PG_POD -- psql -U postgres -c 'select * from pg_stat_activity'"
  else
    finding SKIP deps deps_postgres "PostgreSQL не найден: проверять нечего" "namespace $DEPS_NS" "kubectl get pods -A | grep postgres"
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

    local mconn mavail muptime m_ok=0
    mconn=$(sed -n 's/.*"cur":\([0-9]*\).*/\1/p' "$RAW_DIR/dep_mongo_server.txt" 2>/dev/null | head -1)
    mavail=$(sed -n 's/.*"avail":\([0-9]*\).*/\1/p' "$RAW_DIR/dep_mongo_server.txt" 2>/dev/null | head -1)
    muptime=$(sed -n 's/.*"uptime":\([0-9]*\).*/\1/p' "$RAW_DIR/dep_mongo_server.txt" 2>/dev/null | head -1)
    [ -n "${mconn:-}" ] && metric mongo.connections "$mconn" "serverStatus"
    if [ -z "${mconn:-}" ]; then
      finding SKIP deps mongo_status "Не удалось получить serverStatus MongoDB" "$(head -2 "$RAW_DIR/dep_mongo_server.txt" 2>/dev/null | tr '\n' ' ')" "kubectl -n $DEPS_NS exec $MG_POD -- mongosh --eval 'db.serverStatus()'"
    else
      m_ok=1
      local mpct=0 msum=0
      msum=$(( ${mconn:-0} + ${mavail:-0} ))
      [ "$msum" -gt 0 ] && mpct=$(( ${mconn:-0} * 100 / msum ))
      metric mongo.connections_pct "$mpct" "serverStatus"
      [ -n "${muptime:-}" ] && metric mongo.uptime_s "$muptime" "serverStatus"
      if [ "$mpct" -ge "$TH_MONGO_CONN_CRIT" ]; then
        finding FAIL deps mongo_status "Соединения MongoDB почти исчерпаны: ${mpct}% (${mconn} из ${msum})" "serverStatus connections" "проверить утечки соединений у сервисов"
      elif [ "$mpct" -ge "$TH_MONGO_CONN_WARN" ]; then
        finding WARN deps mongo_status "Соединения MongoDB близко к пределу: ${mpct}% (${mconn} из ${msum})" "serverStatus connections" ""
      fi
    fi
    # только ошибки уровня E/F, обычные WiredTiger-чекпоинты — не ошибка
    if grep -E '"s":"[EF]"' "$RAW_DIR/dep_mongo_logs.txt" 2>/dev/null | grep -qiE 'corrupt|invariant|WiredTiger error|PANIC|fatal'; then
      finding FAIL deps mongo_logs "В журнале MongoDB есть критичные записи" "$(grep -E '\"s\":\"[EF]\"' "$RAW_DIR/dep_mongo_logs.txt" | grep -iE 'corrupt|invariant|WiredTiger error|PANIC|fatal' | tail -2 | cut -c1-160 | tr '\n' ';')" "kubectl -n $DEPS_NS logs $MG_POD --tail=300"
    fi
    if [ "$m_ok" -eq 1 ]; then
      svc_verdict deps deps_mongo mongo_ \
        "MongoDB жив: соединения ${mconn:-?}/${msum:-?}, uptime ${muptime:-?} с" \
        "kubectl -n $DEPS_NS exec $MG_POD -- mongosh --eval 'db.serverStatus()'"

      # топ коллекций по размеру: имена и байты, без содержимого документов
      local mjs
      mjs='var o=[];db.getMongo().getDBNames().forEach(function(d){if(d=="admin"||d=="config"||d=="local")return;var x=db.getSiblingDB(d);x.getCollectionNames().forEach(function(c){var s=x.getCollection(c).stats().size;if(s>0)o.push([d+"."+c,s])})});o.sort(function(a,b){return b[1]-a[1]});print(JSON.stringify(o.slice(0,5)))'
      caps dep_mongo_collections 30 "printf '%s' '$mjs' | $KUBECTL -n $DEPS_NS exec -i $MG_POD -- sh -c 'mongosh -u \"\$MONGODB_ROOT_USER\" -p \"\$(cat \"\$MONGODB_ROOT_PASSWORD_FILE\")\" --authenticationDatabase admin --quiet --eval \"\$(cat)\"'"
      if grep -q '\[' "$RAW_DIR/dep_mongo_collections.txt" 2>/dev/null; then
        local mtop
        mtop=$(tr -d '[]" \n' < "$RAW_DIR/dep_mongo_collections.txt" | tr ',' '\n' \
               | awk 'NF{n++; if(n%2==1){nm=$0} else {printf "%s%s=%.1fМБ", (n>2?", ":""), nm, $0/1048576}}')
        [ -n "${mtop:-}" ] && finding INFO deps mongo_collections "Крупнейшие коллекции: $mtop" "db.getCollectionNames() + stats().size" ""
      fi
    fi
  else
    finding SKIP deps deps_mongo "MongoDB не найден: проверять нечего" "namespace $DEPS_NS" ""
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
    caps dep_rq_version 20 "$KUBECTL -n $DEPS_NS exec $rqp -- rabbitmqctl version 2>&1 | head -3"

    # Версия: переход v3 → v4 не поддерживается, v4.3.8+ только с 2026.10.
    local rqv rq_major
    rqv=$(sed -n 's/^\([0-9][0-9]*\.[0-9][0-9.]*\).*/\1/p' "$RAW_DIR/dep_rq_version.txt" 2>/dev/null | head -1)
    if [ -n "${rqv:-}" ]; then
      rq_major=${rqv%%.*}
      metric rabbitmq.version "$rqv" "rabbitmqctl version"
      case "${ELMA_CHART:-}" in
        2026.1[0-9]*|202[7-9]*)
          if [ "${rq_major:-0}" -lt 4 ]; then
            finding WARN deps rabbitmq_version "RabbitMQ $rqv: для ELMA $ELMA_CHART нужен v4, переход v3→v4 не поддерживается" "rabbitmqctl version" "планировать переустановку зависимостей, не обновление"
          else
            finding OK deps rabbitmq_version "RabbitMQ $rqv" "" ""
          fi ;;
        *) finding INFO deps rabbitmq_version "RabbitMQ $rqv" "" "" ;;
      esac
    fi

    if grep -qiE 'disk_free_alarm|mem_alarm' "$RAW_DIR/dep_rq_alarms.txt" 2>/dev/null; then
      finding FAIL deps rabbitmq_alarm "RabbitMQ в состоянии тревоги (диск/память)" "$(grep -iE 'alarm' "$RAW_DIR/dep_rq_alarms.txt" | head -2 | cut -c1-160 | tr '\n' ';')" "проверить место на диске и лимит памяти RabbitMQ"
    fi
    local dq qcount qmax qstuck
    dq=$(awk 'NF>=2 && $1!="name" && $1!="Timeout:" && $1!="Listing" {print $1"="$2}' "$RAW_DIR/dep_rq_queues.txt" 2>/dev/null | head -3 | tr '\n' ' ')
    [ -n "${dq:-}" ] && metric rabbitmq.queues "$dq" "rabbitmqctl"
    qcount=$(awk 'NF>=5 && $1!="name" && $1!="Listing" && $1!="Timeout:" {n++} END{print n+0}' "$RAW_DIR/dep_rq_queues.txt" 2>/dev/null)
    qmax=$(awk 'NF>=5 && $1!="name" && $1!="Listing" && $1!="Timeout:" {if($2+0>m) m=$2+0} END{print m+0}' "$RAW_DIR/dep_rq_queues.txt" 2>/dev/null)
    qstuck=$(awk 'NF>=5 && $1!="name" && $1!="Listing" && $1!="Timeout:" {if($2+0>0 && $5+0==0) n++} END{print n+0}' "$RAW_DIR/dep_rq_queues.txt" 2>/dev/null)
    metric rabbitmq.queues_count "${qcount:-0}" "rabbitmqctl"
    metric rabbitmq.queue_max_depth "${qmax:-0}" "rabbitmqctl"
    metric rabbitmq.queues_without_consumers "${qstuck:-0}" "rabbitmqctl"
    if grep -qiE 'econnrefused|connection refused|crashed|error' "$RAW_DIR/dep_rq_logs.txt" 2>/dev/null; then
      finding WARN deps rabbitmq_logs "В журнале RabbitMQ есть ошибки" "$(grep -iE 'error|crash' "$RAW_DIR/dep_rq_logs.txt" | tail -2 | cut -c1-160 | tr '\n' ';')" "kubectl -n $DEPS_NS logs $rqp --tail=300"
    fi
    if [ "${qstuck:-0}" -gt 0 ]; then
      finding WARN deps rabbitmq_stuck "Очередей с сообщениями, но без консьюмеров: $qstuck" "$(awk 'NF>=5 && $1!="name" && $1!="Listing" && $1!="Timeout:" && $2+0>0 && $5+0==0 {print $1"(msgs="$2")"}' "$RAW_DIR/dep_rq_queues.txt" 2>/dev/null | head -3 | tr '\n' ' ')" "проверить под сервиса-потребителя"
    fi
    if grep -qiE 'econnrefused|connection refused|Timeout|Error: ' "$RAW_DIR/dep_rq_queues.txt" 2>/dev/null; then
      finding SKIP deps deps_rabbitmq "Список очередей не получен: брокер не ответил" \
        "$(grep -iE 'error|refused|timeout' "$RAW_DIR/dep_rq_queues.txt" | head -1 | cut -c1-140)" \
        "kubectl -n $DEPS_NS exec $rqp -- rabbitmqctl status"
    else
      svc_verdict deps deps_rabbitmq rabbitmq_ \
        "RabbitMQ жив: очередей ${qcount:-0}, максимум сообщений в очереди ${qmax:-0}" \
        "kubectl -n $DEPS_NS exec $rqp -- rabbitmqctl list_queues name messages consumers"
    fi
  else
    finding SKIP deps deps_rabbitmq "RabbitMQ не найден: проверять нечего" "namespace $DEPS_NS" ""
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

    # бакеты и их размеры
    local mbuckets msize
    mbuckets=$(awk '$1 ~ /^d/ && $NF !~ /^\.\.?$/ && $NF !~ /^\.minio/ {n++} END{print n+0}' "$RAW_DIR/dep_minio_data.txt" 2>/dev/null)
    msize=$(awk '/\/data\//{print $1}' "$RAW_DIR/dep_minio_data.txt" 2>/dev/null | head -1)
    metric minio.buckets "${mbuckets:-0}" "ls /data"
    [ -n "${msize:-}" ] && metric minio.data_size "$msize" "du -sh"
    svc_verdict deps deps_minio minio_ \
      "MinIO отвечает: бакетов ${mbuckets:-0}, объём ${msize:-?}" \
      "kubectl -n $DEPS_NS exec $mnp -- ls -la /data"

    # maintenance/ — единственный признак работающего бэкапа на Standard
    caps dep_minio_maintenance 25 \
      "$KUBECTL -n $DEPS_NS exec $mnp -- sh -c 'ls -la --time-style=+%s /data/*/maintenance/ 2>/dev/null | tail -8' 2>&1"
    local mnt_epoch mnt_name mnt_age_h=""
    mnt_epoch=$(awk '$1 ~ /^-/ && $6 ~ /^[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]*$/ {print $6}' "$RAW_DIR/dep_minio_maintenance.txt" 2>/dev/null | sort -rn | head -1)
    mnt_name=$(awk -v e="${mnt_epoch:-}" '$1 ~ /^-/ && $6==e {print $7}' "$RAW_DIR/dep_minio_maintenance.txt" 2>/dev/null | head -1)
    if [ -n "${mnt_epoch:-}" ]; then
      mnt_age_h=$(( ( $(date +%s) - mnt_epoch ) / 3600 ))
      metric backup.minio_age_hours "$mnt_age_h" "minio maintenance/"
      if [ "$mnt_age_h" -gt 72 ]; then
        finding WARN deps minio_maintenance "Последний объект бэкапа в maintenance/ старше ${mnt_age_h} ч" "${mnt_name:-?} (${mnt_age_h} ч)" "проверить планировщик бэкапов ELMA365"
      else
        finding OK deps minio_maintenance "Бэкап в maintenance/ есть: ${mnt_name:-?} (${mnt_age_h} ч назад)" "" ""
      fi
    else
      finding SKIP deps minio_maintenance "В maintenance/ нет доступных объектов (или бэкенд не поддерживает просмотр)" "$(head -1 "$RAW_DIR/dep_minio_maintenance.txt" 2>/dev/null)" "проверить бэкапы через ELMA365"
    fi
  else
    finding SKIP deps deps_minio "MinIO не найден: проверять нечего" "namespace $DEPS_NS" ""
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
      if [ "$vpct" -ge "$TH_VALKEY_CRIT" ]; then
        finding FAIL deps valkey_memory "Память Valkey заполнена на ${vpct}%" "used_memory/maxmemory" "увеличить лимит или проверить TTL ключей"
      elif [ "$vpct" -ge "$TH_VALKEY_WARN" ]; then
        finding WARN deps valkey_memory "Память Valkey заполнена на ${vpct}%" "used_memory/maxmemory" ""
      fi
    fi
    if [ -n "${evicted:-}" ] && [ "$evicted" -gt 0 ]; then
      finding WARN deps valkey_evicted "Valkey вытесняет ключи: evicted_keys=$evicted" "INFO" "увеличить maxmemory; проверить TTL"
    fi
    if grep -qiE 'Can.t save in background|MISCONF|OOM command not allowed' "$RAW_DIR/dep_valkey_logs.txt" 2>/dev/null; then
      finding FAIL deps valkey_logs "Valkey не может сохранять данные или не хватает памяти" "$(grep -iE 'MISCONF|OOM command' "$RAW_DIR/dep_valkey_logs.txt" | tail -2 | cut -c1-160 | tr '\n' ';')" "проверить диск и maxmemory"
    fi
    local vused_txt vmax_txt
    vused_txt=$(printf '%s' "${used:-0}" | awk '{printf "%.1f МБ", $1/1048576}')
    if [ -n "${maxm:-}" ] && [ "${maxm:-0}" -gt 0 ]; then
      vmax_txt=$(printf '%s' "$maxm" | awk '{printf "%.1f МБ", $1/1048576}')
    else
      vmax_txt="без лимита"
    fi
    local vmem_msg="занято ${vused_txt}"
    [ "${maxm:-0}" -gt 0 ] && vmem_msg="$vmem_msg из $vmax_txt"
    svc_verdict deps deps_valkey valkey_ \
      "Valkey жив: $vmem_msg, вытеснено ключей ${evicted:-0}" \
      "kubectl -n $DEPS_NS exec $vkp -- redis-cli INFO memory"
  else
    finding SKIP deps deps_valkey "Valkey/Redis не найден: проверять нечего" "namespace $DEPS_NS" ""
  fi

  # агрегат по разделу: не может быть зеленее худшей проверки
  svc_verdict_section deps deps_all \
    "Все зависимости отвечают" "проверить конкретную FAIL/WARN-проверку deps_*"
}

s_backup_update() {
  section "7. Бэкапы и обновления"

  # Бэкап ищется по нескольким источникам: переменная установки, /backup
  # (значение вендора по умолчанию), старый путь и MinIO maintenance/.
  local candidates="${ELMA365_BACKUP_DIR:-} /backup /opt/elma365/backups /var/lib/elma365/backup"
  # Установщик кладёт путь в переменную контейнера, а не на хост.
  if [ -n "$ELMA_CONTAINER" ] && [ "$PRIV_DOCKER" -eq 1 ]; then
    local cbdir
    cbdir=$(kout "docker exec $ELMA_CONTAINER printenv BACKUP_DIR" 2>/dev/null | head -1)
    case "${cbdir:-}" in /*) candidates="$candidates $cbdir" ;; esac
  fi
  local d loc_list="" found_dirs=""
  local seen=" "
  for d in $candidates; do
    [ -n "$d" ] || continue
    case "$seen" in *" $d "*) continue ;; esac
    seen="$seen$d "
    if [ -d "$d" ]; then found_dirs="$found_dirs $d"; fi
  done
  local checked; checked=$(printf '%s' "$seen" | sed 's/^ *//;s/ *$//;s/ /,/g')
  if [ -n "$found_dirs" ]; then
    finding INFO backup backup_locations "Каталоги бэкапов найдены:$found_dirs" "проверено: $checked" ""
  else
    finding INFO backup backup_locations "Каталогов бэкапов нет" "проверено: $checked" "бэкап может лежать в S3/MinIO или на внешнем хранилище"
  fi

  local newest="" newest_name="" newest_dir="" id
  for d in $found_dirs; do
    id="backup_files_$(printf '%s' "$d" | tr '/' '_')"
    # Бэкап ELMA — каталог `_<версия>_<дата>-<время>`, поэтому ищем и файлы, и каталоги.
    caps "$id" 20 "find $d -maxdepth 1 \\( -type f -o -type d \\) ! -path $d -printf '%T@ %f\n' 2>/dev/null | sort -rn | head -5"
    local top top_name
    top=$(awk 'NR==1{print $1}' "$RAW_DIR/$id.txt" 2>/dev/null | grep -E '^[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]*' || true)
    top_name=$(awk 'NR==1{$1=""; sub(/^ /,""); print}' "$RAW_DIR/$id.txt" 2>/dev/null)
    if [ -n "${top:-}" ]; then
      if [ -z "$newest" ] || [ "${top%.*}" -gt "${newest%.*}" ]; then
        newest=$top; newest_dir=$d; newest_name=$top_name
      fi
    fi
  done
  [ -n "$found_dirs" ] && caps backup_listing 20 "ls -la $(printf '%s' "$found_dirs" | awk '{print $1}') 2>/dev/null | tail -20"

  # возраст инстанса: namespace = момент установки
  local inst_age_h=""
  if [ -n "$APP_NS" ] && [ "$KUBE_OK" -eq 1 ]; then
    local created; created=$(kout "$KUBECTL get ns $APP_NS -o jsonpath='{.metadata.creationTimestamp}'" 2>/dev/null)
    local cts; cts=$(date -d "$created" +%s 2>/dev/null || true)
    [ -n "${cts:-}" ] && inst_age_h=$(( ( $(date +%s) - cts ) / 3600 ))
    [ -n "${inst_age_h:-}" ] && metric env.instance_age_hours "$inst_age_h" "namespace creationTimestamp"
  fi

  if [ -n "${newest:-}" ]; then
    local age_h; age_h=$(( ( $(date +%s) - ${newest%.*} ) / 3600 ))
    metric backup.age_hours "$age_h" "$newest_dir"
    if [ "$age_h" -gt 72 ]; then
      finding WARN backup freshness "Последний бэкап старше ${age_h} ч" "$newest_dir/$newest_name" "проверить планировщик бэкапов ELMA365"
    else
      finding OK backup freshness "Последний бэкап ${age_h} ч назад" "$newest_dir/$newest_name" ""
    fi
  else
    # на Standard единственный рабочий признак — объекты в maintenance/
    local minio_age
    minio_age=$(awk -F'\t' '$1=="backup.minio_age_hours"{v=$2} END{print v}' "$METRICS" 2>/dev/null)
    if [ -n "${minio_age:-}" ]; then
      metric backup.age_hours "$minio_age" "minio maintenance/"
      if [ "$minio_age" -gt 72 ]; then
        finding WARN backup freshness "Последний бэкап в MinIO старше ${minio_age} ч" "maintenance/" "проверить планировщик бэкапов ELMA365"
      else
        finding OK backup freshness "Последний бэкап в MinIO ${minio_age} ч назад" "" ""
      fi
    elif [ -n "${inst_age_h:-}" ] && [ "$inst_age_h" -ge 168 ]; then
      finding WARN backup freshness "Бэкапов не найдено, при этом инстанс работает $((inst_age_h/24)) дн" "проверено: $checked + MinIO maintenance/" "настроить и проверить бэкап: без него восстановление невозможно"
    else
      finding SKIP backup freshness "Бэкапов не найдено" "проверено: $checked + MinIO maintenance/" "проверить ELMA365_BACKUP_DIR, cron и S3"
    fi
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

  # --- backend за nginx: /pub/v1 отделяет «отдали HTML» от «приложение живо» ---
  caps http_api 20 "curl -k -s -o /dev/null -w 'code=%{http_code} time=%{time_total}\n' --max-time 10 ${hdr[*]:-} ${scheme}://${ip}:${port}/pub/v1/ 2>&1"
  local acode
  acode=$(sed -n 's/.*code=\([0-9]*\).*/\1/p' "$RAW_DIR/http_api.txt" 2>/dev/null)
  [ -n "${acode:-}" ] && metric http.api_code "$acode" "curl /pub/v1"
  case "${acode:-000}" in
    000) finding FAIL http http_api "API не отвечает по /pub/v1" "$(head -1 "$RAW_DIR/http_api.txt" 2>/dev/null)" "kubectl -n $APP_NS get pods -l app=front; kubectl -n $APP_NS logs deploy/main" ;;
    50[234]) finding FAIL http http_api "API отдаёт $acode: приложение не проксируется" "HTTP $acode на /pub/v1" "kubectl -n $APP_NS get endpoints; kubectl -n ingress-nginx logs" ;;
    20[0-9]|30[0-9]|40[0-9]) finding OK http http_api "API живо ($acode на /pub/v1)" "" "" ;;
    *) finding WARN http http_api "API отвечает нестандартно: $acode на /pub/v1" "HTTP $acode" "kubectl -n $APP_NS logs deploy/front" ;;
  esac

  # --- TLS: на Standard сертификат терминируется вне кластера ---
  if command -v openssl >/dev/null 2>&1 && [ "$scheme" = "https" ]; then
    local tls_host="${host:-${ELMA_HOST:-}}"
    if [ -n "${tls_host:-}" ]; then
      caps http_tls 20 "echo | openssl s_client -servername $tls_host -connect ${ip}:${port} 2>/dev/null | openssl x509 -noout -subject -issuer -enddate 2>&1"
      local tls_end tls_days tls_subj tls_iss
      tls_end=$(sed -n 's/^notAfter=//p' "$RAW_DIR/http_tls.txt" 2>/dev/null | head -1 | tr -s ' ' | sed 's/^ //;s/ $//')
      tls_subj=$(sed -n 's/^subject=//p' "$RAW_DIR/http_tls.txt" 2>/dev/null | head -1)
      tls_iss=$(sed -n 's/^issuer=//p' "$RAW_DIR/http_tls.txt" 2>/dev/null | head -1)
      case "$tls_iss" in
        *[Ff]ake*) tls_subj="$tls_subj|fake" ;;
      esac
      tls_days=""
      if [ -n "${tls_end:-}" ]; then
        tls_days=$(days_until_enddate "$tls_end")
      fi
      if [ -n "${tls_days:-}" ]; then
        metric http.tls_days_left "$tls_days" "openssl s_client"
      fi
      if [ -z "${tls_end:-}" ]; then
        finding SKIP http http_tls "Не удалось прочитать сертификат $tls_host" "$(head -1 "$RAW_DIR/http_tls.txt" 2>/dev/null)" ""
      elif [ -z "${tls_days:-}" ]; then
        finding SKIP http http_tls "Не удалось разобрать срок сертификата $tls_host" "$tls_end" ""
      elif [ "${tls_days:-999}" -lt "$TH_TLS_CRIT_DAYS" ]; then
        finding FAIL http http_tls "Сертификат $tls_host истекает через $tls_days дн" "$tls_end" "обновить сертификат на балансировщике/ingress"
      elif [ "${tls_days:-999}" -lt "$TH_TLS_WARN_DAYS" ]; then
        finding WARN http http_tls "Сертификат $tls_host истекает через $tls_days дн" "$tls_end" "запланировать перевыпуск"
      elif [ "${tls_days:-999}" -gt 3650 ]; then
        finding WARN http http_tls "Сертификат $tls_host действует ещё $tls_days дн — похоже на самоподписанный" "$tls_end" "проверить, что наружу отдаётся нужный сертификат"
      else
        case "$tls_subj" in
          *"|fake")
            finding INFO http http_tls "Прямо из кластера отдаётся самоподписанный сертификат ingress (Ingress Controller Fake Certificate)" "$tls_subj; $tls_end" "это нормально, если TLS терминируется перед кластером; тогда срок проверять на балансировщике/прокси" ;;
          *)
            finding OK http http_tls "Сертификат $tls_host действителен ещё $tls_days дн" "$tls_end" "" ;;
        esac
      fi
    else
      finding SKIP http http_tls "Домен не определён, TLS не проверить" "" "--host-header / ELMA365_HOST"
    fi
  fi
}

podlog_capture() {
  # $1 = namespace, $2 = pod. Сначала --previous (причина падения), но containerd
  # может уже вытеснить журнал прошлого контейнера — тогда берём текущий.
  local ns="$1" name="$2" f="$RAW_DIR/podlog_${1}_${2}.txt"
  kcaps "podlog_${ns}_${name}" 25 "-n $ns logs $name --tail=120 --previous"
  if grep -q 'unable to retrieve container logs' "$f" 2>/dev/null; then
    kcaps "podlog_${ns}_${name}_cur" 25 "-n $ns logs $name --tail=120"
    if [ -s "$RAW_DIR/podlog_${ns}_${name}_cur.txt" ] && \
       ! grep -q 'unable to retrieve container logs' "$RAW_DIR/podlog_${ns}_${name}_cur.txt" 2>/dev/null; then
      cat "$RAW_DIR/podlog_${ns}_${name}_cur.txt" > "$f"
    fi
    rm -f "$RAW_DIR/podlog_${ns}_${name}_cur.txt"
  fi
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
    podlog_capture "$ns" "$name"
  done < <(awk -F'\t' '$1=="pod" && ($5+0) >= 5' "$ENTITIES" 2>/dev/null | sort -t$'\t' -k5,5nr)
  if [ "$n" -eq 0 ]; then
    # поды в CrashLoopBackOff могли не попасть в entities с рестартами
    while IFS=$'\t' read -r ns name; do
      [ -n "${ns:-}" ] || continue
      n=$((n+1))
      [ "$n" -gt 12 ] && break
      podlog_capture "$ns" "$name"
    done < <(awk -F'\t' '$3 ~ /^pod_wait_/ {sub(/^pod_wait_/,"",$3); i=index($3,"."); if (i>0) print substr($3,1,i-1)"\t"substr($3,i+1)}' "$FINDINGS" 2>/dev/null)
  fi
  if [ "$n" -eq 0 ]; then
    local pods_known
    pods_known=$(awk -F'\t' '$1=="pod"' "$ENTITIES" 2>/dev/null | grep -c . || true)
    if [ "${pods_known:-0}" -eq 0 ]; then
      finding SKIP logs podlogs \
        "Список подов не собран: раздел K8s не запускался (--only) или кластер недоступен" \
        "entities.tsv пуст" \
        "запустить без --only или вместе с k8s-workloads"
      return 0
    fi
    finding OK logs podlogs "Подозрительных подов для снятия журналов нет" "" ""
  fi
}

# =============================================================================
# Кросс-правила и гипотезы (bash-режим)
# =============================================================================

cross_rules() {
  # Журналы зависимостей собраны — значит должны быть оценены.
  # Иначе реальная ошибка (диск MinIO ушёл в offline) лежит в raw/ и никуда не идёт.
  local dlogs_n
  if [ -s "$RAW_DIR/dep_pg_logs.txt" ]; then
    dlogs_n=$(grep -cE 'ERROR:|FATAL:|PANIC:' "$RAW_DIR/dep_pg_logs.txt" 2>/dev/null || true)
    if [ "${dlogs_n:-0}" -gt 0 ]; then
      finding WARN deps dep_pg_log_errors "В журнале PostgreSQL $dlogs_n ошибок" \
        "$(grep -E 'ERROR:|FATAL:|PANIC:' "$RAW_DIR/dep_pg_logs.txt" | tail -1 | cut -c1-120)" \
        "смотреть raw/dep_pg_logs.txt"
    else
      finding OK deps dep_pg_log_errors "Ошибок в журнале PostgreSQL нет" "dep_pg_logs" ""
    fi
  fi
  if [ -s "$RAW_DIR/dep_minio_logs.txt" ]; then
    if grep -qiE 'taking drive .* offline|incomplete body|unable to write|drive is faulty' "$RAW_DIR/dep_minio_logs.txt" 2>/dev/null; then
      finding WARN deps dep_minio_log_errors "MinIO сообщает о проблемах с диском" \
        "$(grep -iE 'taking drive .* offline|incomplete body|unable to write' "$RAW_DIR/dep_minio_logs.txt" | tail -1 | cut -c1-140)" \
        "проверить диск и inode: df -h, dmesg; смотреть raw/dep_minio_logs.txt"
    else
      finding OK deps dep_minio_log_errors "Ошибок в журнале MinIO нет" "dep_minio_logs" ""
    fi
  fi
  if [ -s "$RAW_DIR/dep_mongo_logs.txt" ]; then
    if grep -qiE 'corrupt|invariant|PANIC|fatal error|WiredTiger error' "$RAW_DIR/dep_mongo_logs.txt" 2>/dev/null; then
      finding WARN deps dep_mongo_log_errors "MongoDB сообщает о повреждении или панике" \
        "$(grep -iE 'corrupt|invariant|PANIC|fatal error' "$RAW_DIR/dep_mongo_logs.txt" | tail -1 | cut -c1-140)" \
        "смотреть raw/dep_mongo_logs.txt, проверить целостность"
    else
      finding OK deps dep_mongo_log_errors "Ошибок в журнале MongoDB нет" "dep_mongo_logs" ""
    fi
  fi

  # правила, которые видны только по совокупности
  local mem_pct oom pod_oom
  mem_pct=$(mnum host.mem_available_pct)
  oom=$(awk -F'\t' '$2=="k8s-workloads" && $3 ~ /^pod_oom_/ {c++} END{print c+0}' "$FINDINGS" 2>/dev/null)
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
  dep_down=$(awk -F'\t' '$2=="deps" && $1=="FAIL"{c++} END{print c+0}' "$FINDINGS" 2>/dev/null)
  if [ "${http_code:-0}" -ge 500 ] && [ "${dep_down:-0}" -gt 0 ]; then
    finding WARN correlation http_vs_deps "Ошибка HTTP при неисправных зависимостях — причина, скорее всего, в них, а не в ingress" "http=$http_code, FAIL в deps=$dep_down" "начать с зависимостей"
  fi

  # Переносимый сервис падает, потому что ему не передали секреты:
  # лог упирается в локальную БД, а карта secretMappings пуста.
  local applet_wait applet_maps applet_logs
  local ans_re="${APPLETS_NS:-elma365-applets}"
  applet_wait=$(awk -F'\t' -v k="pod_wait_${ans_re}." 'index($3, k)==1 {c++} END{print c+0}' "$FINDINGS" 2>/dev/null)
  applet_maps=$(mnum applets.secret_mappings)
  applet_maps=${applet_maps:-0}
  if [ "${applet_wait:-0}" -gt 0 ]; then
    applet_logs=$(grep -lE 'fail connect to db|dial tcp [^ ]*:(5432|27017|5672|6379).*(connection refused|no such host)' "$RAW_DIR"/podlog_${ans_re}_*.txt 2>/dev/null | awk 'END{print NR+0}')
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

  # Эпизод массовых рестартов совпадает с перезагрузкой хоста?
  # Тогда это не N отказов, а один ребут — и разбирать надо его.
  local ep_min reboot_hit
  ep_min=$(awk -F'|' 'NF>=4 && $3 ~ /^20/ {print substr($3,1,16)}' "$RAW_DIR/k8s_pod_laststate.txt" 2>/dev/null \
    | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')
  if [ -n "${ep_min:-}" ]; then
    local i t ep_ts
    ep_ts=$(date -d "$ep_min" +%s 2>/dev/null || true)
    for i in -5 -4 -3 -2 -1 0 1 2 3 4 5; do
      [ -n "${ep_ts:-}" ] || break
      t=$(date -d "@$(( ep_ts + i * 60 ))" "+%b %e %H:%M" 2>/dev/null || true)
      [ -n "${t:-}" ] || continue
      reboot_hit=$(awk -v pat="$t" 'index($0, pat) {print; exit}' "$RAW_DIR/host_reboots.txt" 2>/dev/null)
      [ -n "${reboot_hit:-}" ] && break
    done
    if [ -n "${reboot_hit:-}" ]; then
      finding INFO correlation correlation_reboot_episode \
        "Массовые рестарты совпадают с перезагрузкой хоста: $ep_min" \
        "$(printf '%s' "$reboot_hit" | cut -c1-160)" \
        "это не отказ сервисов: разбирать причину перезагрузки, а не каждый под"
    fi
  fi
}

# --- сравнение с прошлым прогоном -------------------------------------------
prev_report_dir() {
  local base="${OUTPUT_ROOT:-./elmadiag-reports}" d best=""
  [ -d "$base" ] || return 0
  for d in "$base"/*; do
    [ -d "$d" ] || continue
    [ "$d" = "$REPORT_DIR" ] && continue
    [ -f "$d/findings.tsv" ] || continue
    best="$d"
  done
  printf '%s' "$best"
}

compute_diff() {
  [ "$DIFF" -eq 1 ] || return 0
  local base="${DIFF_BASE:-}"
  [ -n "$base" ] || base="$(prev_report_dir)"
  DIFF_BASE="$base"
  if [ -z "$base" ] || [ ! -f "$base/findings.tsv" ]; then
    finding WARN report diff_base "Сравнение невозможно: прошлых отчётов не найдено" "${base:-нет}" \
      "запустите диагностику повторно — следующий прогон сравнится с этим"
    return 0
  fi
  awk -F'\t' '
    BEGIN { OFS="\t" }
    function rank(l) { return l=="FAIL"?4:(l=="WARN"?3:(l=="SKIP"?2:(l=="OK"?1:0))) }
    NR==FNR { k=$2 "/" $3; base[k]=$1; next }
    { k=$2 "/" $3; cur[k]=$1 }
    END {
      for (k in cur) {
        if (!(k in base)) { print "+", "-", cur[k], k; continue }
        if (base[k] != cur[k]) print (rank(cur[k]) > rank(base[k]) ? "!" : "~"), base[k], cur[k], k
      }
      for (k in base) if (!(k in cur)) print "-", base[k], "-", k
    }' "$base/findings.tsv" "$FINDINGS" 2>/dev/null | sort -k4,4 >"$REPORT_DIR/diff.tsv"

  local n_new n_gone n_worse n_better
  n_new=$(awk -F'\t' '$1=="+"' "$REPORT_DIR/diff.tsv" | awk 'END{print NR+0}')
  n_gone=$(awk -F'\t' '$1=="-"' "$REPORT_DIR/diff.tsv" | awk 'END{print NR+0}')
  n_worse=$(awk -F'\t' '$1=="!"' "$REPORT_DIR/diff.tsv" | awk 'END{print NR+0}')
  n_better=$(awk -F'\t' '$1=="~"' "$REPORT_DIR/diff.tsv" | awk 'END{print NR+0}')
  metric diff.new "$n_new" "сравнение с $(basename "$base")"
  metric diff.gone "$n_gone" "сравнение с $(basename "$base")"
  metric diff.worse "$n_worse" "сравнение с $(basename "$base")"
  metric diff.better "$n_better" "сравнение с $(basename "$base")"

  local msg="новых: $n_new, ушло: $n_gone, стало хуже: $n_worse, лучше: $n_better"
  if [ "$n_worse" -gt 0 ]; then
    finding WARN report diff_summary "С прошлого прогона стало хуже: $msg" "$(basename "$base")" \
      "подробности в diff.tsv"
  elif [ "$n_new" -eq 0 ] && [ "$n_gone" -eq 0 ] && [ "$n_worse" -eq 0 ]; then
    finding OK report diff_summary "Изменений с прошлого прогона нет: $msg" "$(basename "$base")" ""
  else
    finding INFO report diff_summary "Изменения с прошлого прогона: $msg" "$(basename "$base")" ""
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
  ninf=$(count_level INFO)

  {
    echo "# Диагностика ELMA365 — $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo
    echo "- Хост: \`$(mget host.hostname)\`"
    echo "- elmadiag: $VERSION"
    echo "- Kubernetes: $([ "$KUBE_OK" -eq 1 ] && echo "доступен (\`$KUBECTL\`)" || echo "недоступен")"
    echo "- Namespace приложения: \`${APP_NS:-не определён}\`"
    echo "- Версия ELMA: \`${APP_NS:+$(mget elma.helm_chart)}\`"
    if [ "${NO_PYTHON:-0}" -eq 1 ]; then
    echo "- Анализ: bash-правила (анализатор отключён флагом --no-python)"
  elif [ -z "${PYTHON_BIN:-}" ]; then
    echo "- Анализ: bash-правила (python3 не найден)"
  elif [ "${REPORT_MODE:-bash}" = "python" ]; then
    echo "- Анализ: python-корреляции"
  else
    echo "- Анализ: bash-правила (анализатор не запускался или упал)"
  fi
    echo
  if [ "${ninf:-0}" -gt 0 ]; then
    echo "## Информационные отметки"
    echo
    awk -F'\t' '$1=="INFO"{printf "- **%s**: %s%s\n", $2, $4, ($5!=""?" — "$5:"")}' "$FINDINGS"
    echo
  fi

    echo "## Итог"
    echo
    echo "| FAIL | WARN | SKIP | INFO | OK |"
    echo "|------|------|------|------|----|"
    echo "| $nf | $nw | $ns | $ninf | $ni |"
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

    if [ -f "$REPORT_DIR/diff.tsv" ]; then
      echo "## Изменения с прошлого прогона"
      echo
      echo "- База: \`$(basename "${DIFF_BASE:-—}")\`"
      echo
      if [ -s "$REPORT_DIR/diff.tsv" ]; then
        awk -F'\t' '{
          m=$1
          if (m=="+") m="новое"; else if (m=="-") m="больше не проверяется"; else if (m=="!") m="хуже"; else m="лучше"
          printf "- %s: `%s` (%s → %s)\n", m, $4, ($2=="-"?"—":$2), ($3=="-"?"—":$3)
        }' "$REPORT_DIR/diff.tsv"
      else
        echo "Изменений нет."
      fi
      echo
    fi

    if [ -s "$REPORT_DIR/analysis.md" ]; then
    echo
    cat "$REPORT_DIR/analysis.md"
  fi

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
    if [ "${NO_RAW:-0}" -eq 1 ]; then
      echo "- \`raw/\` — удалены по \`--no-raw\`"
    else
      echo "- \`raw/\` — сырые выводы (чувствительные)"
    fi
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
    if ELMADIAG_NO_RAW="${NO_RAW:-0}" "$py" "$py" --report-dir "$dir" 2>&1; then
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
  emit_thresholds
}

# Единый источник порогов: пишем рядом с отчётом, чтобы python-анализатор
# брал те же числа, а не свои копии.
emit_thresholds() {
  {
    printf 'mem_avail_crit\t%s\n'   "$TH_MEM_AVAIL_CRIT"
    printf 'mem_avail_warn\t%s\n'   "$TH_MEM_AVAIL_WARN"
    printf 'disk_warn\t%s\n'        "$TH_DISK_WARN"
    printf 'disk_crit\t%s\n'        "$TH_DISK_CRIT"
    printf 'pg_conn_warn\t%s\n'     "$TH_PG_CONN_WARN"
    printf 'pg_conn_crit\t%s\n'     "$TH_PG_CONN_CRIT"
    printf 'pg_idle_txn_warn\t%s\n' "$TH_PG_IDLE_TXN_WARN"
    printf 'pg_idle_txn_crit\t%s\n' "$TH_PG_IDLE_TXN_CRIT"
    printf 'pg_long_xact_warn\t%s\n' "$TH_PG_LONG_XACT_WARN"
    printf 'valkey_warn\t%s\n'      "$TH_VALKEY_WARN"
    printf 'valkey_crit\t%s\n'      "$TH_VALKEY_CRIT"
    printf 'mongo_conn_warn\t%s\n'  "$TH_MONGO_CONN_WARN"
    printf 'mongo_conn_crit\t%s\n'  "$TH_MONGO_CONN_CRIT"
    printf 'ulimit_min\t%s\n'       "$TH_ULIMIT_MIN"
    printf 'pki_warn_days\t%s\n'    "$TH_PKI_WARN_DAYS"
    printf 'pki_crit_days\t%s\n'    "$TH_PKI_CRIT_DAYS"
    printf 'tls_warn_days\t%s\n'    "$TH_TLS_WARN_DAYS"
    printf 'tls_crit_days\t%s\n'    "$TH_TLS_CRIT_DAYS"
    printf 'backup_hours\t%s\n'     "$TH_BACKUP_HOURS"
    printf 'backup_instance_days\t%s\n' "$TH_BACKUP_INSTANCE_DAYS"
    printf 'pvc_warn\t%s\n'         "$TH_PVC_WARN"
    printf 'pvc_crit\t%s\n'         "$TH_PVC_CRIT"
    printf 'etcd_warn\t%s\n'        "$TH_ETCD_WARN"
    printf 'etcd_crit\t%s\n'        "$TH_ETCD_CRIT"
    printf 'etcd_limit_mb\t%s\n'    "$TH_ETCD_LIMIT_MB"
    printf 'etcd_fsync_warn\t%s\n'  "$TH_ETCD_FSYNC_WARN"
    printf 'restart_fail\t%s\n'     "$TH_RESTART_FAIL"
    printf 'restart_warn\t%s\n'     "$TH_RESTART_WARN"
    printf 'restart_recent_h\t%s\n' "$TH_RESTART_RECENT_H"
    printf 'restart_age_h\t%s\n'    "$TH_RESTART_AGE_H"
    printf 'var_min_gb\t%s\n'       "$TH_VAR_MIN_GB"
    printf 'docker_gb\t%s\n'        "$TH_DOCKER_GB"
    printf 'events_fail\t%s\n'      "$TH_EVENTS_FAIL"
  } >"$REPORT_DIR/thresholds.tsv"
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

resolve_node_container() {
  [ -n "${NODE_CONTAINER:-}" ] && return 0
  if [ -n "$ELMA_CONTAINER" ] && [ "$PRIV_DOCKER" -eq 1 ]; then
    NODE_CONTAINER=$(kout "docker exec $ELMA_CONTAINER docker ps --format '{{.Names}}'" 2>/dev/null | grep -m1 'control-plane' || true)
  fi
  [ -z "${NODE_CONTAINER:-}" ] && [ -d /etc/kubernetes/pki ] && NODE_CONTAINER="host"
  return 0
}

want_section() {
  local id="$1"
  if [ -n "${ONLY:-}" ]; then
    case ",$ONLY," in *",$id,"*) : ;; *) return 1 ;; esac
  fi
  if [ -n "${SKIP_SECTIONS:-}" ]; then
    case ",$SKIP_SECTIONS," in *",$id,"*) return 1 ;; esac
  fi
  return 0
}

load_thresholds() {
  local f="$1" key val var
  [ -f "$f" ] || die "файл порогов не найден: $f"
  while IFS= read -r line; do
    case "$line" in ''|'#'*) continue ;; esac
    key=$(printf '%s' "$line" | sed -n 's/^[[:space:]]*\([a-z_][a-z0-9_]*\)[[:space:]]*[=:][[:space:]]*\([0-9.]*\).*/\1/p')
    val=$(printf '%s' "$line" | sed -n 's/^[[:space:]]*[a-z_][a-z0-9_]*[[:space:]]*[=:][[:space:]]*\([0-9.]*\).*/\1/p')
    [ -n "$key" ] && [ -n "$val" ] || continue
    var="TH_$(printf '%s' "$key" | tr 'a-z' 'A-Z')"
    # только известные пороги: неизвестный ключ игнорируется, а не создаёт переменную
    if eval "[ -n \"\${$var+x}\" ]"; then
      eval "$var=\"\$val\""
    else
      warnmsg "порог '$key' неизвестен и пропущен"
    fi
  done <"$f"
}

explain_checks() {
  local want="${1:-all}"
  local tbl
  tbl=$(cat <<'EXPLAIN'
check_id                     section        что проверяется                                 порог
context_privileges           context        права запуска, доступ к dmesg/journal/docker     uid=0, dmesg, docker
context_app_ns               context        namespace приложения ELMA найден                helm-релиз elma365
context_deps_ns              context        namespace зависимостей найден                   поды в namespace
host_hostname_case           context        hostname пригоден для Kubernetes                [a-z0-9-]
host_disk_root               host           место на корне и в data                         80% / 90%
host_inode                   host           inode на корне                                  80%
host_memory                  host           доступная память                                10% / 15%
oom                          host           OOM в журнале ядра                              любое совпадение
host_ulimit_n                host           лимит открытых файлов у сервиса                 65535
host_journald                host           политика хранения журналов                      SystemMaxUse >= 512M
host_swap                    host           swap при признаках нехватки памяти              swap>0 + OOM/eviction
host_registry_size           host           место под образы registry, свободно на /var    50 ГБ
docker_daemon                docker         docker info отвечает                            rc=0
docker_containers            docker         контейнеры хоста запущены                       elma365 среди running
docker_space                 docker         место docker, dangling-образы                   50 ГБ, 0 dangling
docker_events_inner          docker         остановки контейнеров внутри runtime            >=3 die/kill за 1 час
k8s_readyz                   k8s-core       healthz/readyz                                  ok
k8s_node_pressure            k8s-core       давление на узлах                               любое True
k8s_pki_certs                k8s-core       сроки сертификатов кластера                     30 дн / 7 дн
k8s_kubelet_log              k8s-core       ошибки kubelet                                  любая ошибка
etcd_db_size                 k8s-core       размер БД etcd                                 80% / 90% от 2 ГБ
etcd_latency                 k8s-core       задержка запросов apiserver→etcd                0.1 с
pod_wait_*                   k8s-workloads  под не может запуститься                       CrashLoop/ImagePull/...
pod_oom_*                    k8s-workloads  под убит по памяти                             OOMKilled
pod_restarts_*               k8s-workloads  перезапуски с поправкой на возраст             50 / 5 за 24 ч
k8s_events_by_reason         k8s-workloads  события-отказы по причинам                     5 одного reason
k8s_evicted                  k8s-workloads  вытесненные поды                               любое
k8s_deploy_conditions        k8s-workloads  условия деплойментов                           Available/Progressing=False
k8s_pvc_usage                k8s-workloads  заполнение PVC                                 80% / 90%
applet_secret_mappings       k8s-workloads  secretMappings для сервисов расширений         0 при наличии подов
applet_no_env_*              k8s-workloads  у контейнера нет env/envFrom                    нет ни одной
migration                    elma           состояние миграций /migration/states            failed/error
jwt_certs                    elma           сроки auth-jwt / vahter-jwt                     30 дн / 7 дн
license_status               elma           срок лицензии                                   данных нет -> SKIP
elma_core_services           elma           базовые сервисы платформы на месте              auth main front deploy
elma_versions_consistent     elma           тег образа совпадает с версией чарта            расхождение
pg_version_supported         deps           версия PostgreSQL поддерживается                13+
pg_connections               deps           соединения к PostgreSQL                         80% / 95%
pg_idle_in_txn               deps           сессии idle in transaction                      5 / 30 мин
pg_long_xact                 deps           долгие транзакции                               5 мин
deps_mongo                   deps           MongoDB отвечает                                rc=0
mongo_collections            deps           крупнейшие коллекции (информация)               —
rabbitmq_stuck               deps           очереди без консьюмеров                          depth>0 и consumers=0
rabbitmq_version             deps           версия RabbitMQ для версии чарта                v4 при чарте >= 2026.10
deps_valkey                  deps           Valkey: used/max, evicted                       85% / 95%
minio_maintenance            deps           следы обслуживания/бэкапа в MinIO                72 ч
freshness                    backup         свежесть бэкапа                                 72 ч
backup_locations             backup         какие пути бэкапа существуют                    —
http_root                    http           приложение отвечает по HTTP                     2xx/3xx
http_api                     http           /pub/v1 отвечает                                5xx -> FAIL
http_tls                     http           срок TLS-сертификата                            30 дн / 7 дн
elma_host_resolve            http           ELMA365_HOST резолвится с хоста                 IPv4 в ответе
resolv_search                http           search-домены в resolv.conf                     >1 домена
diff_summary                 system         изменения с прошлого прогона                    стало хуже
EXPLAIN
)
  case "$want" in
    all|"")
      printf '%s\n' "$tbl" ;;
    *)
      printf '%s\n' "$tbl" | sed -n '1p'
      local hit
      hit=$(printf '%s\n' "$tbl" | awk -v w="$want" 'NR>1 && index($1, w)==1')
      if [ -n "$hit" ]; then
        printf '%s\n' "$hit"
      else
        printf 'проверка с таким check_id не найдена: %s\n' "$want"
        return 1
      fi ;;
  esac
}

main() {
  detect_environment
  detect_privileges
  detect_elma_host
  resolve_node_container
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

  if [ -n "$EXPLAIN" ]; then
    explain_checks "$EXPLAIN"
    exit 0
  fi

  if [ -n "$THRESHOLDS_FILE" ]; then
    load_thresholds "$THRESHOLDS_FILE"
  fi

  prepare_report_dir
  print_banner

  [ "${KUBE_OK:-0}" -eq 1 ] || INCOMPLETE=1
  detect_namespaces

  if [ -n "$ONLY$SKIP_SECTIONS" ]; then
    finding INFO system collection_scope "Сбор ограничен ключами --only/--skip: раздел может быть неполным" \
      "only=${ONLY:-нет} skip=${SKIP_SECTIONS:-нет}" "полный набор — запуск без --only/--skip"
  fi

  want_section context      && s_context
  want_section host         && s_host
  want_section docker       && s_docker
  want_section k8s-core     && s_k8s_core
  want_section k8s-workloads && s_k8s_workloads
  want_section applets      && s_applets
  want_section elma         && s_elma
  want_section deps         && s_deps
  want_section backup       && s_backup_update
  want_section http         && s_http
  want_section logs         && s_logs

  cross_rules
  # Команды, которые не отработали: это должно быть видно в отчёте,
  # а не тонуть в raw/ — иначе «всё в норме» врёт про качество сбора.
  if [ -s "$CMDLOG" ]; then
    local cf_n cf_list
    cf_n=$(awk -F'\t' '$2 != 0 && $2 != ""' "$CMDLOG" | awk 'END{print NR+0}')
    if [ "${cf_n:-0}" -gt 0 ]; then
      cf_list=$(awk -F'\t' '$2 != 0 && $2 != "" {printf "%s(rc=%s) ", $1, $2}' "$CMDLOG" | cut -c1-200)
      finding INFO system commands_failed \
        "Команд с ошибкой: $cf_n из $(awk 'END{print NR+0}' "$CMDLOG")" \
        "$cf_list" \
        "разбор — commands.tsv и raw/; часть отказов ожидаема: нет файла, distroless-образ, нет утилиты"
    fi
  fi

  compute_diff
  build_hypotheses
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
      if [ "${NO_PYTHON:-0}" -eq 1 ]; then
      log "${C_D}анализ: bash-правила (анализатор отключён --no-python)${C_0}"
    elif [ -z "${PYTHON_BIN:-}" ]; then
      log "${C_D}анализ: bash-правила (python3 не найден)${C_0}"
    else
      log "${C_D}анализ: bash-правила (анализатор не запускался или упал)${C_0}"
    fi
      log "${C_D}  для углублённого анализа: установите python3 и повторите --analyze $REPORT_DIR${C_0}"
    elif [ -z "$ANALYZER" ]; then
      log "${C_D}анализ: bash-правила (анализатор не найден)${C_0}"
      log "${C_D}  скачать: $0 --fetch-analyzer --analyze $REPORT_DIR${C_0}"
    fi
  fi

  # Один владелец текста отчёта: если анализатор отработал, отчёт написал он.
  # Отчёт рисует только bash; python поставляет hypotheses.tsv и analysis.md.
  render_report_bash

  if [ "$NO_RAW" -eq 1 ]; then
    local raw_mb rn
    raw_mb=$(du -sm "$RAW_DIR" 2>/dev/null | awk '{print $1}')
    rn=$(ls -1 "$RAW_DIR" 2>/dev/null | awk 'END{print NR+0}')
    finding INFO system no_raw "Сырые данные удалены по --no-raw: $rn файлов, ${raw_mb:-0} МБ" "--no-raw" ""
    rm -rf "$RAW_DIR"
    build_hypotheses
  fi

  # --share: пакет для передачи вендору или заказчику, без сырых данных
  if [ "$SHARE" -eq 1 ]; then
    share_tar="$(dirname "$REPORT_DIR")/$(basename "$REPORT_DIR")-share.tar.gz"
    share_files=""
    for f in report.md findings.tsv metrics.tsv hypotheses.tsv thresholds.tsv diff.tsv; do
      [ -s "$REPORT_DIR/$f" ] && share_files="$share_files $f"
    done
    if [ -n "$share_files" ]; then
      # shellcheck disable=SC2086
      if tar -czf "$share_tar" -C "$REPORT_DIR" $share_files; then
        finding INFO system share \
          "Пакет для передачи готов: $(basename "$share_tar")" \
          "файлы:$share_files; raw/ не входит" \
          "проверить перед отправкой: имена сервисов и хостов остаются в отчёте"
      else
        finding WARN system share "Не удалось собрать пакет для передачи" "$share_tar" "проверить права на каталог отчётов"
      fi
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
  # 3 — только «сбор неполон по вине инструмента», а не «компонента нет».
  if [ "${INCOMPLETE:-0}" -eq 1 ]; then
    printf 'Сбор неполный: кластер недоступен или исчерпан бюджет времени.\n'
    printf 'Проверок не выполнено (SKIP): %s — они перечислены в отчёте.\n' "$nskip"
    exit 3
  fi
  exit 0
}

main "$@"
