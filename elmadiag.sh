#!/usr/bin/env bash
# elmadiag — диагностика ELMA365 Standard (Kubernetes-in-Docker / KinD).
# Только чтение: скрипт не останавливает, не перезапускает, не удаляет и не
# изменяет ничего в ELMA365, Docker и Kubernetes. Единственные записи —
# каталог отчётов и удаление собственных отчётов старше --retention-days.
#
# Коды завершения: 0 — OK, 1 — есть предупреждения, 2 — есть сбои,
#                  3 — ошибка запуска самого скрипта.

VERSION="1.0.0"
set -u
umask 077
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

# ---------- параметры по умолчанию ----------
CONTAINER=""
CONFIG=""
SINCE="30m"
MAX_SIZE_MB=50
RETENTION_DAYS=30
OUTPUT_DIR=""
ARCHIVE=0
QUIET=0
ASSUME_YES=0
TOTAL_TIMEOUT=900
CMD_TIMEOUT=60
TARGET_IP=""
HOST_HEADER=""
TARGET_PORT=""

usage() {
  cat <<EOF
elmadiag $VERSION — диагностика ELMA365 Standard (Kubernetes в Docker).

Использование: sudo $0 [параметры]

Все параметры необязательны.
  --container NAME      Контейнер ELMA365 (по умолчанию определяется автоматически)
  --config FILE         Конфиг установки (по умолчанию $SCRIPT_DIR/config-elma365.txt)
  --since DUR           Период журналов: 30m, 2h, 1d (по умолчанию $SINCE)
  --max-size-mb N       Лимит объёма собранных журналов, МБ (по умолчанию $MAX_SIZE_MB)
  --retention-days N    Хранить отчёты N дней (по умолчанию $RETENTION_DAYS; 0 — не удалять)
  --output-dir DIR      Каталог отчётов (по умолчанию $SCRIPT_DIR/elmadiag)
  --archive             Дополнительно упаковать результат в .tar.gz
  --quiet               Не выводить отчёт в терминал (для cron)
  --yes                 Не спрашивать подтверждение создания каталога отчётов
  --timeout SEC         Общий лимит времени (по умолчанию $TOTAL_TIMEOUT)
  --cmd-timeout SEC     Лимит времени одной команды (по умолчанию $CMD_TIMEOUT)
  --target-ip IP        IP для прямой HTTP-проверки (по умолчанию из конфига или 127.0.0.1)
  --target-port PORT    Порт HTTP-проверки (по умолчанию из публикации портов контейнера)
  --host-header NAME    Заголовок Host (по умолчанию ELMA365_HOST из конфига)
  -h, --help            Справка
  -V, --version         Версия

Коды завершения: 0 OK, 1 WARN, 2 FAIL, 3 ошибка запуска.
EOF
}

die() { echo "elmadiag: $*" >&2; exit 3; }

while [ $# -gt 0 ]; do
  case "$1" in
    --container)      CONTAINER="${2:-}"; shift 2 ;;
    --config)         CONFIG="${2:-}"; shift 2 ;;
    --since)          SINCE="${2:-}"; shift 2 ;;
    --max-size-mb)    MAX_SIZE_MB="${2:-}"; shift 2 ;;
    --retention-days) RETENTION_DAYS="${2:-}"; shift 2 ;;
    --output-dir)     OUTPUT_DIR="${2:-}"; shift 2 ;;
    --archive)        ARCHIVE=1; shift ;;
    --quiet)          QUIET=1; shift ;;
    --yes|-y)         ASSUME_YES=1; shift ;;
    --timeout)        TOTAL_TIMEOUT="${2:-}"; shift 2 ;;
    --cmd-timeout)    CMD_TIMEOUT="${2:-}"; shift 2 ;;
    --target-ip)      TARGET_IP="${2:-}"; shift 2 ;;
    --target-port)    TARGET_PORT="${2:-}"; shift 2 ;;
    --host-header)    HOST_HEADER="${2:-}"; shift 2 ;;
    -h|--help)        usage; exit 0 ;;
    -V|--version)     echo "elmadiag $VERSION"; exit 0 ;;
    *) die "неизвестный параметр: $1 (см. --help)" ;;
  esac
done

isnum() { [[ "$1" =~ ^[0-9]+$ ]]; }
isnum "$MAX_SIZE_MB"    || die "--max-size-mb должен быть числом"
isnum "$RETENTION_DAYS" || die "--retention-days должен быть числом"
isnum "$TOTAL_TIMEOUT"  || die "--timeout должен быть числом"
isnum "$CMD_TIMEOUT"    || die "--cmd-timeout должен быть числом"
[[ "$SINCE" =~ ^[0-9]+[smhd]$ ]] || die "--since: формат 30m, 2h, 1d"

# Перевод --since в секунды и формат для разных утилит
since_num="${SINCE%?}"; since_unit="${SINCE: -1}"
case "$since_unit" in
  s) SINCE_SEC=$since_num ;; m) SINCE_SEC=$((since_num*60)) ;;
  h) SINCE_SEC=$((since_num*3600)) ;; d) SINCE_SEC=$((since_num*86400)) ;;
esac
SINCE_K8S="${SINCE_SEC}s"

[ "$(id -u)" -eq 0 ] || die "запустите через sudo (нужен доступ к Docker и системным журналам)"
for c in docker timeout awk sed grep find date; do
  command -v "$c" >/dev/null 2>&1 || die "не найдена утилита: $c"
done

# ---------- каталог отчётов ----------
[ -n "$OUTPUT_DIR" ] || OUTPUT_DIR="$SCRIPT_DIR/elmadiag"
MARKER=".elmadiag-reports"
if [ ! -d "$OUTPUT_DIR" ]; then
  if [ "$ASSUME_YES" -eq 1 ]; then
    :
  elif [ -t 0 ]; then
    read -r -p "Каталог отчётов $OUTPUT_DIR не существует. Создать? [y/N] " ans
    [[ "$ans" =~ ^[YyДд] ]] || die "каталог отчётов не создан, работа прервана"
  else
    die "каталог $OUTPUT_DIR не существует; для неинтерактивного запуска (cron) создайте его первым ручным запуском или добавьте --yes"
  fi
  mkdir -p "$OUTPUT_DIR" || die "не удалось создать $OUTPUT_DIR"
fi
touch "$OUTPUT_DIR/$MARKER" 2>/dev/null || die "нет записи в $OUTPUT_DIR"

# Защита от параллельных запусков
exec 9>"$OUTPUT_DIR/.lock"
if command -v flock >/dev/null 2>&1; then
  flock -n 9 || die "уже выполняется другой экземпляр elmadiag"
fi

RUN_ID="$(date '+%Y-%m-%d_%H-%M-%S')"
RUN_DIR="$OUTPUT_DIR/$RUN_ID"
RAW="$RUN_DIR/raw"
mkdir -p "$RAW"/{10-host,20-docker,30-runtime,40-k8s,50-logs/deps,50-logs/pods} || die "не удалось создать $RUN_DIR"
REPORT="$RUN_DIR/report.txt"
FINDINGS="$RUN_DIR/.findings"
: > "$FINDINGS"
START_TS=$(date +%s)
BUDGET=$((MAX_SIZE_MB*1024*1024))
USED=0
TRUNCATED=()

# ---------- вспомогательные функции ----------
# Маскирование секретов в любом сохраняемом тексте
redact() {
  sed -E \
    -e 's#(://)[^/:@[:space:]]+:[^@/[:space:]]+@#\1***:***@#g' \
    -e 's#((PASSWORD|PASS|PASSWD|SECRET|TOKEN|ACCESS_KEY|SECRET_KEY|API_KEY|PRIVATE_KEY)[A-Za-z_]*["]?[[:space:]]*[=:][[:space:]]*["]?)[^"[:space:],}]+#\1******#Ig' \
    -e 's#(Authorization:?[[:space:]]*"?(Bearer|Basic)?[[:space:]]*)[A-Za-z0-9._~+/=-]+#\1******#Ig' \
    -e '/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/-----END [A-Z ]*PRIVATE KEY-----/c\[PRIVATE KEY REDACTED]'
}

time_left() { echo $(( TOTAL_TIMEOUT - ($(date +%s) - START_TS) )); }

# Выполнить команду с таймаутом; stdout+stderr
run() {
  local left; left=$(time_left)
  [ "$left" -gt 5 ] || { echo "[elmadiag] общий лимит времени исчерпан"; return 124; }
  local t=$CMD_TIMEOUT; [ "$left" -lt "$t" ] && t=$left
  timeout --kill-after=5 "$t" "$@" 2>&1
}

# Сохранить вывод команды в raw/<file> с учётом лимита объёма
capture() {
  local file="$1"; shift
  local path="$RAW/$file" remain=$((BUDGET-USED))
  mkdir -p "$(dirname "$path")"
  if [ "$remain" -le 0 ]; then
    TRUNCATED+=("$file (не собран)"); echo "[elmadiag] лимит объёма исчерпан" > "$path"; return
  fi
  { echo "# $*"; echo; run "$@" | redact; } | head -c "$remain" > "$path"
  local sz; sz=$(stat -c %s "$path" 2>/dev/null || echo 0)
  USED=$((USED+sz))
  [ "$sz" -ge "$remain" ] && TRUNCATED+=("$file (обрезан)")
}

# docker exec в контейнер ELMA365
dx() { run docker exec "$CONTAINER" "$@"; }
kc() { run docker exec "$CONTAINER" kubectl --request-timeout=20s "$@"; }

SECTION=""
section() { SECTION="$1"; }
# finding LEVEL "сообщение" ["доказательство"] ["следующий шаг"]
finding() {
  printf '%s\037%s\037%s\037%s\037%s\n' "$1" "$SECTION" "$2" "${3:-}" "${4:-}" | tr -d '\r\t' >> "$FINDINGS"
}
ok()   { finding OK   "$@"; }
warn() { finding WARN "$@"; }
fail() { finding FAIL "$@"; }
skip() { finding SKIP "$@"; }
info() { finding INFO "$@"; }
oneline() { tr '\n' ' ' | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//' | cut -c1-400; }

# ---------- конфиг (читается как текст, не исполняется) ----------
[ -n "$CONFIG" ] || CONFIG="$SCRIPT_DIR/config-elma365.txt"
cfg() {
  [ -r "$CONFIG" ] || return
  grep -E "^[[:space:]]*(ELMA365_|APP_)$1=" "$CONFIG" | tail -1 | cut -d= -f2- | sed -E 's/^["'\'']//; s/["'\'']\s*$//; s/[[:space:]]+#.*$//'
}
CFG_HOST="$(cfg HOST)"; CFG_IP="$(cfg HOSTALIASES_IP)"
CFG_INSTALL_DIR="$(cfg INSTALL_DIR)"; CFG_BACKUP_DIR="$(cfg BACKUP_DIR)"
CFG_EDITION="$(cfg EDITION)"; CFG_PROXY_SSL="$(cfg PROXY_WITH_SSL)"
[ -n "$HOST_HEADER" ] || HOST_HEADER="$CFG_HOST"
[ -n "$TARGET_IP" ]   || TARGET_IP="${CFG_IP:-127.0.0.1}"

# =================================================================
# 0. Контекст
# =================================================================
section "Контекст"
if [ -r "$CONFIG" ]; then
  ok "Конфиг прочитан: $CONFIG" "HOST=$CFG_HOST EDITION=$CFG_EDITION INSTALL_DIR=$CFG_INSTALL_DIR BACKUP_DIR=$CFG_BACKUP_DIR PROXY_WITH_SSL=$CFG_PROXY_SSL"
else
  warn "Конфиг не найден: $CONFIG" "" "Укажите --config; часть проверок использует значения по умолчанию"
fi
{
  echo "elmadiag $VERSION"; date -R; hostname; uname -a
  cat /etc/os-release 2>/dev/null
  echo; echo "Параметры: since=$SINCE max-size-mb=$MAX_SIZE_MB retention-days=$RETENTION_DAYS"
} > "$RAW/00-context.txt"

# =================================================================
# 1. Хост
# =================================================================
section "Хост"
capture 10-host/df.txt df -hT -x tmpfs -x devtmpfs -x overlay -x squashfs
capture 10-host/df-inodes.txt df -iT -x tmpfs -x devtmpfs -x overlay -x squashfs
capture 10-host/free.txt free -m
capture 10-host/uptime.txt uptime
command -v ss >/dev/null && capture 10-host/listen.txt ss -lntup

check_fs() {
  local mode="$1" label="$2"
  df -P $mode -x tmpfs -x devtmpfs -x overlay -x squashfs 2>/dev/null | awk 'NR>1{gsub("%","",$5); print $5, $6}' |
  while read -r pct mnt; do
    isnum "$pct" || continue
    if [ "$pct" -ge 95 ]; then fail "$label $mnt заполнено на $pct%" "df $mode" "Освободите место; при >85% kubelet начинает вытеснять поды (DiskPressure)"
    elif [ "$pct" -ge 85 ]; then warn "$label $mnt заполнено на $pct%" "df $mode" "Запланируйте очистку/расширение"
    fi
  done
}
check_fs "" "Диск"
check_fs "-i" "Inode"
for d in /var/lib/docker "${CFG_INSTALL_DIR:-}" "${CFG_BACKUP_DIR:-}"; do
  [ -n "$d" ] && [ -e "$d" ] && info "Раздел для $d" "$(df -hP "$d" | awk 'NR==2{print $1" "$5" used, свободно "$4}')"
done
ok "Проверка заполнения дисков и inode выполнена" "raw/10-host/df*.txt"

mem_avail=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
mem_total=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
if [ -n "$mem_total" ] && [ "$mem_total" -gt 0 ]; then
  pct=$(( mem_avail*100/mem_total ))
  if [ "$pct" -lt 5 ]; then fail "Доступно памяти ${mem_avail} МБ из ${mem_total} МБ (${pct}%)" "/proc/meminfo"
  elif [ "$pct" -lt 15 ]; then warn "Доступно памяти ${mem_avail} МБ из ${mem_total} МБ (${pct}%)" "/proc/meminfo"
  else ok "Память: доступно ${mem_avail} МБ из ${mem_total} МБ"; fi
fi
ncpu=$(nproc 2>/dev/null || echo 1)
load1=$(awk '{print $1}' /proc/loadavg)
if awk -v l="$load1" -v n="$ncpu" 'BEGIN{exit !(l>n*2)}'; then
  warn "Высокая нагрузка: load1=$load1 при $ncpu CPU" "/proc/loadavg"
else ok "Нагрузка: load1=$load1 при $ncpu CPU"; fi
grep -qw avx /proc/cpuinfo || warn "CPU не сообщает поддержку AVX" "/proc/cpuinfo" "MongoDB 5+ требует AVX"

# Журнал ядра: OOM и ошибки ввода-вывода
if command -v journalctl >/dev/null 2>&1; then
  capture 10-host/kernel.txt journalctl -k --no-pager --since "-${SINCE_SEC}s"
else
  capture 10-host/kernel.txt dmesg -T
fi
KLOG="$RAW/10-host/kernel.txt"
if grep -q "лимит объёма\|Operation not permitted\|No journal files" "$KLOG" 2>/dev/null && [ "$(wc -l < "$KLOG")" -lt 4 ]; then
  skip "Журнал ядра недоступен" "raw/10-host/kernel.txt"
else
  n=$(grep -ciE 'out of memory|oom-kill|killed process' "$KLOG")
  [ "$n" -gt 0 ] && fail "В журнале ядра $n записей OOM за $SINCE" "$(grep -iE 'killed process' "$KLOG" | tail -3 | oneline)" "Процессы убиты из-за нехватки памяти; проверьте лимиты и объём RAM"
  n=$(grep -ciE 'I/O error|EXT4-fs error|XFS .*error|blk_update_request|Buffer I/O error|remount.*read-only' "$KLOG")
  [ "$n" -gt 0 ] && fail "В журнале ядра $n ошибок ввода-вывода/ФС за $SINCE" "$(grep -iE 'I/O error|fs error|read-only' "$KLOG" | tail -3 | oneline)" "Проверьте диск и ФС вручную"
  ok "Журнал ядра за $SINCE просмотрен" "raw/10-host/kernel.txt"
fi

# =================================================================
# 2. Docker на хосте и контейнер ELMA365
# =================================================================
section "Docker"
CONTAINER_OK=0
if ! run docker info >/dev/null; then
  fail "Docker на хосте недоступен" "$(run docker info | tail -2 | oneline)" "systemctl status docker; journalctl -u docker"
  command -v journalctl >/dev/null && capture 20-docker/docker-service.txt journalctl -u docker -u containerd --no-pager --since "-${SINCE_SEC}s"
else
  ok "Docker на хосте доступен" "$(docker version --format 'server {{.Server.Version}}' 2>/dev/null)"
  capture 20-docker/docker-info.txt docker info
  capture 20-docker/docker-ps.txt docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
  command -v journalctl >/dev/null && capture 20-docker/docker-service.txt journalctl -u docker -u containerd --no-pager --since "-${SINCE_SEC}s"

  if [ -z "$CONTAINER" ]; then
    mapfile -t cands < <(docker ps -a --format '{{.Names}} {{.Image}}' | awk '$2 ~ /elma365-docker/ {print $1}')
    if [ "${#cands[@]}" -eq 1 ]; then CONTAINER="${cands[0]}"
    elif [ "${#cands[@]}" -gt 1 ]; then
      fail "Найдено несколько контейнеров ELMA365: ${cands[*]}" "" "Укажите нужный через --container"
    elif docker inspect elma365 >/dev/null 2>&1; then CONTAINER="elma365"
    else fail "Контейнер ELMA365 не найден" "docker ps -a" "Проверьте установку или укажите --container"; fi
  fi

  if [ -n "$CONTAINER" ] && docker inspect "$CONTAINER" >/dev/null 2>&1; then
    # Только безопасные поля, без Env
    fmt='Status={{.State.Status}} Running={{.State.Running}} Restarting={{.State.Restarting}} OOMKilled={{.State.OOMKilled}} ExitCode={{.State.ExitCode}} Error={{.State.Error}} StartedAt={{.State.StartedAt}} FinishedAt={{.State.FinishedAt}} RestartCount={{.RestartCount}} Image={{.Config.Image}} Privileged={{.HostConfig.Privileged}} Memory={{.HostConfig.Memory}} NanoCpus={{.HostConfig.NanoCpus}} RestartPolicy={{.HostConfig.RestartPolicy.Name}}'
    st=$(docker inspect -f "$fmt" "$CONTAINER")
    { echo "$st"; echo; echo "Mounts:"; docker inspect -f '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}} rw={{.RW}}{{"\n"}}{{end}}' "$CONTAINER"
      echo "Ports:"; docker inspect -f '{{range $p,$b := .NetworkSettings.Ports}}{{$p}} -> {{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{"\n"}}{{end}}' "$CONTAINER"; } > "$RAW/20-docker/container-inspect.txt"
    capture 20-docker/container-logs.txt docker logs --since "${SINCE_SEC}s" --tail 5000 "$CONTAINER"
    state=$(docker inspect -f '{{.State.Status}}' "$CONTAINER")
    rc=$(docker inspect -f '{{.RestartCount}}' "$CONTAINER")
    oom=$(docker inspect -f '{{.State.OOMKilled}}' "$CONTAINER")
    started=$(docker inspect -f '{{.State.StartedAt}}' "$CONTAINER")
    if [ "$state" = "running" ]; then
      ok "Контейнер $CONTAINER запущен" "запущен с $started, RestartCount=$rc"
      CONTAINER_OK=1
      st_epoch=$(date -d "$started" +%s 2>/dev/null || echo 0)
      [ $(( $(date +%s) - st_epoch )) -lt 900 ] && warn "Контейнер $CONTAINER запущен менее 15 минут назад" "StartedAt=$started" "Система может ещё стартовать; повторите проверку позже"
    else
      fail "Контейнер $CONTAINER не запущен: $state" "$st" "Изучите raw/20-docker/container-logs.txt"
    fi
    [ "$rc" -gt 0 ] && warn "Контейнер $CONTAINER перезапускался $rc раз" "RestartCount=$rc"
    [ "$oom" = "true" ] && fail "Контейнер $CONTAINER был убит OOM" "OOMKilled=true"
    [ -z "$TARGET_PORT" ] && TARGET_PORT=$(docker inspect -f '{{range $p,$b := .NetworkSettings.Ports}}{{if eq $p "80/tcp"}}{{range $b}}{{.HostPort}} {{end}}{{end}}{{end}}' "$CONTAINER" | awk '{print $1}')
  fi
fi
[ -n "$TARGET_PORT" ] || TARGET_PORT=80

# =================================================================
# 3. Внутренний runtime (Docker/containerd внутри контейнера) и PID-файлы
# =================================================================
section "Внутренний runtime"
K8S_NODE=""
if [ "$CONTAINER_OK" -ne 1 ]; then
  skip "Пропущено: контейнер ELMA365 не запущен"
else
  # Скрипт проверки PID-файлов выполняется внутри контейнера, только чтение
  pidcheck='for f in /var/run/docker.pid /run/docker.pid /run/docker/containerd/containerd.pid /run/containerd/containerd.pid; do
    [ -f "$f" ] || continue
    p=$(tr -dc 0-9 < "$f"); [ -n "$p" ] || { echo "$f|empty||"; continue; }
    if [ ! -d /proc/$p ]; then echo "$f|$p|missing|"; continue; fi
    comm=$(cat /proc/$p/comm 2>/dev/null); tgid=$(awk "/^Tgid:/{print \$2}" /proc/$p/status 2>/dev/null)
    echo "$f|$p|$comm|$tgid"
  done'
  out=$(dx sh -c "$pidcheck")
  echo "$out" > "$RAW/30-runtime/pidfiles.txt"
  while IFS='|' read -r f p comm tgid; do
    [ -n "$f" ] || continue
    case "$f" in *containerd*) exp=containerd ;; *) exp=dockerd ;; esac
    if [ "$p" = "empty" ]; then warn "PID-файл $f пуст" "$f" "Проверьте вручную; файл не изменён"
    elif [ "$comm" = "missing" ]; then fail "PID-файл $f указывает на несуществующий процесс $p" "$f=$p" "Устаревший PID-файл может мешать запуску $exp. Файл НЕ изменён — решение принимается вручную"
    elif [ "$comm" != "$exp" ]; then fail "PID-файл $f указывает на чужой процесс $p ($comm)" "ожидался $exp" "Вероятно устаревший PID-файл после аварийной остановки. Файл НЕ изменён"
    elif [ -n "$tgid" ] && [ "$tgid" != "$p" ]; then warn "PID $p из $f — поток процесса $tgid, а не процесс" "Tgid=$tgid" "Проверьте вручную"
    else ok "PID-файл $f соответствует процессу $exp ($p)"; fi
  done <<< "$out"

  for proc in dockerd containerd; do
    if dx sh -c "pgrep -x $proc >/dev/null 2>&1 || ps -eo comm | grep -qx $proc"; then ok "Процесс $proc внутри контейнера работает"
    else fail "Процесс $proc внутри контейнера не найден" "" "Изучите журналы runtime внутри контейнера (raw/30-runtime)"; fi
  done
  capture 30-runtime/ps.txt docker exec "$CONTAINER" ps -eo pid,ppid,stat,etime,rss,comm,args
  capture 30-runtime/inner-docker-ps.txt docker exec "$CONTAINER" docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
  capture 30-runtime/inner-df.txt docker exec "$CONTAINER" df -hT
  capture 30-runtime/inner-logs-tail.txt docker exec "$CONTAINER" sh -c 'for f in /var/log/docker.log /var/log/dockerd.log /var/log/containerd.log /var/log/elma365*.log; do [ -f "$f" ] && { echo "== $f"; tail -n 500 "$f"; }; done; true'

  if dx docker info >/dev/null 2>&1; then
    ok "Внутренний Docker отвечает"
    K8S_NODE=$(dx docker ps -a --format '{{.Names}}' | grep -E 'control-plane$' | head -1)
    if [ -n "$K8S_NODE" ]; then
      nst=$(dx docker inspect -f '{{.State.Status}} RestartCount={{.RestartCount}} OOMKilled={{.State.OOMKilled}}' "$K8S_NODE")
      case "$nst" in running*) ok "Узел KinD $K8S_NODE запущен" "$nst" ;;
        *) fail "Узел KinD $K8S_NODE не запущен" "$nst" "Изучите raw/30-runtime/kind-node-logs.txt" ;; esac
      capture 30-runtime/kind-node-logs.txt docker exec "$CONTAINER" docker logs --since "${SINCE_SEC}s" --tail 3000 "$K8S_NODE"
    else
      fail "Контейнер узла KinD (*-control-plane) не найден во внутреннем Docker" "raw/30-runtime/inner-docker-ps.txt"
    fi
  else
    fail "Внутренний Docker не отвечает" "$(dx docker info | tail -2 | oneline)" "Сначала восстановите внутренний runtime; проверки Kubernetes пропускаются"
  fi

  # Признаки обслуживания (дамп/восстановление/обновление)
  maint=$(dx sh -c 'ps -eo args | grep -E "elma365-command.sh (dump|restore|update|upgrade|stop|start)" | grep -v grep' )
  [ -n "$maint" ] && warn "Выполняется операция обслуживания ELMA365" "$(echo "$maint" | oneline)" "Недоступность сервисов во время dump/restore/update ожидаема"
fi

# =================================================================
# 4. Kubernetes
# =================================================================
section "Kubernetes"
K8S_OK=0
if [ "$CONTAINER_OK" -ne 1 ]; then
  skip "Пропущено: контейнер ELMA365 не запущен"
else
  r=$(kc get --raw='/readyz')
  if [ "$r" = "ok" ]; then ok "Kubernetes API отвечает (readyz=ok)"; K8S_OK=1
  else
    case "$r" in
      *refused*) fail "Kubernetes API: соединение отклонено" "$(echo "$r" | oneline)" "API-сервер не запущен; смотрите узел KinD и runtime выше" ;;
      *x509*|*certificate*) fail "Kubernetes API: ошибка сертификата" "$(echo "$r" | oneline)" "Возможно истёк срок сертификатов кластера; см. штатную команду обновления сертификатов в документации ELMA365" ;;
      *Unauthorized*|*Forbidden*) fail "Kubernetes API: ошибка авторизации" "$(echo "$r" | oneline)" ;;
      *timeout*|*deadline*|*124*) fail "Kubernetes API: тайм-аут" "$(echo "$r" | oneline)" ;;
      *) fail "Kubernetes API не готов" "$(echo "$r" | oneline)" ;;
    esac
    capture 40-k8s/readyz-verbose.txt docker exec "$CONTAINER" kubectl --request-timeout=20s get --raw='/readyz?verbose'
  fi
  if [ -n "$K8S_NODE" ]; then
    capture 40-k8s/certs-expiration.txt docker exec "$CONTAINER" docker exec "$K8S_NODE" kubeadm certs check-expiration
    cf="$RAW/40-k8s/certs-expiration.txt"
    if grep -q 'RESIDUAL' "$cf"; then
      if grep -E '^[a-z].*(invalid|<invalid>)' "$cf" >/dev/null; then
        fail "Есть просроченные сертификаты Kubernetes" "raw/40-k8s/certs-expiration.txt" "Обновите сертификаты штатной командой ELMA365 (см. README)"
      elif awk '/RESIDUAL/{f=1;next} f&&NF==0{f=0} f&&$0~/[0-9]+d/{for(i=1;i<=NF;i++) if($i~/^[0-9]+d$/){d=$i+0; if(d<30) exit 0}} END{exit 1}' "$cf"; then
        warn "Сертификаты Kubernetes истекают менее чем через 30 дней" "raw/40-k8s/certs-expiration.txt" "Запланируйте обновление сертификатов"
      else ok "Срок сертификатов Kubernetes больше 30 дней"; fi
    else skip "Не удалось проверить сертификаты kubeadm" "raw/40-k8s/certs-expiration.txt"; fi
  fi
fi

if [ "$K8S_OK" -eq 1 ]; then
  capture 40-k8s/nodes.txt docker exec "$CONTAINER" kubectl get nodes -o wide
  capture 40-k8s/pods.txt docker exec "$CONTAINER" kubectl get pods -A -o wide
  capture 40-k8s/all.txt docker exec "$CONTAINER" kubectl get deploy,sts,ds,job,cronjob,svc,ingress,pvc -A -o wide
  capture 40-k8s/events-warning.txt docker exec "$CONTAINER" kubectl get events -A --field-selector type=Warning --sort-by=.lastTimestamp
  capture 40-k8s/describe-nodes.txt docker exec "$CONTAINER" kubectl describe nodes
  capture 40-k8s/helm.txt docker exec "$CONTAINER" helm list -A -a

  # Узлы
  while IFS=$'\t' read -r node conds; do
    [ -n "$node" ] || continue
    echo "$conds" | grep -q 'Ready=True' && ok "Узел $node Ready" || fail "Узел $node не Ready" "$conds"
    for c in MemoryPressure DiskPressure PIDPressure; do
      echo "$conds" | grep -q "$c=True" && fail "Узел $node: $c" "$conds" "Kubernetes вытесняет поды из-за нехватки ресурса"
    done
  done < <(kc get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{range .status.conditions[*]}{.type}={.status},{end}{"\n"}{end}')

  # Поды
  PROBLEM_PODS=()
  podtpl='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.status.phase}{"\t"}{.metadata.ownerReferences[0].kind}{"\t"}{range .status.initContainerStatuses[*]}init/{.name}:{.ready}:{.restartCount}:{.state.waiting.reason}:{.state.terminated.reason}:{.lastState.terminated.reason};{end}{range .status.containerStatuses[*]}{.name}:{.ready}:{.restartCount}:{.state.waiting.reason}:{.state.terminated.reason}:{.lastState.terminated.reason};{end}{"\n"}{end}'
  total=0; bad=0
  while IFS=$'\t' read -r ns pod phase owner cs; do
    [ -n "$pod" ] || continue
    total=$((total+1))
    [ "$phase" = "Succeeded" ] && continue
    kind="под"; [ "$owner" = "Job" ] && kind="задание (Job)"
    problem=""; lvl=WARN
    [ "$phase" = "Failed" ] && { problem="phase=Failed"; [ "$owner" = "Job" ] || lvl=FAIL; }
    [ "$phase" = "Pending" ] && problem="phase=Pending"
    IFS=';' read -ra parts <<< "$cs"
    for p in "${parts[@]}"; do
      [ -n "$p" ] || continue
      IFS=':' read -r cname ready restarts wreason treason lreason <<< "$p"
      if [ -n "$wreason" ] && [ "$wreason" != "ContainerCreating" ] && [ "$wreason" != "PodInitializing" ]; then
        problem="$problem $cname:$wreason"
        case "$wreason" in CrashLoopBackOff|CreateContainerConfigError|CreateContainerError|InvalidImageName) lvl=FAIL ;; esac
        case "$wreason" in ImagePullBackOff|ErrImagePull) [ "$owner" = "Job" ] || lvl=FAIL ;; esac
      elif [ "$ready" = "false" ] && [[ "$cname" != init/* ]] && [ "$phase" = "Running" ]; then
        problem="$problem $cname:NotReady"
      fi
      [ "$lreason" = "OOMKilled" ] && { problem="$problem $cname:OOMKilled(ранее)"; lvl=FAIL; }
      isnum "${restarts:-0}" && [ "${restarts:-0}" -ge 5 ] && problem="$problem $cname:restarts=$restarts"
    done
    if [ -n "$problem" ]; then
      bad=$((bad+1)); PROBLEM_PODS+=("$ns/$pod")
      hint="kubectl -n $ns describe pod $pod; смотрите raw/50-logs"
      [[ "$problem" == *ImagePull* ]] && hint="Образ не скачивается; при закрытом контуре проверьте локальный реестр/загруженные образы. Детали — в событиях пода"
      finding "$lvl" "$(echo "$kind" | sed 's/^./\U&/') $ns/$pod: $problem" "phase=$phase owner=${owner:-none}" "$hint"
    fi
  done < <(kc get pods -A -o jsonpath="$podtpl")
  [ "$bad" -eq 0 ] && ok "Все поды ($total) в норме"
  [ "$bad" -gt 0 ] && info "Проблемных подов: $bad из $total"

  # Причины ImagePull из событий
  pullmsg=$(grep -E 'Failed to pull|ErrImagePull|unauthorized|not found|no such host|i/o timeout|x509' "$RAW/40-k8s/events-warning.txt" | tail -5 | oneline)
  [ -n "$pullmsg" ] && warn "События загрузки образов" "$pullmsg"

  # PVC
  while IFS=$'\t' read -r pvc phase; do
    [ -n "$pvc" ] || continue
    [ "$phase" = "Bound" ] || fail "PVC $pvc в состоянии $phase" "" "kubectl describe pvc"
  done < <(kc get pvc -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{.status.phase}{"\n"}{end}')
  grep -qE 'FailedMount|FailedAttachVolume' "$RAW/40-k8s/events-warning.txt" && fail "Ошибки монтирования томов" "$(grep -E 'FailedMount|FailedAttachVolume' "$RAW/40-k8s/events-warning.txt" | tail -2 | oneline)"

  # Сервисы без готовых endpoints
  empty=$(kc get endpoints -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{.subsets[*].addresses[*].ip}{"\n"}{end}' | awk -F'\t' '$2=="" && $1!~/^kube-system\// {print $1}' | oneline)
  [ -n "$empty" ] && warn "Сервисы без готовых backend-адресов: $empty" "kubectl get endpoints -A" "Трафик к этим сервисам не дойдёт; часть может быть штатно пустой (например, для заданий)"

  # Задания (backup, миграции)
  while IFS=$'\t' read -r job active failed succeeded start; do
    [ -n "$job" ] || continue
    if [ -n "$active" ] && [ "$active" != "0" ]; then info "Выполняется задание $job" "startTime=$start"
    elif [ -n "$failed" ] && [ "$failed" != "0" ] && { [ -z "$succeeded" ] || [ "$succeeded" = "0" ]; }; then
      warn "Задание $job завершилось ошибкой ($failed попыток)" "startTime=$start" "kubectl logs job/${job#*/}"
    fi
  done < <(kc get jobs -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{.status.active}{"\t"}{.status.failed}{"\t"}{.status.succeeded}{"\t"}{.status.startTime}{"\n"}{end}')

  # Зависимости: PostgreSQL, MongoDB, RabbitMQ, MinIO(S3), Valkey/Redis
  section "Зависимости"
  for comp in postgresql mongodb rabbitmq minio valkey redis; do
    line=$(kc get pods -A -l "app.kubernetes.io/name=$comp" -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}={.status.phase}/{range .status.containerStatuses[*]}{.ready}{end} {end}')
    [ -z "$line" ] && continue
    if echo "$line" | grep -qE '=Running/(true)+( |$)' && ! echo "$line" | grep -qE 'false|Pending|Failed'; then ok "$comp готов" "$line"
    else fail "$comp не готов" "$line" "Изучите raw/50-logs и события"; fi
    cns="${line%%/*}"
    capture "50-logs/deps/$comp.txt" docker exec "$CONTAINER" kubectl -n "$cns" logs -l "app.kubernetes.io/name=$comp" --all-containers --since="$SINCE_K8S" --tail=2000 --prefix
  done

  # DNS внутри кластера
  dnsline=$(kc -n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{range .items[*]}{.metadata.name}={.status.phase}/{range .status.containerStatuses[*]}{.ready}{end} {end}')
  if [ -z "$dnsline" ]; then warn "Поды CoreDNS не найдены"
  elif echo "$dnsline" | grep -q false; then fail "CoreDNS не готов" "$dnsline"
  else ok "CoreDNS готов" "$dnsline"; fi
  capture 50-logs/coredns.txt docker exec "$CONTAINER" kubectl -n kube-system logs -l k8s-app=kube-dns --since="$SINCE_K8S" --tail=1000
  grep -qiE 'i/o timeout|SERVFAIL|connection refused|no route' "$RAW/50-logs/coredns.txt" && warn "Ошибки разрешения имён в журналах CoreDNS" "$(grep -iE 'i/o timeout|SERVFAIL|refused' "$RAW/50-logs/coredns.txt" | tail -2 | oneline)" "Проверьте /etc/resolv.conf хоста и вышестоящие DNS"

  # Состояние миграций (только через уже запущенный под deploy, без создания новых подов)
  section "Обслуживание"
  capture 50-logs/deploy.txt docker exec "$CONTAINER" kubectl logs deploy/deploy --since="$SINCE_K8S" --tail=500
  grep -qiE '"level":"(error|fatal)"|migration.*(fail|error)' "$RAW/50-logs/deploy.txt" && warn "Ошибки в журнале deploy (миграции)" "$(grep -iE 'error|fail' "$RAW/50-logs/deploy.txt" | tail -2 | oneline)"
  if [ -n "$CFG_BACKUP_DIR" ] && [ -d "$CFG_BACKUP_DIR" ]; then
    last=$(find "$CFG_BACKUP_DIR" -mindepth 1 -maxdepth 2 -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1)
    if [ -n "$last" ]; then
      age=$(( ( $(date +%s) - ${last%%.*} ) / 86400 ))
      [ "$age" -gt 7 ] && warn "Последняя резервная копия старше $age дней" "${last#* }" "Проверьте расписание резервного копирования" || ok "Последняя резервная копия: $age дн. назад" "${last#* }"
    else warn "Каталог резервных копий пуст" "$CFG_BACKUP_DIR"; fi
  fi

  # Журналы проблемных подов: текущие и предыдущие
  section "Журналы"
  for np in "${PROBLEM_PODS[@]:-}"; do
    [ -n "$np" ] || continue
    ns="${np%%/*}"; pod="${np#*/}"
    capture "50-logs/pods/$ns.$pod.describe.txt" docker exec "$CONTAINER" kubectl -n "$ns" describe pod "$pod"
    capture "50-logs/pods/$ns.$pod.log.txt" docker exec "$CONTAINER" kubectl -n "$ns" logs "$pod" --all-containers --since="$SINCE_K8S" --tail=3000 --prefix
    capture "50-logs/pods/$ns.$pod.previous.txt" docker exec "$CONTAINER" kubectl -n "$ns" logs "$pod" --all-containers --previous --tail=1000 --prefix
  done
  capture 50-logs/elma365-errors.txt docker exec "$CONTAINER" sh -c "kubectl logs -l tier=elma365 --all-containers --prefix --since=$SINCE_K8S --tail=5000 --max-log-requests=50 | grep -E '\"level\":\"(error|fatal)\"|\"(error|fatal)\"' | tail -n 3000"
  nerr=$(grep -c '"fatal"' "$RAW/50-logs/elma365-errors.txt" 2>/dev/null || echo 0)
  [ "$nerr" -gt 0 ] && warn "В журналах сервисов ELMA365 $nerr записей fatal за $SINCE" "raw/50-logs/elma365-errors.txt"
  info "Ошибки сервисов ELMA365 собраны" "raw/50-logs/elma365-errors.txt"
elif [ "$CONTAINER_OK" -eq 1 ]; then
  section "Kubernetes"; skip "Проверки подов, томов, заданий и зависимостей пропущены: API недоступен"
fi

# =================================================================
# 5. Прямой HTTP-доступ к ELMA365 (без обратного прокси)
# =================================================================
section "HTTP"
if command -v curl >/dev/null 2>&1; then
  url="http://$TARGET_IP:$TARGET_PORT/"
  hargs=(); [ -n "$HOST_HEADER" ] && hargs=(-H "Host: $HOST_HEADER")
  res=$(run curl -sk -o /dev/null -m 20 "${hargs[@]}" -w '%{http_code} %{time_total}' "$url")
  code="${res%% *}"; tt="${res##* }"
  if [[ "$code" =~ ^[23] ]]; then ok "ELMA365 отвечает по $url: HTTP $code за ${tt}с" "Host: ${HOST_HEADER:-<нет>}"
    awk -v t="$tt" 'BEGIN{exit !(t>5)}' && warn "Медленный ответ главной страницы: ${tt}с"
  elif [[ "$code" =~ ^[45] ]]; then fail "ELMA365 по $url отвечает HTTP $code" "Host: ${HOST_HEADER:-<нет>}, ${tt}с" "5xx — ошибка сервисов/ingress; 404 — проверьте Host и ELMA365_HOST"
  else fail "Нет HTTP-ответа от $url" "$res" "Проверьте публикацию порта контейнера и ingress"; fi
else
  skip "curl не установлен — HTTP-проверка пропущена"
fi
if [ -n "$CFG_HOST" ]; then
  if command -v getent >/dev/null && ip=$(getent hosts "$CFG_HOST" | awk '{print $1; exit}') && [ -n "$ip" ]; then
    info "Имя $CFG_HOST на хосте разрешается в $ip"
  else warn "Имя $CFG_HOST не разрешается на хосте" "getent hosts" "Сервисам ELMA365 может понадобиться разрешение собственного имени (HOSTALIASES_IP)"; fi
fi

# =================================================================
# Отчёт
# =================================================================
nf=$(grep -c '^FAIL' "$FINDINGS"); nw=$(grep -c '^WARN' "$FINDINGS")
if [ "$nf" -gt 0 ]; then VERDICT="ОБНАРУЖЕНЫ СБОИ ($nf), предупреждений: $nw"; EXIT=2
elif [ "$nw" -gt 0 ]; then VERDICT="ЕСТЬ ПРЕДУПРЕЖДЕНИЯ ($nw)"; EXIT=1
else VERDICT="ПРОБЛЕМ НЕ ОБНАРУЖЕНО"; EXIT=0; fi

{
  echo "ELMA365 — отчёт диагностики (elmadiag $VERSION)"
  echo "Хост: $(hostname)   Время: $(date '+%Y-%m-%d %H:%M:%S %Z')   Контейнер: ${CONTAINER:-не найден}"
  echo "Период журналов: $SINCE   Длительность: $(( $(date +%s)-START_TS ))с"
  echo
  echo "ИТОГ: $VERDICT"
  echo
  cur=""
  while IFS=$'\037' read -r lvl sec msg ev nx; do
    [ "$sec" != "$cur" ] && { echo "== $sec"; cur="$sec"; }
    printf '[%-4s] %s\n' "$lvl" "$msg"
    [ -n "$ev" ] && echo "       Основание: $ev"
    [ -n "$nx" ] && echo "       Дальше: $nx"
  done < "$FINDINGS"
  echo
  if [ "${#TRUNCATED[@]}" -gt 0 ]; then
    echo "Лимит объёма ${MAX_SIZE_MB} МБ: часть данных обрезана/не собрана:"
    printf '  - %s\n' "${TRUNCATED[@]}"; echo
  fi
  echo "Исходные данные: $RAW"
  echo "Изменений в ELMA365/Docker/Kubernetes не выполнялось."
} > "$REPORT"
tr '\037' '\t' < "$FINDINGS" > "$RUN_DIR/findings.tsv"; rm -f "$FINDINGS"

if [ "$ARCHIVE" -eq 1 ] && command -v tar >/dev/null; then
  tar -czf "$OUTPUT_DIR/$RUN_ID.tar.gz" -C "$OUTPUT_DIR" "$RUN_ID" && mv "$OUTPUT_DIR/$RUN_ID.tar.gz" "$RUN_DIR/"
fi

# Удаление старых отчётов: только каталоги вида YYYY-MM-DD_hh-mm-ss внутри
# каталога с маркером elmadiag
if [ "$RETENTION_DAYS" -gt 0 ] && [ -f "$OUTPUT_DIR/$MARKER" ]; then
  find "$OUTPUT_DIR" -mindepth 1 -maxdepth 1 -type d \
    -regextype posix-extended -regex '.*/[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}' \
    -mtime +"$RETENTION_DAYS" ! -path "$RUN_DIR" -exec rm -rf -- {} + 2>/dev/null
fi

[ "$QUIET" -eq 1 ] || cat "$REPORT"
exit "$EXIT"
