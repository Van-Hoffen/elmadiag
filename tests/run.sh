#!/usr/bin/env bash
# Офлайн-проверки elmadiag: синтаксис + анализ на фикстурах.
# Запуск: ./tests/run.sh
set -u
cd "$(dirname "$0")/.." || exit 2

fail=0
note() { printf '%-40s %s\n' "$1" "$2"; }
ok()   { note "$1" "ok"; }
bad()  { note "$1" "FAIL: $2"; fail=$((fail + 1)); }

# 1. синтаксис
bash -n elmadiag.sh && ok "bash -n elmadiag.sh" || bad "bash -n" "синтаксис"
python3 -m py_compile analyze/elmadiag_analyze.py && ok "py_compile" || bad "py_compile" "синтаксис"

# 2. анализ фикстуры: давление памяти + общий эпизод рестартов
tmp=$(mktemp -d "${TMPDIR:-/tmp}/elmadiag-test.XXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT
cp -a tests/fixtures/oom-pressure/. "$tmp/"
rm -f "$tmp/report.md" "$tmp/hypotheses.tsv"

if ./analyze/elmadiag_analyze.py --report-dir "$tmp" >/dev/null 2>&1; then
  ok "анализатор отработал" "на фикстуре"
else
  bad "анализатор" "ненулевой код возврата"
fi

h1=$(sed -n '1p' "$tmp/hypotheses.tsv" | cut -f3)
h2=$(sed -n '2p' "$tmp/hypotheses.tsv" | cut -f3)

case "$h1" in
  *"память"*|*"памяти"*) ok "гипотеза №1" "корневая причина — память" ;;
  *) bad "гипотеза №1" "ожидалась память, получено: $h1" ;;
esac

case "$h2" in
  *"общий эпизод"*) ok "гипотеза №2" "массовые рестарты распознаны" ;;
  *) bad "гипотеза №2" "ожидался общий эпизод, получено: $h2" ;;
esac

# дубликаты: один под — одна гипотеза
dups=$(cut -f3 "$tmp/hypotheses.tsv" | grep -c "rabbitmq" || true)
[ "${dups:-0}" -le 1 ] && ok "дедупликация" "нет повторов по одному поду" \
  || bad "дедупликация" "гипотез про один под: $dups"

# отчёт: файл создан, без незаполненных подстановок
# анализатор больше не рисует отчёт целиком: он отдаёт короткий блок analysis.md,
# а report.md рисует bash (один владелец текста)
if [ -s "$tmp/analysis.md" ]; then
  ok "analysis.md" "создан"
  grep -q '"None"\|=None\|None$' "$tmp/analysis.md" \
    && bad "analysis.md" "в блок попали None" || ok "analysis.md" "без None"
else
  bad "analysis.md" "не создан"
fi
[ -e "$tmp/report.md" ] && bad "report.md" "анализатор снова пишет отчёт" \
  || ok "report.md" "пишет только bash"

# 3. переносимый сервис без секретов: одна конкретная гипотеза вместо
#    «под не запускается» + «нет secretMappings»
tmp2=$(mktemp -d "${TMPDIR:-/tmp}/elmadiag-applet.XXXXXX") || exit 2
trap 'rm -rf "$tmp" "$tmp2"' EXIT
cp -a tests/fixtures/applet-secrets/. "$tmp2/"
rm -f "$tmp2/report.md" "$tmp2/hypotheses.tsv"

if ./analyze/elmadiag_analyze.py --report-dir "$tmp2" >/dev/null 2>&1; then
  n=$(awk 'END{print NR+0}' "$tmp2/hypotheses.tsv")
  t=$(sed -n '1p' "$tmp2/hypotheses.tsv" | cut -f3)
  [ "${n:-0}" -eq 1 ] && ok "секреты applet: без дублей" "одна гипотеза" \
    || bad "секреты applet" "ожидалась 1 гипотеза, получено $n"
  case "$t" in
    *"секрет"*) ok "секреты applet: причина" "названа нехватка secretMappings" ;;
    *) bad "секреты applet" "получено: $t" ;;
  esac
else
  bad "секреты applet" "анализатор упал на фикстуре"
fi

# 4. пустой отчёт не должен падать
mkdir -p "$tmp/empty"
printf 'OK\thost\tdisk_root\tВсё в норме\t\t\n' >"$tmp/empty/findings.tsv"
if ./analyze/elmadiag_analyze.py --report-dir "$tmp/empty" >/dev/null 2>&1; then
  ok "пустой отчёт" "не падает"
else
  bad "пустой отчёт" "падение на минимальных данных"
fi

# 5. маскирование секретов: единственный барьер между отчётом и утечкой
rfn="$tmp/redact.sh"
sed -n '/^redact_stream()/,/^}/p' elmadiag.sh >"$rfn"
if [ -s "$rfn" ]; then
  # shellcheck disable=SC1090
  . "$rfn"

  check_redact() { # описание вход запрещённое_подстрока
    local desc="$1" input="$2" secret="$3" out
    out=$(printf '%s\n' "$input" | redact_stream)
    if printf '%s' "$out" | grep -qF "$secret"; then
      bad "маскирование: $desc" "утекло: $secret"
    else
      ok "маскирование: $desc" "скрыто"
    fi
  }

  check_redact "пароль в URL" "postgres://elma:S3cr3tPw@db:5432/elma" "S3cr3tPw"
  check_redact "APP_PASSWORD=" "APP_PASSWORD=hunter2" "hunter2"
  check_redact "password: \"...\"" 'password: "abc123"' "abc123"
  check_redact "Bearer-токен" "Authorization: Bearer eyJhbGciOi.xyz" "eyJhbGciOi.xyz"
  check_redact "приватный ключ" "-----BEGIN RSA PRIVATE KEY----- MIIEow" "MIIEow"
  check_redact "e-mail" "admin@example.com" "admin@"

  out=$(printf '%s\n' "Обычный текст: соединений 788 из 2000" | redact_stream)
  case "$out" in
    *"788 из 2000"*) ok "маскирование: полезное" "не тронуто" ;;
    *) bad "маскирование" "испорчен обычный текст: $out" ;;
  esac
else
  bad "маскирование" "функция redact_stream не найдена"
fi

# 6. волны 2–3: правила, которые раньше проверялись только руками
make_case() { # dir level section check message [metrics...]
  local d="$1"; shift
  mkdir -p "$d/raw"
  printf '%s\t%s\t%s\t%s\t\t\n' "$1" "$2" "$3" "$4" >"$d/findings.tsv"
  : >"$d/metrics.tsv"
  shift 4
  local kv
  for kv in "$@"; do printf '%s\t%s\tтест\n' "${kv%%:*}" "${kv##*:}" >>"$d/metrics.tsv"; done
  : >"$d/entities.tsv"
}

expect_top() { # описание dir подстрока
  local desc="$1" d="$2" want="$3" t n
  if ! ./analyze/elmadiag_analyze.py --report-dir "$d" >/dev/null 2>&1; then
    bad "$desc" "анализатор упал"; return
  fi
  t=$(sed -n '1p' "$d/hypotheses.tsv" | cut -f3)
  n=$(awk 'END{print NR+0}' "$d/hypotheses.tsv")
  if [ "${n:-0}" -eq 0 ]; then bad "$desc" "ни одной гипотезы"; return; fi
  case "$t" in
    *"$want"*) ok "$desc" "в топе: $t" ;;
    *) bad "$desc" "ожидалось «$want», получено: $t" ;;
  esac
}

tmp3=$(mktemp -d "${TMPDIR:-/tmp}/elmadiag-w23.XXXXXX") || exit 2
trap 'rm -rf "$tmp" "$tmp2" "$tmp3"' EXIT

make_case "$tmp3/etcd" FAIL deps etcd_db_size "База etcd 1900 МБ (93% лимита)" k8s.etcd_db_pct:93
expect_top "etcd: переполнение" "$tmp3/etcd" "etcd"

make_case "$tmp3/tls" FAIL http http_tls "Сертификат истекает через 3 дн" http.tls_days_left:3
expect_top "TLS: истекает" "$tmp3/tls" "TLS"

make_case "$tmp3/jwt" FAIL elma jwt_certs "JWT-сертификаты истекают" k8s.jwt_days_left:5
expect_top "JWT: истекает" "$tmp3/jwt" "JWT"

make_case "$tmp3/pvc" FAIL k8s-workloads k8s_pvc_usage "Том data-postgres-0 заполнен на 96%"
expect_top "PVC: том заполнен" "$tmp3/pvc" "Том"

# события-отказы без точного диагноза по поду — не должны молчать
make_case "$tmp3/ev" WARN k8s-workloads k8s_events_by_reason "Есть события-отказы: BackOff×7" \
  k8s.events_failure:7
if ./analyze/elmadiag_analyze.py --report-dir "$tmp3/ev" >/dev/null 2>&1 \
   && [ -s "$tmp3/ev/hypotheses.tsv" ]; then
  ok "события по reason" "гипотеза построена"
else
  bad "события по reason" "гипотеза не построена"
fi

# diff-строки не должны попадать в причины
make_case "$tmp3/diffonly" WARN system diff_summary "С прошлого прогона стало хуже: 2"
printf 'OK\tsystem\tdiff_base\tсравнение с прошлым отчётом\t\t\n' >>"$tmp3/diffonly/findings.tsv"
./analyze/elmadiag_analyze.py --report-dir "$tmp3/diffonly" >/dev/null 2>&1
if grep -q 'С прошлого прогона' "$tmp3/diffonly/hypotheses.tsv" 2>/dev/null; then
  bad "diff не в гипотезах" "служебная строка попала в причины"
else
  ok "diff не в гипотезах" "служебная строка отфильтрована"
fi

# 7. bash-сторона: агрегаты и подсчёт строк
tmp4=$(mktemp -d "${TMPDIR:-/tmp}/elmadiag-fn.XXXXXX") || exit 2
trap 'rm -rf "$tmp" "$tmp2" "$tmp3" "$tmp4"' EXIT
fns="$tmp4/fns.sh"
{
  sed -n '/^tsv_clean()/,/^}/p' elmadiag.sh
  sed -n '/^finding()/,/^}/p' elmadiag.sh
  sed -n '/^nlines()/,/^}/p' elmadiag.sh
  sed -n '/^worst_level()/,/^}/p' elmadiag.sh
  sed -n '/^svc_verdict()/,/^}/p' elmadiag.sh
} >"$fns"
if [ -s "$fns" ]; then
  # shellcheck disable=SC1090
  . "$fns"
  FINDINGS="$tmp4/f.tsv"; : >"$FINDINGS"

  [ "$(nlines '')" = "0" ] && ok "nlines: пусто" "0 строк" || bad "nlines" "пусто дало не 0"

  printf 'FAIL\tk8s-core\tnodes\tплохо\t\t\n' >>"$FINDINGS"
  printf 'OK\tk8s-core\tpki\tхорошо\t\t\n' >>"$FINDINGS"
  [ "$(worst_level k8s-core)" = "FAIL" ] && ok "worst_level" "худший уровень найден" \
    || bad "worst_level" "получено $(worst_level k8s-core)"

  printf 'SKIP\tk8s-core\tpvc\tне сняли\t\t\n' >>"$FINDINGS"
  [ "$(worst_level k8s-core '' SKIP)" = "FAIL" ] && ok "worst_level: игнор SKIP" "SKIP не мешает" \
    || bad "worst_level" "игнор SKIP не работает"

  : >"$FINDINGS"
  svc_verdict deps deps_mongo mongo_ "MongoDB жив: 0/0" "" >/dev/null
  grep -q '^INFO' "$FINDINGS" && ok "svc_verdict без данных" "INFO, а не OK с числами" \
    || bad "svc_verdict" "выдал $(cut -f1 "$FINDINGS")"
else
  bad "bash-функции" "не удалось извлечь функции для теста"
fi

printf '\n'
if [ "$fail" -eq 0 ]; then
  echo "Все проверки пройдены."
  exit 0
fi
echo "Провалено проверок: $fail"
exit 1
