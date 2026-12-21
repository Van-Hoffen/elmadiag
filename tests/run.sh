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
if [ -s "$tmp/report.md" ]; then
  ok "report.md" "создан"
  grep -q '"None"\|=None\|None$' "$tmp/report.md" \
    && bad "report.md" "в отчёт попали None" || ok "report.md" "без None"
else
  bad "report.md" "не создан"
fi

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

printf '\n'
if [ "$fail" -eq 0 ]; then
  echo "Все проверки пройдены."
  exit 0
fi
echo "Провалено проверок: $fail"
exit 1
