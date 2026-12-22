#!/bin/bash
# ssh-setup.sh: порт SSH + ключ + вход только по ключу + fail2ban (Ubuntu/Debian)
#
# Запуск с вопросами:   bash ssh-setup.sh
# Запуск без вопросов:  NONINTERACTIVE=1 SSH_NEW_PORT=61022 SSH_NEW_KEY='ssh-ed25519 AAAA... имя' bash ssh-setup.sh
#
# Два вопроса (в обоих Enter = оставить как есть):
#   1. новый порт SSH
#   2. публичный SSH-ключ
# Если переменная SSH_NEW_PORT / SSH_NEW_KEY уже задана при запуске, скрипт про неё не спрашивает.
#
# Всегда (как в прежнем скрипте): вход только по ключу, пароли выключены, fail2ban.
# Страховка: через ROLLBACK_MIN минут (по умолчанию 5) все изменения откатятся сами,
# пока вы не выполните команду ssh-confirm.
set -e
[ "$(id -u)" -eq 0 ] || { echo "Запустите под root"; exit 1; }

TTY_DEV="${TTY_DEV:-/dev/tty}"
INTERACTIVE=0
if [ "${NONINTERACTIVE:-0}" != 1 ] && ( : <"$TTY_DEV" ) 2>/dev/null; then INTERACTIVE=1; fi

SSH_NEW_PORT="${SSH_NEW_PORT:-}"
SSH_NEW_KEY="${SSH_NEW_KEY:-}"
ROLLBACK_MIN="${ROLLBACK_MIN:-5}"
[[ $ROLLBACK_MIN =~ ^[0-9]+$ ]] && [ "$ROLLBACK_MIN" -ge 1 ] || ROLLBACK_MIN=5

AK=/root/.ssh/authorized_keys
RB=/usr/local/sbin/ssh-rollback.sh
CONFIRM=/usr/local/sbin/ssh-confirm
BK="/root/ssh-backup-$(date +%F-%H%M%S)"
CHANGED=0
DONE=0

# ---------- откат при любой ошибке или Ctrl+C после начала изменений ----------
on_exit() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ] && [ "$CHANGED" = 1 ] && [ "$DONE" != 1 ]; then
    echo
    echo "!!! Что-то пошло не так, возвращаю прежние настройки SSH..."
    "$RB" || echo "Автоматический откат не удался. Копия старых настроек: $BK (вручную: bash $RB)"
  fi
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---------- проверки ввода ----------
valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && [ "$((10#$1))" -ge 1 ] && [ "$((10#$1))" -le 65535 ]; }

tcp_listening() {  # что-то уже слушает этот TCP-порт?
  ss -H -tln 2>/dev/null | awk -v p="$1" '{n=split($4,a,":"); if (a[n]==p) f=1} END{exit !f}'
}

in_list() { local x; for x in $2; do [ "$x" = "$1" ] && return 0; done; return 1; }

KEY_TYPE=""; KEY_BLOB=""; KEY_FP=""
valid_key() {  # печатает причину отказа и возвращает 1, если строка не подходит
  local k=$1 tmp rest
  local re='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+=*( .*)?$'
  if [[ $k == *"PRIVATE KEY"* || $k == -----BEGIN* ]]; then
    echo "  Ошибка: это ПРИВАТНЫЙ ключ. Его нельзя вставлять на сервер и показывать кому-либо."
    echo "          Нужен ПУБЛИЧНЫЙ ключ: одна строка из файла с окончанием .pub, начинается с ssh-ed25519"
    return 1
  fi
  if ! [[ $k =~ $re ]]; then
    echo "  Ошибка: это не похоже на публичный ключ. Нужна одна строка вида:"
    echo "          ssh-ed25519 AAAAC3Nza... комментарий"
    return 1
  fi
  KEY_TYPE=${k%% *}
  rest=${k#* }
  KEY_BLOB=${rest%% *}
  KEY_FP=""
  if command -v ssh-keygen >/dev/null 2>&1; then
    tmp=$(mktemp)
    printf '%s\n' "$k" >"$tmp"
    if KEY_FP=$(ssh-keygen -l -f "$tmp" 2>/dev/null); then
      KEY_FP=$(awk '{print $2}' <<<"$KEY_FP")
    else
      rm -f "$tmp"
      echo "  Ошибка: ключ повреждён (ssh-keygen его не принимает). Скопируйте строку целиком, без переносов."
      return 1
    fi
    rm -f "$tmp"
  fi
  return 0
}

key_present() {  # такой ключ уже есть в authorized_keys? (сравниваем тип и тело ключа)
  [ -f "$AK" ] || return 1
  awk -v t="$KEY_TYPE" -v b="$KEY_BLOB" '{for(i=1;i<NF;i++) if($i==t && $(i+1)==b) f=1} END{exit !f}' "$AK"
}

drain_tty() {  # после неверного ввода убираем остаток вставленного многострочного текста
  while read -r -t 0.3 _ <"$TTY_DEV"; do :; done
}

read_line() {  # read_line ПЕРЕМЕННАЯ  (Ctrl+D = отмена без изменений)
  local __v
  if ! read -r -p "  > " __v <"$TTY_DEV"; then
    echo; echo "Ввод прерван, ничего не изменено."; exit 1
  fi
  __v=${__v//$'\r'/}
  __v="${__v#"${__v%%[![:space:]]*}"}"
  __v="${__v%"${__v##*[![:space:]]}"}"
  printf -v "$1" '%s' "$__v"
}

# ---------- текущее состояние ----------
mkdir -p /run/sshd
CUR_PORTS=$(sshd -T 2>/dev/null | awk '/^port /{print $2}' | sort -n | tr '\n' ' ')
CUR_PORTS=${CUR_PORTS% }
[ -n "$CUR_PORTS" ] || { echo "Не удалось прочитать текущие настройки sshd (sshd -T). Исправьте конфиг SSH и запустите снова."; exit 1; }

AK_COUNT=$(grep -Evc '^[[:space:]]*(#|$)' "$AK" 2>/dev/null || true)
AK_COUNT=${AK_COUNT:-0}

# ---------- проверка значений из окружения ----------
if [ -n "$SSH_NEW_PORT" ]; then
  valid_port "$SSH_NEW_PORT" || { echo "Неверный SSH_NEW_PORT (нужно число от 1 до 65535)"; exit 1; }
  SSH_NEW_PORT=$((10#$SSH_NEW_PORT))
fi
if [ -n "$SSH_NEW_KEY" ]; then
  read -r -a _w <<<"$SSH_NEW_KEY"; SSH_NEW_KEY="${_w[*]}"
  valid_key "$SSH_NEW_KEY" || { echo "Неверный SSH_NEW_KEY"; exit 1; }
fi

# ---------- вопрос 1: порт ----------
NEW_PORT="$SSH_NEW_PORT"
if [ -n "$NEW_PORT" ]; then
  echo "  SSH_NEW_PORT уже задан: $NEW_PORT"
elif [ "$INTERACTIVE" = 1 ]; then
  while true; do
    echo
    echo "Вопрос 1 из 2: порт SSH"
    echo "  Сейчас SSH слушает порт: $CUR_PORTS"
    echo "  Формат: число от 1 до 65535, например 61022"
    echo "  Пусто (Enter): порт не менять"
    read_line ans
    [ -n "$ans" ] || break
    if ! valid_port "$ans"; then echo "  Ошибка: нужно число от 1 до 65535."; continue; fi
    ans=$((10#$ans))
    if tcp_listening "$ans" && ! in_list "$ans" "$CUR_PORTS"; then
      echo "  Ошибка: порт $ans уже занят другой программой. Выберите другой."
      continue
    fi
    NEW_PORT=$ans
    break
  done
fi
if [ -n "$NEW_PORT" ] && tcp_listening "$NEW_PORT" && ! in_list "$NEW_PORT" "$CUR_PORTS"; then
  echo "Ошибка: порт $NEW_PORT уже занят другой программой."; exit 1
fi
if [ -n "$NEW_PORT" ]; then NEW_PORTS="$NEW_PORT"; else NEW_PORTS="$CUR_PORTS"; fi
PORT_CHANGED=0
[ "$NEW_PORTS" = "$CUR_PORTS" ] || PORT_CHANGED=1

# ---------- вопрос 2: ключ ----------
NEW_KEY="$SSH_NEW_KEY"
if [ -n "$NEW_KEY" ]; then
  echo "  SSH_NEW_KEY уже задан"
elif [ "$INTERACTIVE" = 1 ]; then
  while true; do
    echo
    echo "Вопрос 2 из 2: публичный SSH-ключ (добавится в $AK)"
    echo "  Сейчас на сервере ключей: $AK_COUNT"
    echo "  Формат: одна строка, начинается с ssh-ed25519 (или ssh-rsa, ecdsa-sha2-...)"
    echo "          это ПУБЛИЧНЫЙ ключ, файл с окончанием .pub, приватный вставлять нельзя"
    if [ "$AK_COUNT" -eq 0 ]; then
      echo "  Пусто (Enter): НЕЛЬЗЯ. На сервере нет ни одного ключа, а пароли будут выключены, вход пропадёт."
    else
      echo "  Пусто (Enter): ключи не менять"
    fi
    read_line ans
    if [ -z "$ans" ]; then
      if [ "$AK_COUNT" -eq 0 ]; then echo "  Ключ обязателен, вставьте публичный ключ."; continue; fi
      break
    fi
    read -r -a _w <<<"$ans"; ans="${_w[*]}"
    if valid_key "$ans"; then NEW_KEY=$ans; break; fi
    drain_tty
  done
fi
if [ -z "$NEW_KEY" ] && [ "$AK_COUNT" -eq 0 ]; then
  echo "Ошибка: на сервере нет ни одного SSH-ключа, а вход по паролю будет выключен."
  echo "Задайте ключ: SSH_NEW_KEY='ssh-ed25519 AAAA...'"
  exit 1
fi

KEY_ACTION=none   # none | add | exists
if [ -n "$NEW_KEY" ]; then
  valid_key "$NEW_KEY" >/dev/null
  if key_present; then KEY_ACTION=exists; else KEY_ACTION=add; fi
fi

# ---------- итог ----------
echo
echo "================ ИТОГ: что будет сделано ================"
if [ "$PORT_CHANGED" = 1 ]; then
  echo "  Порт SSH:  $CUR_PORTS  ->  $NEW_PORTS"
else
  echo "  Порт SSH:  $CUR_PORTS  (без изменений)"
fi
case "$KEY_ACTION" in
  add)    echo "  Ключ:      будет добавлен: $KEY_TYPE ...${KEY_BLOB: -10} ${KEY_FP}" ;;
  exists) echo "  Ключ:      такой ключ уже есть на сервере, повторно не добавляется" ;;
  none)   echo "  Ключ:      без изменений (ключей на сервере: $AK_COUNT)" ;;
esac
echo "  Всегда:    вход только по ключу (пароли выключаются), root только по ключу"
echo "             fail2ban: 3 неудачи за час = бан на сутки (при повторах дольше)"
echo "  Автооткат: через $ROLLBACK_MIN мин., если не выполнить ssh-confirm"
echo "========================================================="
if [ "$INTERACTIVE" = 1 ]; then
  echo
  read -r -p "Применить? [y/N] " go <"$TTY_DEV" || go=""
  case "$go" in y|Y|yes|YES|д|Д|да|Да) ;; *) echo "Отменено, ничего не изменено."; exit 0 ;; esac
fi

# ---------- fail2ban: ставим ДО изменений, чтобы сбой установки не мешал откату ----------
export DEBIAN_FRONTEND=noninteractive
F2B_OK=1
if ! dpkg -s fail2ban python3-systemd iptables >/dev/null 2>&1; then
  echo "Устанавливаю fail2ban..."
  if ! { apt-get update -qq </dev/null && apt-get install -y -qq fail2ban python3-systemd iptables </dev/null; }; then
    echo "ВНИМАНИЕ: fail2ban установить не удалось, настройка SSH продолжится без него."
    F2B_OK=0
  fi
fi

# ---------- резервная копия, скрипты отката и подтверждения ----------
PATHS=(/etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/systemd/system/ssh.service.d
       /etc/systemd/system/ssh.socket.d /etc/fail2ban/jail.local "$AK")
mkdir -p "$BK/files"
chmod 700 "$BK"
for p in "${PATHS[@]}"; do
  if [ -e "$p" ]; then cp -a --parents "$p" "$BK/files/"; fi
done

SOCK_ENABLED=0; SOCK_ACTIVE=0
[ "$(systemctl is-enabled ssh.socket 2>/dev/null || true)" = enabled ] && SOCK_ENABLED=1
[ "$(systemctl is-active ssh.socket 2>/dev/null || true)" = active ] && SOCK_ACTIVE=1
{
  printf 'SOCK_ENABLED=%q\n' "$SOCK_ENABLED"
  printf 'SOCK_ACTIVE=%q\n' "$SOCK_ACTIVE"
} >"$BK/state.env"

{
  echo '#!/bin/bash'
  echo '# Откат настроек SSH, создан ssh-setup.sh'
  printf 'BK=%q\n' "$BK"
  printf 'PATHS=(%s)\n' "$(printf '%q ' "${PATHS[@]}")"
  cat <<'EOF'
[ -d "$BK/files" ] || { echo "Нет резервной копии $BK, откат невозможен"; exit 1; }
[ -r "$BK/state.env" ] && . "$BK/state.env"
echo "Откат настроек SSH из $BK ..."
systemctl stop ssh-rollback.timer 2>/dev/null || true
for p in "${PATHS[@]}"; do
  rm -rf "$p"
  if [ -e "$BK/files$p" ]; then
    mkdir -p "$(dirname "$p")"
    cp -a "$BK/files$p" "$p"
  fi
done
for port in ${UFW_ADDED:-}; do ufw delete allow "$port/tcp" >/dev/null 2>&1 || true; done
systemctl daemon-reload 2>/dev/null || true
if [ "${SOCK_ENABLED:-0}" = 1 ]; then systemctl enable ssh.socket 2>/dev/null || true; fi
if [ "${SOCK_ACTIVE:-0}" = 1 ]; then systemctl restart ssh.socket 2>/dev/null || true; fi
mkdir -p /run/sshd
if sshd -t; then
  systemctl restart ssh
else
  echo "ВНИМАНИЕ: sshd -t ругается на восстановленный конфиг, SSH не перезапущен."
fi
if systemctl is-active --quiet fail2ban 2>/dev/null; then systemctl restart fail2ban 2>/dev/null || true; fi
echo "Откат выполнен: настройки SSH вернулись к состоянию до запуска ssh-setup.sh."
EOF
} >"$RB"
chmod 750 "$RB"

{
  echo '#!/bin/bash'
  printf 'BK=%q\n' "$BK"
  cat <<'EOF'
if systemctl is-active --quiet ssh-rollback.timer; then
  systemctl stop ssh-rollback.timer
  echo "Подтверждено: автооткат отключён, новые настройки SSH остаются."
  echo "Копия старых настроек: $BK"
else
  echo "ВНИМАНИЕ: таймер автоотката уже не работает. Скорее всего, он сработал и настройки вернулись."
  echo "Проверьте порт: sshd -T | grep '^port'. Чтобы применить настройки заново, запустите ssh-setup.sh."
  exit 1
fi
EOF
} >"$CONFIRM"
chmod 750 "$CONFIRM"

# ---------- включаем автооткат ПЕРЕД изменениями ----------
systemctl stop ssh-rollback.timer 2>/dev/null || true
systemctl reset-failed ssh-rollback.service 2>/dev/null || true
systemd-run --quiet --unit=ssh-rollback --on-active="${ROLLBACK_MIN}m" "$RB"
CHANGED=1

# ---------- 1. ключ ----------
if [ "$KEY_ACTION" = add ]; then
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  touch "$AK" && chmod 600 "$AK"
  if [ -s "$AK" ] && [ -n "$(tail -c1 "$AK")" ]; then echo >>"$AK"; fi
  printf '%s\n' "$NEW_KEY" >>"$AK"
  echo "Ключ добавлен."
fi

# ---------- 2. конфиг SSH ----------
BANNER=$(awk 'tolower($1)=="debianbanner" && (tolower($2)=="yes"||tolower($2)=="no"){v=tolower($2)} END{print v}' /etc/ssh/sshd_config 2>/dev/null || true)
rm -f /etc/ssh/sshd_config.d/*
{
  for p in $NEW_PORTS; do echo "Port $p"; done
  cat <<'EOF'
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
UsePAM yes
Subsystem sftp internal-sftp
EOF
  if [ -n "$BANNER" ]; then echo "DebianBanner $BANNER"; fi
} >/etc/ssh/sshd_config
mkdir -p /run/sshd
sshd -t

# ---------- 3. ufw и ssh.socket (только при смене порта) ----------
UFW_ADDED=""
if [ "$PORT_CHANGED" = 1 ]; then
  if command -v ufw >/dev/null 2>&1 && LANG=C ufw status | grep -q "Status: active"; then
    for p in $NEW_PORTS; do
      if ! LANG=C ufw status | grep -Eq "^$p(/tcp)?[[:space:]]+(ALLOW|LIMIT)"; then
        ufw allow "$p/tcp"
        UFW_ADDED="$UFW_ADDED $p"
        printf 'UFW_ADDED=%q\n' "${UFW_ADDED# }" >>"$BK/state.env"
      fi
    done
  fi
  systemctl disable --now ssh.socket 2>/dev/null || true
  rm -f /etc/systemd/system/ssh.service.d/00-socket.conf /etc/systemd/system/ssh.socket.d/addresses.conf
  systemctl daemon-reload
fi

# ---------- 4. перезапуск SSH ----------
systemctl enable ssh
systemctl restart ssh
sleep 2
for p in $NEW_PORTS; do
  tcp_listening "$p" || { echo "ОШИБКА: SSH не слушает порт $p"; exit 1; }
done
echo "SSH перезапущен, слушает порт: $NEW_PORTS"

# ---------- 5. fail2ban (сбой здесь не отменяет настройку SSH) ----------
if [ "$F2B_OK" = 1 ]; then
  if [ "$(wc -w <<<"$NEW_PORTS")" -gt 1 ]; then
    F2B_PORT=$(tr ' ' ',' <<<"$NEW_PORTS")
    F2B_ACTION="iptables-multiport[name=SSH, port=\"$F2B_PORT\", protocol=tcp]"
  else
    F2B_PORT=$NEW_PORTS
    F2B_ACTION="iptables[name=SSH, port=$F2B_PORT, protocol=tcp]"
  fi
  mkdir -p /etc/fail2ban
  cat >/etc/fail2ban/jail.local <<JAIL
[sshd]
enabled = true
filter = sshd
mode = aggressive
port = $F2B_PORT
action = $F2B_ACTION
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service
findtime = 3600
maxretry = 3
bantime = 86400
bantime.increment = true
bantime.maxtime = 30d
JAIL
  if systemctl enable fail2ban >/dev/null 2>&1 && systemctl restart fail2ban; then
    sleep 3
    fail2ban-client status sshd || echo "ВНИМАНИЕ: jail sshd не запустился, проверьте: journalctl -u fail2ban -n 30"
  else
    echo "ВНИМАНИЕ: fail2ban не запустился, проверьте: journalctl -u fail2ban -n 30"
  fi
fi

# ---------- готово ----------
DONE=1
SERVER_IP=$(awk '{print $3}' <<<"${SSH_CONNECTION:-}")
[ -n "$SERVER_IP" ] || SERVER_IP="IP_СЕРВЕРА"
TEST_PORT=${NEW_PORTS%% *}
echo
echo "============================================================"
echo " Настройки применены, но ЕЩЁ НЕ ПОДТВЕРЖДЕНЫ"
echo "============================================================"
echo " НЕ ЗАКРЫВАЙТЕ это окно!"
echo
echo " 1. Откройте НОВОЕ окно терминала и проверьте вход:"
echo "      ssh -p $TEST_PORT root@$SERVER_IP"
echo " 2. Если вошли, вернитесь СЮДА и выполните:   ssh-confirm"
echo " 3. Если не получилось, ничего не делайте: через $ROLLBACK_MIN мин. всё вернётся как было."
if [ "$PORT_CHANGED" = 1 ]; then
  echo
  echo " Порт изменился. Если у хостера есть внешний фаервол (панель провайдера),"
  echo " откройте в нём TCP-порт $NEW_PORTS, иначе подключиться не получится."
  if [ -n "$UFW_ADDED" ]; then
    echo " После подтверждения старый порт в ufw можно закрыть: ufw delete allow $CUR_PORTS/tcp"
    echo " (если вы пользуетесь harden.sh, просто запустите его ещё раз: он сам подхватит новый порт)"
  fi
fi
echo
echo " Копия старых настроек: $BK"
