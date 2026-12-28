#!/bin/bash
# setup.sh: защита входа по SSH (Ubuntu 22.04 / 24.04)
#
# Запуск:  bash setup.sh
#
# Первый вопрос — какая защита нужна:
#   1. Вход с постоянных IP по паролю. С остальных адресов войти нельзя совсем.
#   2. Вход по SSH-ключу. С любого адреса, пароли выключены.
# В обоих случаях: порт SSH (по желанию), fail2ban, автооткат.
#
# Страховка: через 5 минут все изменения откатятся сами,
# пока вы не выполните команду ssh-confirm.
set -e
[ "$(id -u)" -eq 0 ] || { echo "Запустите под root"; exit 1; }

TTY_DEV="${TTY_DEV:-/dev/tty}"
( : <"$TTY_DEV" ) 2>/dev/null || { echo "Скрипт задаёт вопросы: запустите его в обычном окне терминала."; exit 1; }
ROLLBACK_MIN="${ROLLBACK_MIN:-5}"
[[ $ROLLBACK_MIN =~ ^[0-9]+$ ]] && [ "$ROLLBACK_MIN" -ge 1 ] || ROLLBACK_MIN=5

AK=/root/.ssh/authorized_keys
CONF_DIR=/etc/harden
SSH_CONF=$CONF_DIR/ssh.conf      # выбранный вариант защиты; читает harden.sh
TRUSTED=$CONF_DIR/trusted        # IP панели и входных серверов; записывает harden.sh
F2B_LOCAL=/etc/fail2ban/jail.d/hardening.local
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

# ---------- ввод ----------
abort_input() { echo; echo "Ввод прерван, ничего не изменено."; exit 1; }

read_line() {  # read_line ПЕРЕМЕННАЯ
  local __v
  read -r -p "  > " __v <"$TTY_DEV" || abort_input
  __v=${__v//$'\r'/}
  __v="${__v#"${__v%%[![:space:]]*}"}"
  __v="${__v%"${__v##*[![:space:]]}"}"
  printf -v "$1" '%s' "$__v"
}

read_secret() {  # как read_line, но символы не показываются и пробелы не обрезаются
  local __s
  IFS= read -r -s -p "  > " __s <"$TTY_DEV" || abort_input
  echo
  printf -v "$1" '%s' "${__s%$'\r'}"
}

drain_tty() {  # после неверного ввода убираем остаток вставленного многострочного текста
  while read -r -t 0.3 _ <"$TTY_DEV"; do :; done
}

# ---------- проверки ----------
valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && [ "$((10#$1))" -ge 1 ] && [ "$((10#$1))" -le 65535 ]; }

tcp_listening() {  # что-то уже слушает этот TCP-порт?
  ss -H -tln 2>/dev/null | awk -v p="$1" '{n=split($4,a,":"); if (a[n]==p) f=1} END{exit !f}'
}

in_list() { local x; for x in $2; do [ "$x" = "$1" ] && return 0; done; return 1; }

ALLOW_PRIVATE=0
parse_ips() {  # parse_ips "строка" -> адреса через пробел; при ошибке объясняет и возвращает 1
  python3 -I - "$1" "$ALLOW_PRIVATE" <<'PY'
import ipaddress, re, sys
LOCAL = [ipaddress.ip_network(n) for n in
         ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16',
          '::1/128', 'fe80::/10', 'fc00::/7')]
allow_private = sys.argv[2] == '1'
out = []
for s in re.split(r'[\s,;]+', sys.argv[1].strip()):
    if not s:
        continue
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        sys.exit(f'  Ошибка: «{s}» — это не IP-адрес.')
    if net.prefixlen < (8 if net.version == 4 else 32):
        sys.exit(f'  Ошибка: {s} — слишком широкая подсеть, так вход открылся бы почти всему интернету.')
    if not allow_private and any(net.version == n.version and net.subnet_of(n) for n in LOCAL):
        sys.exit(f'  Ошибка: {s} — это внутренний (домашний) адрес, сервер его не увидит.\n'
                 '          Нужен внешний IP, его покажет сайт 2ip.ru')
    item = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
    if item not in out:
        out.append(item)
print(' '.join(out))
PY
}

KEY_TYPE=""; KEY_BLOB=""; KEY_FP=""
valid_key() {  # печатает причину отказа и возвращает 1, если строка не подходит
  local k=$1 tmp rest
  local re='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+=*( .*)?$'
  if [[ $k == *"PRIVATE KEY"* || $k == -----BEGIN* ]]; then
    echo "  Ошибка: это ПРИВАТНЫЙ ключ. Его нельзя вставлять на сервер и кому-либо показывать."
    echo "          Нужен ПУБЛИЧНЫЙ: одна строка из файла с окончанием .pub"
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
    if ! KEY_FP=$(ssh-keygen -l -f "$tmp" 2>/dev/null); then
      rm -f "$tmp"
      echo "  Ошибка: ключ повреждён. Скопируйте строку целиком, без переносов."
      return 1
    fi
    rm -f "$tmp"
    KEY_FP=$(awk '{print $2}' <<<"$KEY_FP")
  fi
  return 0
}

key_present() {  # такой ключ уже есть в authorized_keys?
  [ -f "$AK" ] || return 1
  awk -v t="$KEY_TYPE" -v b="$KEY_BLOB" '{for(i=1;i<NF;i++) if($i==t && $(i+1)==b) f=1} END{exit !f}' "$AK"
}

ufw_active() { command -v ufw >/dev/null 2>&1 && LANG=C ufw status 2>/dev/null | grep -q "Status: active"; }

# ---------- текущее состояние ----------
command -v python3 >/dev/null 2>&1 || { echo "Не найден python3. Установите: apt-get install -y python3"; exit 1; }
mkdir -p /run/sshd
CUR_PORTS=$(sshd -T 2>/dev/null | awk '/^port /{print $2}' | sort -n | tr '\n' ' ')
CUR_PORTS=${CUR_PORTS% }
[ -n "$CUR_PORTS" ] || { echo "Не удалось прочитать настройки SSH (sshd -T). Исправьте конфиг SSH и запустите снова."; exit 1; }

PW_STATE=$(passwd -S root 2>/dev/null | awk '{print $2}')   # P = пароль есть и работает

SESSION_IP=$(awk '{print $1}' <<<"${SSH_CONNECTION:-}")
[ -n "$SESSION_IP" ] || SESSION_IP=$(who -m 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p')
if [ -n "$SESSION_IP" ]; then
  ALLOW_PRIVATE=1
  SESSION_IP=$(parse_ips "$SESSION_IP" 2>/dev/null) || SESSION_IP=""
  # внутренние адреса разрешаем только тем, кто сам подключён из внутренней сети
  ALLOW_PRIVATE=0
  if [ -n "$SESSION_IP" ] && ! parse_ips "$SESSION_IP" >/dev/null 2>&1; then ALLOW_PRIVATE=1; fi
fi

# ---------- вопрос 1: какая защита ----------
echo
echo "Вопрос 1: какую защиту входа по SSH включить?"
echo "  1) Вход с постоянных IP по паролю. С остальных адресов войти нельзя."
echo "     Подходит, только если ваш внешний IP не меняется."
echo "  2) Вход по SSH-ключу. С любого адреса, пароли выключены."
MODE=""
while [ -z "$MODE" ]; do
  echo "  Введите 1 или 2"
  read_line ans
  case "$ans" in
    1) MODE=ip ;;
    2) MODE=key ;;
  esac
done

NEW_PASS=""
IPS=""
NEW_KEY=""
KEY_ACTION=none   # none | add | exists

if [ "$MODE" = ip ]; then
  # ---------- вариант 1, вопрос 2: пароль ----------
  while true; do
    echo
    echo "Вопрос 2 из 4: пароль пользователя root"
    echo "  Не меньше 8 символов: латинские буквы, цифры, знаки."
    echo "  При вводе ничего не отображается — так и должно быть."
    if [ "$PW_STATE" = P ]; then
      echo "  Пусто (Enter): оставить нынешний пароль"
    else
      echo "  Пусто (Enter): НЕЛЬЗЯ, сейчас у root нет рабочего пароля"
    fi
    p1=""; p2=""
    read_secret p1
    if [ -z "$p1" ]; then
      [ "$PW_STATE" = P ] && break
      echo "  Придумайте и введите пароль."
      continue
    fi
    bad=$(LC_ALL=C; case "$p1" in *[!\ -~]*) echo 1 ;; *) echo 0 ;; esac)
    if [ "$bad" = 1 ]; then echo "  Ошибка: есть русские буквы или особые символы. Проверьте раскладку клавиатуры."; drain_tty; continue; fi
    if [ "${#p1}" -lt 8 ]; then echo "  Ошибка: слишком короткий, нужно не меньше 8 символов."; continue; fi
    echo "  Повторите пароль:"
    read_secret p2
    if [ "$p1" != "$p2" ]; then echo "  Пароли не совпали, введите заново."; continue; fi
    NEW_PASS=$p1
    break
  done

  # ---------- вариант 1, вопрос 3: IP ----------
  while true; do
    echo
    echo "Вопрос 3 из 4: с каких IP вы будете заходить по SSH?"
    echo "  Войти можно будет ТОЛЬКО с этих адресов."
    echo "  Перечислите все через пробел: дом, работа, сервер с панелью управления."
    echo "  Пример: 203.0.113.10 198.51.100.5   (подсеть тоже можно: 198.51.100.0/24)"
    if [ -n "$SESSION_IP" ]; then
      echo "  Ваш нынешний IP $SESSION_IP добавится сам."
      echo "  Пусто (Enter): только $SESSION_IP"
    else
      echo "  Пусто (Enter): НЕЛЬЗЯ, ваш нынешний IP определить не удалось"
    fi
    read_line ans
    if ! IPS=$(parse_ips "$ans"); then drain_tty; continue; fi
    if [ -n "$SESSION_IP" ] && ! in_list "$SESSION_IP" "$IPS"; then IPS="${IPS:+$IPS }$SESSION_IP"; fi
    [ -n "$IPS" ] && break
    echo "  Нужен хотя бы один адрес."
  done
  QN="4 из 4"
else
  # ---------- вариант 2, вопрос 2: ключ ----------
  AK_COUNT=$(grep -Evc '^[[:space:]]*(#|$)' "$AK" 2>/dev/null || true)
  while true; do
    echo
    echo "Вопрос 2 из 3: ваш публичный SSH-ключ"
    echo "  Одна строка из файла .pub, начинается с ssh-ed25519 (или ssh-rsa, ecdsa-...)."
    echo "  Приватный ключ (файл без .pub) вставлять нельзя."
    echo "  Ключей на сервере сейчас: ${AK_COUNT:-0}"
    echo "  Пусто (Enter): всё отменить, ничего не меняется"
    read_line ans
    if [ -z "$ans" ]; then
      echo
      echo "Ключ не введён — настройка прервана, ничего не изменено."
      exit 1
    fi
    read -r -a _w <<<"$ans"; ans="${_w[*]}"
    if valid_key "$ans"; then NEW_KEY=$ans; break; fi
    drain_tty
  done
  if key_present; then KEY_ACTION=exists; else KEY_ACTION=add; fi
  QN="3 из 3"
fi

# ---------- последний вопрос: порт ----------
NEW_PORT=""
while true; do
  echo
  echo "Вопрос $QN: порт SSH"
  echo "  Сейчас SSH слушает порт: $CUR_PORTS"
  echo "  Число от 1 до 65535, например 2222"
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
NEW_PORTS="${NEW_PORT:-$CUR_PORTS}"
PORT_CHANGED=0
[ "$NEW_PORTS" = "$CUR_PORTS" ] || PORT_CHANGED=1

# ---------- итог ----------
echo
echo "================ ИТОГ: что будет сделано ================"
if [ "$MODE" = ip ]; then
  echo "  Защита:    вход по паролю, только с ваших IP"
  echo "  Вход с:    $IPS"
  echo "             со всех остальных адресов — отказ"
  if [ -n "$NEW_PASS" ]; then echo "  Пароль:    будет изменён"; else echo "  Пароль:    остаётся прежним"; fi
else
  echo "  Защита:    вход только по SSH-ключу, пароли выключены"
  if [ "$KEY_ACTION" = add ]; then
    echo "  Ключ:      будет добавлен: $KEY_TYPE ...${KEY_BLOB: -10} $KEY_FP"
  else
    echo "  Ключ:      такой ключ уже есть на сервере"
  fi
fi
if [ "$PORT_CHANGED" = 1 ]; then
  echo "  Порт SSH:  $CUR_PORTS  ->  $NEW_PORTS"
else
  echo "  Порт SSH:  $CUR_PORTS  (без изменений)"
fi
echo "  fail2ban:  3 неудачных входа за час = бан на сутки (повторно — дольше)"
if [ "$MODE" = ip ]; then echo "             ваши IP из списка не банятся"; fi
echo "  Автооткат: через $ROLLBACK_MIN мин., если не выполнить ssh-confirm"
echo "========================================================="
if [ "$MODE" = ip ] && [ -n "$SESSION_IP" ] && [[ $SESSION_IP == *:* ]]; then
  echo "ВНИМАНИЕ: вы подключены по IPv6, такие адреса часто меняются. Надёжнее указать IPv4."
fi
echo
read -r -p "Применить? [y/N] " go <"$TTY_DEV" || go=""
case "$go" in y|Y|yes|YES|д|Д|да|Да) ;; *) echo "Отменено, ничего не изменено."; exit 0 ;; esac

# ---------- fail2ban: ставим ДО изменений, чтобы сбой установки не мешал откату ----------
export DEBIAN_FRONTEND=noninteractive
F2B_OK=1
if ! command -v fail2ban-client >/dev/null 2>&1 || ! command -v iptables >/dev/null 2>&1 \
   || ! /usr/bin/python3 -I -c 'import systemd.journal' >/dev/null 2>&1; then
  echo "Устанавливаю fail2ban..."
  if ! { apt-get update -qq </dev/null && apt-get install -y -qq fail2ban python3-systemd iptables </dev/null; }; then
    echo "ВНИМАНИЕ: fail2ban установить не удалось, настройка SSH продолжится без него."
    F2B_OK=0
  fi
fi

UFW_ON=0
if ufw_active; then UFW_ON=1; fi

# ---------- резервная копия, скрипты отката и подтверждения ----------
PATHS=(/etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/systemd/system/ssh.service.d
       /etc/systemd/system/ssh.socket.d /etc/fail2ban/jail.local "$F2B_LOCAL" "$SSH_CONF" "$AK")
if [ "$UFW_ON" = 1 ]; then PATHS+=(/etc/ufw/user.rules /etc/ufw/user6.rules); fi
mkdir -p "$BK/files"
chmod 700 "$BK"
for p in "${PATHS[@]}"; do
  if [ -e "$p" ]; then cp -a --parents "$p" "$BK/files/"; fi
done
if [ -n "$NEW_PASS" ]; then
  (umask 077; getent shadow root | cut -d: -f2 >"$BK/shadow.root")
fi

SOCK_ENABLED=0; SOCK_ACTIVE=0
[ "$(systemctl is-enabled ssh.socket 2>/dev/null || true)" = enabled ] && SOCK_ENABLED=1
[ "$(systemctl is-active ssh.socket 2>/dev/null || true)" = active ] && SOCK_ACTIVE=1

{
  echo '#!/bin/bash'
  echo '# Откат настроек SSH, создан setup.sh'
  printf 'BK=%q\n' "$BK"
  printf 'PATHS=(%s)\n' "$(printf '%q ' "${PATHS[@]}")"
  printf 'SOCK_ENABLED=%q\nSOCK_ACTIVE=%q\nUFW_ON=%q\n' "$SOCK_ENABLED" "$SOCK_ACTIVE" "$UFW_ON"
  cat <<'EOF'
[ -d "$BK/files" ] || { echo "Нет резервной копии $BK, откат невозможен"; exit 1; }
echo "Откат настроек SSH из $BK ..."
systemctl stop ssh-rollback.timer 2>/dev/null || true
for p in "${PATHS[@]}"; do
  rm -rf "$p"
  if [ -e "$BK/files$p" ]; then
    mkdir -p "$(dirname "$p")"
    cp -a "$BK/files$p" "$p"
  fi
done
if [ -s "$BK/shadow.root" ]; then
  printf 'root:%s\n' "$(cat "$BK/shadow.root")" | chpasswd -e && echo "Прежний пароль root возвращён."
fi
if [ "$UFW_ON" = 1 ]; then ufw reload >/dev/null 2>&1 || true; fi
systemctl daemon-reload 2>/dev/null || true
if [ "$SOCK_ENABLED" = 1 ]; then systemctl enable ssh.socket 2>/dev/null || true; fi
if [ "$SOCK_ACTIVE" = 1 ]; then systemctl stop ssh 2>/dev/null; systemctl restart ssh.socket 2>/dev/null || true; fi
mkdir -p /run/sshd
if sshd -t; then
  systemctl restart ssh
else
  echo "ВНИМАНИЕ: sshd -t ругается на восстановленный конфиг, SSH не перезапущен."
fi
if systemctl is-active --quiet fail2ban 2>/dev/null; then systemctl restart fail2ban 2>/dev/null || true; fi
echo "Откат выполнен: SSH вернулся к состоянию до запуска setup.sh."
EOF
} >"$RB"
chmod 750 "$RB"

{
  echo '#!/bin/bash'
  printf 'BK=%q\n' "$BK"
  cat <<'EOF'
if systemctl is-active --quiet ssh-rollback.timer; then
  systemctl stop ssh-rollback.timer
  rm -f "$BK/shadow.root"
  echo "Подтверждено: автооткат отключён, новые настройки SSH остаются."
  echo "Копия старых настроек: $BK"
else
  echo "ВНИМАНИЕ: таймер автоотката уже не работает. Скорее всего, он сработал и настройки вернулись."
  echo "Проверьте порт: sshd -T | grep '^port'. Чтобы применить настройки заново, запустите setup.sh."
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

# ---------- 1. пароль или ключ ----------
if [ -n "$NEW_PASS" ]; then
  printf 'root:%s\n' "$NEW_PASS" | chpasswd
  echo "Пароль изменён."
fi
if [ "$KEY_ACTION" = add ]; then
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  touch "$AK" && chmod 600 "$AK"
  if [ -s "$AK" ] && [ -n "$(tail -c1 "$AK")" ]; then echo >>"$AK"; fi
  printf '%s\n' "$NEW_KEY" >>"$AK"
  echo "Ключ добавлен."
fi

# ---------- 2. конфиг SSH ----------
rm -f /etc/ssh/sshd_config.d/*
ALLOW_USERS=""
for ip in $IPS; do ALLOW_USERS="${ALLOW_USERS:+$ALLOW_USERS }*@$ip"; done
{
  for p in $NEW_PORTS; do echo "Port $p"; done
  if [ "$MODE" = ip ]; then
    cat <<EOF
# setup.sh, вариант 1: вход только с перечисленных адресов
# AllowUsers: с остальных адресов никому не войти, даже с верным паролем
AllowUsers $ALLOW_USERS
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM yes
DebianBanner no
Subsystem sftp internal-sftp

Match Address ${IPS// /,}
    PermitRootLogin yes
    PasswordAuthentication yes
EOF
  else
    cat <<'EOF'
# setup.sh, вариант 2: вход только по SSH-ключу
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
UsePAM yes
DebianBanner no
Subsystem sftp internal-sftp
EOF
  fi
} >/etc/ssh/sshd_config
mkdir -p /run/sshd
sshd -t

# проверяем, что правила входа действуют именно так, как задумано
if [ "$MODE" = ip ]; then
  for ip in $IPS; do
    sshd -T -C "user=root,host=client,addr=${ip%/*}" | grep -qx 'passwordauthentication yes' \
      || { echo "ОШИБКА: для $ip вход по паролю не включился"; exit 1; }
  done
  if sshd -T -C "user=root,host=client,addr=192.0.2.1" | grep -qx 'passwordauthentication yes' \
     && ! in_list 192.0.2.1 "$IPS"; then
    echo "ОШИБКА: вход по паролю открыт для посторонних адресов"; exit 1
  fi
fi

# ---------- 3. фаервол (только если он уже включён) и ssh.socket ----------
if [ "$UFW_ON" = 1 ]; then
  # убираем прежние правила для SSH и ставим новые
  while n=$(LANG=C ufw status numbered | sed -n 's/^\[ *\([0-9]*\)\].*# harden-ssh *$/\1/p' | tail -n1); [ -n "$n" ]; do
    ufw --force delete "$n" >/dev/null
  done
  for p in $(printf '%s\n' $CUR_PORTS $NEW_PORTS | sort -u); do
    ufw delete limit "$p/tcp" >/dev/null 2>&1 || true
    ufw delete allow "$p/tcp" >/dev/null 2>&1 || true
    ufw delete allow "$p" >/dev/null 2>&1 || true
  done
  ufw delete allow OpenSSH >/dev/null 2>&1 || true
  ufw delete limit OpenSSH >/dev/null 2>&1 || true
  for p in $NEW_PORTS; do
    if [ "$MODE" = ip ]; then
      for ip in $IPS; do ufw allow proto tcp from "$ip" to any port "$p" comment harden-ssh >/dev/null; done
    else
      ufw allow "$p/tcp" comment harden-ssh >/dev/null
    fi
  done
  echo "Правила фаервола для SSH обновлены."
fi
if [ "$PORT_CHANGED" = 1 ]; then
  systemctl disable --now ssh.socket 2>/dev/null || true
  rm -f /etc/systemd/system/ssh.service.d/00-socket.conf /etc/systemd/system/ssh.socket.d/addresses.conf
  systemctl daemon-reload
fi

# ---------- 4. перезапуск SSH ----------
systemctl enable ssh >/dev/null 2>&1 || true
systemctl restart ssh
for _ in 1 2 3 4 5 6; do
  sleep 1
  ok=1
  for p in $NEW_PORTS; do tcp_listening "$p" || ok=0; done
  [ "$ok" = 1 ] && break
done
[ "$ok" = 1 ] || { echo "ОШИБКА: SSH не слушает порт $NEW_PORTS"; exit 1; }
echo "SSH перезапущен, слушает порт: $NEW_PORTS"

# запоминаем выбор: его читает harden.sh
mkdir -p "$CONF_DIR"
printf '# записано setup.sh, читает harden.sh\nMODE=%s\nIPS="%s"\n' "$MODE" "$IPS" >"$SSH_CONF"

# ---------- 5. fail2ban (сбой здесь не отменяет настройку SSH) ----------
if [ "$F2B_OK" = 1 ]; then
  if [ "$(wc -w <<<"$NEW_PORTS")" -gt 1 ]; then
    F2B_PORT=$(tr ' ' ',' <<<"$NEW_PORTS")
    F2B_ACTION="iptables-multiport[name=SSH, port=\"$F2B_PORT\", protocol=tcp]"
  else
    F2B_PORT=$NEW_PORTS
    F2B_ACTION="iptables[name=SSH, port=$F2B_PORT, protocol=tcp]"
  fi
  mkdir -p /etc/fail2ban/jail.d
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
  # кого не банить: ваши IP (вариант 1), панель и входные серверы из harden.sh
  IGN="127.0.0.1/8 ::1"
  if [ "$MODE" = ip ]; then IGN="$IGN $IPS"; fi
  if [ -f "$TRUSTED" ]; then IGN="$IGN $(tr '\n' ' ' <"$TRUSTED")"; fi
  printf '# кого не банить за неудачные входы (пишут setup.sh и harden.sh)\n[sshd]\nignoreip = %s\n' "$IGN" >"$F2B_LOCAL"
  if systemctl enable fail2ban >/dev/null 2>&1 && systemctl restart fail2ban; then
    for _ in 1 2 3 4 5 6 7 8; do fail2ban-client ping >/dev/null 2>&1 && break; sleep 1; done
    sleep 1
    if fail2ban-client status sshd >/dev/null 2>&1; then echo "fail2ban включён."
    else echo "ВНИМАНИЕ: fail2ban не следит за SSH, проверьте: journalctl -u fail2ban -n 30"; fi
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
if [ "$MODE" = ip ]; then echo "    (должен спросить пароль и пустить)"; else echo "    (должен пустить по ключу, без пароля)"; fi
echo " 2. Если вошли, вернитесь СЮДА и выполните:   ssh-confirm"
echo " 3. Если не получилось, ничего не делайте: через $ROLLBACK_MIN мин. всё вернётся."
echo
if [ "$PORT_CHANGED" = 1 ]; then
  echo " Порт изменился. Если у хостера есть свой фаервол (в личном кабинете),"
  echo " откройте в нём TCP-порт $NEW_PORTS."
fi
if [ "$MODE" = ip ]; then
  echo " Если сервер уже добавлен в панель управления, обновите в ней порт и пароль."
  echo " Если ваш IP сменится: зайдите через консоль хостера и запустите setup.sh ещё раз."
else
  echo " Если сервер уже добавлен в панель управления, укажите в ней новый порт и ключ."
fi
echo
echo " Следующий шаг (фаервол и защита от сканирования): bash harden.sh"
echo " Копия старых настроек: $BK"
