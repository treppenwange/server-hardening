#!/bin/bash
# harden.sh: закрытие портов и защита от сканирования (Ubuntu, IPv4 + IPv6, Docker)
#
# Запуск с вопросами:      bash harden.sh
# Запуск без вопросов:     NONINTERACTIVE=1 ENTRY_IPS="1.2.3.4" ADMIN_IPS="5.6.7.8" bash harden.sh
# Если переменная уже задана при запуске, скрипт про неё не спрашивает.
set -e
[ "$(id -u)" -eq 0 ] || { echo "Запустите под root"; exit 1; }

TTY_DEV="${TTY_DEV:-/dev/tty}"
INTERACTIVE=0
if [ "${NONINTERACTIVE:-0}" != 1 ] && ( : <"$TTY_DEV" ) 2>/dev/null; then INTERACTIVE=1; fi

# ===== НАСТРОЙКИ (можно передать через окружение, иначе скрипт спросит) =====
ENTRY_IPS="${ENTRY_IPS:-}"
ADMIN_IPS="${ADMIN_IPS:-}"
SSH_IPS="${SSH_IPS:-}"
OPEN_ALL="${OPEN_ALL:-}"
OPEN_ENTRY="${OPEN_ENTRY:-}"
OPEN_ADMIN="${OPEN_ADMIN:-}"
ROLLBACK_MIN="${ROLLBACK_MIN:-5}"
[[ $ROLLBACK_MIN =~ ^[0-9]+$ ]] || ROLLBACK_MIN=5
# ===========================================================================

# >>> ask
valid_ip1() {  # один адрес или подсеть: IPv4 (октеты до 255, маска до 32) или IPv6 (маска до 128)
  local ip=${1%/*} mask="" o
  if [[ $1 == */* ]]; then mask=${1#*/}; fi
  if [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    for o in "${BASH_REMATCH[@]:1}"; do [ "$o" -le 255 ] || return 1; done
    if [ -n "$mask" ]; then [[ $mask =~ ^[0-9]{1,2}$ ]] && [ "$mask" -le 32 ] || return 1; fi
    return 0
  fi
  if [[ $ip == *:* ]] && [[ $ip =~ ^[0-9a-fA-F:]+$ ]]; then
    if [ -n "$mask" ]; then [[ $mask =~ ^[0-9]{1,3}$ ]] && [ "$mask" -le 128 ] || return 1; fi
    return 0
  fi
  return 1
}
valid_ips() { local ip; for ip in $1; do valid_ip1 "$ip" || return 1; done; return 0; }
valid_ports() { local k; for k in $1; do [[ $k =~ ^[0-9]{1,5}/(tcp|udp)$ ]] || return 1; done; return 0; }

# ask ПЕРЕМЕННАЯ ips|ports "вопрос" "формат" "что будет при пустом ответе"
ask() {
  local var=$1 type=$2 ans ok words
  if [ -n "${!var}" ]; then echo "  $var уже задан: ${!var}"; return 0; fi
  if [ "$INTERACTIVE" != 1 ]; then return 0; fi
  while true; do
    echo
    echo "$3"
    echo "  Формат: $4"
    echo "  Пусто (Enter): $5"
    read -r -p "  > " ans <"$TTY_DEV" || ans=""
    ans=${ans//,/ }; read -r -a words <<<"$ans"; ans="${words[*]}"
    if [ -z "$ans" ]; then return 0; fi
    if [ "$ans" = auto ] && [ "$var" = ENTRY_IPS ] && [ -n "$PEERS" ]; then ans="$PEERS"; fi
    ok=1
    if [ "$type" = ips ]; then valid_ips "$ans" || ok=0; else valid_ports "$ans" || ok=0; fi
    if [ "$ok" = 1 ]; then printf -v "$var" '%s' "$ans"; return 0; fi
    echo "  Ошибка: неверный формат, попробуйте ещё раз."
  done
}
# <<< ask

valid_ips "$ENTRY_IPS $ADMIN_IPS $SSH_IPS" || { echo "Неверный IP в ENTRY_IPS/ADMIN_IPS/SSH_IPS"; exit 1; }
valid_ports "$OPEN_ALL $OPEN_ENTRY $OPEN_ADMIN" || { echo "Неверный порт в OPEN_* (нужен вид 443/tcp)"; exit 1; }

MYIP="${SSH_CLIENT%% *}"
if [ -z "$MYIP" ]; then MYIP=$(who -m 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p'); fi
valid_ip1 "$MYIP" || MYIP=""
EXT_IF=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
EXT6_IF=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$EXT6_IF" ] || EXT6_IF="$EXT_IF"
SSH_PORTS=$(sshd -T 2>/dev/null | awk '/^port /{print $2}')
[ -n "$EXT_IF" ] && [ -n "$SSH_PORTS" ] || { echo "Не удалось определить интерфейс или порт SSH"; exit 1; }

# --- 1. Сканирование портов (ничего не меняет) ---
HAVE_DOCKER=0
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then HAVE_DOCKER=1; fi

declare -A CNAME CLASS WHO
if [ "$HAVE_DOCKER" = 1 ]; then
  while read -r cn; do
    [ -n "$cn" ] || continue
    while read -r cp _ hp; do
      CNAME["${hp##*:}/${cp##*/}"]="$cn"
    done < <(docker port "$cn" 2>/dev/null || true)
  done < <(docker ps --format '{{.Names}}')
fi

RE_PUBLIC='nginx|apache|httpd|caddy|haproxy|traefik'
RE_ADMIN='panel|worker|adguard|agh|dns|unbound|dnsmasq|named|portainer|grafana|prometheus|exporter|cadvisor|dashboard|admin|python|uvicorn|gunicorn|node|php|java'
RE_VPN='amnezia|awg|wireguard|(^|[-_])wg|xray|v2ray|vless|openvpn|ovpn|shadowsocks|ssserver|ss-server|cloak|hysteria|tuic|trojan|sing-?box|socks|3proxy|danted|sockd|telemt|mtproxy|mtg|ipsec|charon|xl2tpd|warp'
classify() {
  local n="$1" p="$2"
  if   [ "$n" = sshd ]; then echo ssh
  elif grep -Eiq 'dockerd|containerd' <<<"$n"; then echo unknown   # API Docker никогда не открываем автоматически
  elif grep -Eiq "$RE_PUBLIC" <<<"$n"; then echo public
  elif grep -Eiq "$RE_ADMIN"  <<<"$n"; then echo admin
  elif grep -Eiq "$RE_VPN"    <<<"$n"; then echo vpn
  else
    case "$p" in 53|3000|5000|5353|8080|8888|9000|9090|19443) echo admin ;; *) echo unknown ;; esac
  fi
}
role_ru() {
  case "$1" in
    ssh) echo "SSH" ;; public) echo "web" ;; vpn) echo "VPN" ;;
    admin) echo "admin" ;; *) echo "unknown" ;;
  esac
}
sources_for() {
  case "$1" in
    public) echo ANY ;;
    vpn)    if [ -n "$ENTRY_IPS" ]; then echo "$ENTRY_IPS"; else echo ANY; fi ;;
    admin)  if [ -n "$ADMIN_IPS" ]; then echo "$ADMIN_IPS"; else echo NONE; fi ;;
    *)      echo NONE ;;
  esac
}

for p in $SSH_PORTS; do CLASS["$p/tcp"]=ssh; WHO["$p/tcp"]=sshd; done

LOCAL_RE='^(127\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|169\.254\.|::1$|fe80|f[cd][0-9a-f]{2}:)'
while read -r proto _ _ _ laddr _ proc; do
  port=${laddr##*:}
  addr=$(tr -d '[]' <<<"${laddr%:*}"); addr=${addr%%\%*}
  [[ $addr =~ $LOCAL_RE ]] && continue
  key="$port/$proto"
  [ -n "${CLASS[$key]}" ] && continue
  [ "$key" = "68/udp" ] && continue
  pn=$(sed -n 's/.*(("\([^"]*\)".*/\1/p' <<<"$proc")
  WHO[$key]="${CNAME[$key]:-${pn:-?}}"
  CLASS[$key]=$(classify "${WHO[$key]}" "$port")
done < <(ss -H -tulnp)

# Адреса, с которых подключались к AWG (подсказка для входных серверов)
PEERS=""
if [ "$HAVE_DOCKER" = 1 ] && [ -z "$ENTRY_IPS" ]; then
  PEERS=$(for c in $(docker ps --format '{{.Names}}' | grep -Ei 'awg|wireguard' || true); do
    docker exec "$c" sh -c 'wg show all endpoints 2>/dev/null || awg show all endpoints 2>/dev/null' 2>/dev/null || true
  done | awk '{print $NF}' | grep -v '(none)' | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//' | sort -u || true)
  PEERS=$(echo $PEERS)
fi

KEYS=$(printf '%s\n' "${!CLASS[@]}" | sort -n)
echo "=== Порты, доступные снаружи ==="
printf '%-11s %-22s %s\n' PORT PROCESS ROLE
for k in $KEYS; do
  printf '%-11s %-22s %s\n' "$k" "${WHO[$k]}" "$(role_ru "${CLASS[$k]}")"
done

# --- 2. Вопросы ---
if [ "$INTERACTIVE" = 1 ]; then
  echo
  echo "=== Настройка: отвечайте на вопросы, Enter пропускает вопрос ==="
  echo "Ваш текущий IP: ${MYIP:-неизвестен}. Он добавляется в исключения автоматически."
fi

if [ -n "$PEERS" ] && [ -z "$ENTRY_IPS" ] && [ "$INTERACTIVE" = 1 ]; then
  echo
  echo "Подсказка: к AWG на этом сервере подключались адреса: $PEERS"
  echo "Если это ваш входной сервер, введите в первом вопросе слово auto."
fi
ask ENTRY_IPS ips \
  "1) IP входных серверов. Это серверы, с которых идёт трафик на эту ноду; к VPN-порту смогут подключаться только они." \
  "адреса через пробел, IPv4 и/или IPv6, можно подсеть. Пример: 203.0.113.10 2001:db8::5 198.51.100.0/24" \
  "VPN-порт останется открытым для всех"
ask ADMIN_IPS ips \
  "2) IP сервера с панелью управления. Для него SSH без лимита, доступ к портам панели и воркера, он не банится." \
  "адреса через пробел, как в вопросе 1. Пример: 198.51.100.5" \
  "порты управления закрыты, панель подключается по SSH с общим лимитом"
ask SSH_IPS ips \
  "3) Ограничить SSH только этими IP? (панель и ваш текущий IP добавятся сами). Если у вас динамический IP, лучше пропустить." \
  "адреса через пробел, как в вопросе 1. Пример: 203.0.113.77" \
  "SSH открыт всем, с лимитом подключений и защитой fail2ban"

if [ "$INTERACTIVE" = 1 ] && [ -z "$OPEN_ALL$OPEN_ENTRY$OPEN_ADMIN" ]; then
  echo
  echo "4) Изменить роли портов вручную? Нужно, если скрипт неверно определил порт (например, роль unknown, а порт нужен)."
  read -r -p "  Изменить? [y/N] > " yn <"$TTY_DEV" || yn=""
  case "$yn" in
    [yYдД]*)
      ask OPEN_ALL ports \
        "4a) Открыть порты ВСЕМ." \
        "порт/протокол через пробел. Пример: 8443/tcp 51821/udp" "пропустить"
      ask OPEN_ENTRY ports \
        "4b) Считать VPN-портом (откроется только входным серверам из вопроса 1)." \
        "порт/протокол через пробел. Пример: 51820/udp" "пропустить"
      ask OPEN_ADMIN ports \
        "4c) Считать портом управления (откроется только IP панели из вопроса 2)." \
        "порт/протокол через пробел. Пример: 19443/tcp" "пропустить"
      ;;
  esac
fi

# Ручные роли; порт SSH переопределить нельзя
for k in $OPEN_ALL;   do if [ "${CLASS[$k]}" != ssh ]; then CLASS[$k]="public"; WHO[$k]="${WHO[$k]:-manual}"; fi; done
for k in $OPEN_ENTRY; do if [ "${CLASS[$k]}" != ssh ]; then CLASS[$k]="vpn";    WHO[$k]="${WHO[$k]:-manual}"; fi; done
for k in $OPEN_ADMIN; do if [ "${CLASS[$k]}" != ssh ]; then CLASS[$k]="admin";  WHO[$k]="${WHO[$k]:-manual}"; fi; done

# --- 3. Итог и подтверждение ---
KEYS=$(printf '%s\n' "${!CLASS[@]}" | sort -n)
echo
echo "=== ИТОГ: что будет сделано ==="
printf '%-11s %-22s %-12s %s\n' PORT PROCESS ROLE ACCESS
for k in $KEYS; do
  c=${CLASS[$k]}; s=$(sources_for "$c")
  if [ "$c" = ssh ]; then a="см. SSH ниже"
  elif [ "$s" = ANY ]; then a="все"
  elif [ "$s" = NONE ]; then a="ЗАКРЫТ"
  else a="только: $s"; fi
  printf '%-11s %-22s %-12s %s\n' "$k" "${WHO[$k]}" "$(role_ru "$c")" "$a"
done
echo
echo "Входные серверы (ENTRY_IPS): ${ENTRY_IPS:-не заданы, VPN-порты открыты всем}"
echo "Сервер панели (ADMIN_IPS):   ${ADMIN_IPS:-не задан}"
if [ -n "$SSH_IPS" ]; then echo "SSH только с:                $SSH_IPS $ADMIN_IPS $MYIP"
else echo "SSH:                         открыт всем, с лимитом"; fi
if [ -n "$SSH_IPS" ] && [ -z "$MYIP" ]; then
  echo "ВНИМАНИЕ: ваш текущий IP определить не удалось. Убедитесь, что он входит в SSH_IPS, иначе потеряете доступ."
fi
echo "Текущие правила UFW будут заменены новыми (копия сохранится в /root/harden-backup-...)."
echo "Автооткат через ${ROLLBACK_MIN} мин., если не выполнить fw-confirm"
if [ "$INTERACTIVE" = 1 ]; then
  echo
  read -r -p "Применить? [y/N] > " yn <"$TTY_DEV" || yn=""
  case "$yn" in
    [yYдД]*) ;;
    *) echo "Отменено. Ничего не изменено."; exit 0 ;;
  esac
fi

# --- Резервные копии ---
BK="/root/harden-backup-$(date +%F-%H%M%S)"; mkdir -p "$BK"
cp -a /etc/ufw "$BK/" 2>/dev/null || true
cp -a /etc/fail2ban "$BK/" 2>/dev/null || true
cp -a /etc/ssh/sshd_config "$BK/"
iptables-save > "$BK/iptables.rules" 2>/dev/null || true
ip6tables-save > "$BK/ip6tables.rules" 2>/dev/null || true

# --- 4. UFW (защита самого сервера, IPv4 и IPv6 одновременно) ---
export DEBIAN_FRONTEND=noninteractive
if ! command -v ufw >/dev/null 2>&1 || ! command -v fail2ban-client >/dev/null 2>&1 || ! python3 -c 'import systemd.journal' >/dev/null 2>&1; then
  apt-get update </dev/null
  apt-get install -y ufw fail2ban python3-systemd iptables </dev/null
fi
sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null

for p in $SSH_PORTS; do
  if [ -n "$SSH_IPS" ]; then
    for ip in $SSH_IPS $ADMIN_IPS $MYIP; do ufw allow from "$ip" to any port "$p" proto tcp >/dev/null; done
  else
    for ip in $ADMIN_IPS $MYIP; do ufw allow from "$ip" to any port "$p" proto tcp >/dev/null; done
    ufw limit "$p/tcp" >/dev/null
  fi
done

RULES=()    # IPv4: "proto port src"
RULES6=()   # IPv6: "proto port src"
for k in $KEYS; do
  c=${CLASS[$k]}
  if [ "$c" = ssh ]; then continue; fi
  port=${k%/*}; proto=${k#*/}
  src=$(sources_for "$c")
  if [ "$src" = NONE ]; then continue; fi
  if [ "$src" = ANY ]; then
    ufw allow "$k" >/dev/null
    RULES+=("$proto $port any"); RULES6+=("$proto $port any")
  else
    for ip in $src; do
      ufw allow proto "$proto" from "$ip" to any port "$port" >/dev/null
      if [[ $ip == *:* ]]; then RULES6+=("$proto $port $ip"); else RULES+=("$proto $port $ip"); fi
    done
  fi
done

# Контейнеры должны иметь доступ к DNS на хосте (например, AdGuard)
if [ "$HAVE_DOCKER" = 1 ]; then
  for s in $(docker network ls -q | xargs -r docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null); do
    ufw allow from "$s" to any port 53 >/dev/null
  done
fi
ufw logging low >/dev/null
ufw --force enable

# --- 5. Docker-порты: фильтр DOCKER-USER для IPv4 и IPv6 (создаётся всегда) ---
if [ "$HAVE_DOCKER" = 1 ]; then
  F=/usr/local/sbin/harden-docker.sh
  cat > "$F" <<EOF
#!/bin/bash
EXT=$EXT_IF
EXT6=$EXT6_IF
stop() {
  for T in iptables ip6tables; do
    \$T -D DOCKER-USER -i "\$EXT" -j HARDEN-DOCKER 2>/dev/null
    \$T -D DOCKER-USER -i "\$EXT6" -j HARDEN-DOCKER 2>/dev/null
    \$T -F HARDEN-DOCKER 2>/dev/null
    \$T -X HARDEN-DOCKER 2>/dev/null
  done
  return 0
}
if [ "\$1" = stop ]; then stop; exit 0; fi
stop
EOF
  gen() {  # $1=iptables|ip6tables  $2=интерфейс  $3...=правила
    local T=$1 IFC=$2 r pr po sr
    shift 2
    echo "$T -N DOCKER-USER 2>/dev/null"
    echo "$T -N HARDEN-DOCKER"
    echo "$T -A HARDEN-DOCKER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
    for r in "$@"; do
      read -r pr po sr <<<"$r"
      if [ "$sr" = any ]; then
        echo "$T -A HARDEN-DOCKER -p $pr -m conntrack --ctorigdstport $po -j RETURN"
      else
        echo "$T -A HARDEN-DOCKER -p $pr -s $sr -m conntrack --ctorigdstport $po -j RETURN"
      fi
    done
    echo "$T -A HARDEN-DOCKER -m conntrack --ctstate NEW -j DROP"
    echo "$T -I DOCKER-USER 1 -i $IFC -j HARDEN-DOCKER"
  }
  { gen iptables "$EXT_IF" "${RULES[@]}"; gen ip6tables "$EXT6_IF" "${RULES6[@]}"; echo "exit 0"; } >> "$F"
  chmod 750 "$F"

  cat > /etc/systemd/system/harden-docker.service <<'EOF'
[Unit]
Description=Restrict published Docker ports (DOCKER-USER, IPv4+IPv6)
After=docker.service network-online.target
Requires=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/harden-docker.sh
ExecStop=/usr/local/sbin/harden-docker.sh stop

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable harden-docker.service >/dev/null 2>&1
  systemctl restart harden-docker.service
fi

# --- 6. Минимум информации о сервере (IPv4 и IPv6) ---
cat > /etc/sysctl.d/99-stealth.conf <<'EOF'
net.ipv4.icmp_echo_ignore_all = 1
net.ipv6.icmp.echo_ignore_all = 1
net.ipv4.tcp_timestamps = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
EOF
sysctl -e -p /etc/sysctl.d/99-stealth.conf >/dev/null

if ! grep -q '^DebianBanner' /etc/ssh/sshd_config; then
  sed -i '1i DebianBanner no' /etc/ssh/sshd_config
  if sshd -t 2>/dev/null; then systemctl reload ssh
  else cp -a "$BK/sshd_config" /etc/ssh/sshd_config; echo "DebianBanner не поддерживается, пропущено"; fi
fi

# --- 7. fail2ban: сканеры портов и повторные нарушители (IPv4 и IPv6) ---
IGN="127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fe80::/10 fc00::/7 $MYIP $ADMIN_IPS $ENTRY_IPS $SSH_IPS"
cat > /etc/fail2ban/filter.d/ufw-portscan.conf <<'EOF'
[Definition]
failregex = \[UFW BLOCK\] IN=\S+ OUT= .*SRC=<HOST> .*PROTO=TCP .*\bSYN\b
ignoreregex =
EOF
cat > /etc/fail2ban/jail.d/hardening.conf <<EOF
[ufw-portscan]
enabled = true
filter = ufw-portscan
backend = systemd
journalmatch = _TRANSPORT=kernel
banaction = iptables-allports
maxretry = 15
findtime = 600
bantime = 86400
ignoreip = $IGN

[recidive]
enabled = true
banaction = iptables-allports
bantime = 604800
findtime = 86400
maxretry = 3
ignoreip = $IGN
EOF
systemctl enable fail2ban >/dev/null 2>&1
if fail2ban-client -t >/dev/null 2>&1; then systemctl restart fail2ban
else echo "ВНИМАНИЕ: fail2ban не перезапущен, проверьте: fail2ban-client -t"; fi

# --- 8. Авто-откат, если вы не подтвердите ---
cat > /usr/local/sbin/fw-rollback.sh <<'EOF'
#!/bin/bash
ufw --force disable
systemctl disable --now harden-docker.service 2>/dev/null
touch /root/.harden-rolled-back
EOF
cat > /usr/local/sbin/fw-confirm <<'EOF'
#!/bin/bash
TIMER=0
if systemctl is-active --quiet fw-rollback.timer; then
  TIMER=1
  systemctl stop fw-rollback.timer
fi
if [ -e /root/.harden-rolled-back ]; then
  echo "ВНИМАНИЕ: автооткат уже сработал, защита ОТКЛЮЧЕНА. Запустите harden.sh ещё раз."
  exit 1
fi
if ! LANG=C ufw status | grep -q "Status: active"; then
  echo "ВНИМАНИЕ: фаервол UFW выключен, защита НЕ работает. Запустите harden.sh ещё раз."
  exit 1
fi
if [ "$TIMER" = 1 ]; then
  echo "Подтверждено: автооткат отменён, защита остаётся включённой."
else
  echo "Таймер отката уже не запущен (вы подтверждали раньше или сервер перезагружался). UFW включён."
fi
EOF
chmod 750 /usr/local/sbin/fw-rollback.sh /usr/local/sbin/fw-confirm
systemctl stop fw-rollback.timer 2>/dev/null || true
systemctl reset-failed fw-rollback.service 2>/dev/null || true
rm -f /root/.harden-rolled-back
systemd-run --quiet --unit=fw-rollback --on-active="${ROLLBACK_MIN}m" /usr/local/sbin/fw-rollback.sh

# --- Отчёт ---
for _ in 1 2 3 4 5 6 7 8; do
  if fail2ban-client ping >/dev/null 2>&1; then break; fi
  sleep 1
done
echo; echo "=== UFW ==="; ufw status numbered
if [ "$HAVE_DOCKER" = 1 ]; then
  echo; echo "=== Docker-порты IPv4 ==="; iptables -S HARDEN-DOCKER 2>/dev/null || true
  echo; echo "=== Docker-порты IPv6 ==="; ip6tables -S HARDEN-DOCKER 2>/dev/null || true
fi
echo; echo "=== fail2ban ==="; fail2ban-client status

# --- Самопроверка ---
echo; echo "=== Самопроверка IPv4 / IPv6 ==="
chk() { if eval "$2" >/dev/null 2>&1; then echo "  [OK] $1"; else echo "  [!!] $1"; fi; }
chk "UFW активен"                              "ufw status | grep -q 'Status: active'"
chk "IPv4: фильтр UFW загружен"                "iptables -S | grep -q ufw-before-input"
chk "IPv6: фильтр UFW загружен"                "ip6tables -S | grep -q ufw6-before-input"
if [ "$HAVE_DOCKER" = 1 ]; then
  chk "IPv4: фильтр Docker-портов"             "iptables -S HARDEN-DOCKER"
  chk "IPv6: фильтр Docker-портов"             "ip6tables -S HARDEN-DOCKER"
fi
chk "SSH слушает порт $(echo $SSH_PORTS | cut -d' ' -f1)" "ss -tln | grep -q ':$(echo $SSH_PORTS | cut -d' ' -f1) '"
chk "IPv4: ping скрыт"                         "[ \"\$(sysctl -n net.ipv4.icmp_echo_ignore_all)\" = 1 ]"
chk "IPv6: ping скрыт"                         "[ \"\$(sysctl -n net.ipv6.icmp.echo_ignore_all)\" = 1 ]"
fail2ban-client set ufw-portscan banip 192.0.2.1 >/dev/null 2>&1 || true
fail2ban-client set ufw-portscan banip 2001:db8::1 >/dev/null 2>&1 || true
sleep 1
chk "IPv4: fail2ban банит (тест)"              "iptables -S | grep -q 192.0.2.1"
chk "IPv6: fail2ban банит (тест)"              "ip6tables -S | grep -q 2001:db8::1"
fail2ban-client set ufw-portscan unbanip 192.0.2.1 >/dev/null 2>&1 || true
fail2ban-client set ufw-portscan unbanip 2001:db8::1 >/dev/null 2>&1 || true

echo
echo "=============================================================="
echo " НЕ ЗАКРЫВАЙТЕ это окно. Откройте новое и проверьте:"
echo "   1) ssh -p $(echo $SSH_PORTS | cut -d' ' -f1) root@IP_СЕРВЕРА"
echo "   2) VPN работает (по IPv4 и IPv6, если используете), панель управляет сервером"
echo " Затем выполните здесь: fw-confirm"
echo " Если не подтвердить, через $ROLLBACK_MIN мин. фаервол сам отключится."
echo " Копия старых настроек: $BK"
echo "=============================================================="
