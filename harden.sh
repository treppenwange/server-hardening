#!/bin/bash
# harden.sh: фаервол, скрытие от пинга и защита от сканирования портов (Ubuntu, IPv4 + IPv6, Docker)
#
# Запуск с вопросами:      bash harden.sh
# Запуск без вопросов:     NONINTERACTIVE=1 ENTRY_IPS="203.0.113.10" ADMIN_IPS="203.0.113.20" bash harden.sh
# Если переменная уже задана при запуске, скрипт про неё не спрашивает.
#
# Вход по SSH этот скрипт не настраивает: это делает setup.sh.
# harden.sh только открывает SSH в фаерволе так, как выбрано в setup.sh.
set -e
[ "$(id -u)" -eq 0 ] || { echo "Запустите под root"; exit 1; }

TTY_DEV="${TTY_DEV:-/dev/tty}"
INTERACTIVE=0
if [ "${NONINTERACTIVE:-0}" != 1 ] && ( : <"$TTY_DEV" ) 2>/dev/null; then INTERACTIVE=1; fi

# ===== НАСТРОЙКИ (можно передать через окружение, иначе скрипт спросит) =====
ENTRY_IPS="${ENTRY_IPS:-}"
ADMIN_IPS="${ADMIN_IPS:-}"
OPEN_ALL="${OPEN_ALL:-}"
OPEN_ENTRY="${OPEN_ENTRY:-}"
OPEN_ADMIN="${OPEN_ADMIN:-}"
ROLLBACK_MIN="${ROLLBACK_MIN:-5}"
[[ $ROLLBACK_MIN =~ ^[0-9]+$ ]] && [ "$ROLLBACK_MIN" -ge 1 ] || ROLLBACK_MIN=5
# ===========================================================================

CONF_DIR=/etc/harden
F2B_LOCAL=/etc/fail2ban/jail.d/hardening.local

# >>> ask
valid_ip1() {  # один адрес или подсеть: IPv4 (октеты до 255, маска до 32) или IPv6 (маска до 128)
  local ip=${1%/*} mask="" o
  if [[ $1 == */* ]]; then mask=${1#*/}; fi
  if [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    for o in "${BASH_REMATCH[@]:1}"; do [ "$((10#$o))" -le 255 ] || return 1; done
    if [ -n "$mask" ]; then [[ $mask =~ ^[0-9]{1,2}$ ]] && [ "$mask" -ge 8 ] && [ "$mask" -le 32 ] || return 1; fi
    return 0
  fi
  if [[ $ip == *:* ]] && [[ $ip =~ ^[0-9a-fA-F:]+$ ]]; then
    if [ -n "$mask" ]; then [[ $mask =~ ^[0-9]{1,3}$ ]] && [ "$mask" -ge 16 ] && [ "$mask" -le 128 ] || return 1; fi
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
    ans=${ans//$'\r'/}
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

valid_ips "$ENTRY_IPS $ADMIN_IPS" || { echo "Неверный IP в ENTRY_IPS/ADMIN_IPS"; exit 1; }
valid_ports "$OPEN_ALL $OPEN_ENTRY $OPEN_ADMIN" || { echo "Неверный порт в OPEN_* (нужен вид 443/tcp)"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "Не найден python3. Установите: apt-get install -y python3"; exit 1; }

ip_covered() {  # ip_covered АДРЕС "список адресов и подсетей"
  python3 -I -c 'import ipaddress as i,sys
a=i.ip_network(sys.argv[1],strict=False)
sys.exit(0 if any(a.version==n.version and a.subnet_of(n) for n in (i.ip_network(x,strict=False) for x in sys.argv[2].split())) else 1)' "$1" "$2" 2>/dev/null
}

MYIP="${SSH_CLIENT%% *}"
[ -n "$MYIP" ] || MYIP="${SSH_CONNECTION%% *}"
if [ -z "$MYIP" ]; then MYIP=$(who -m 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p'); fi
valid_ip1 "$MYIP" || MYIP=""
EXT_IF=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
EXT6_IF=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$EXT6_IF" ] || EXT6_IF="$EXT_IF"
mkdir -p /run/sshd
SSH_PORTS=$(sshd -T 2>/dev/null | awk '/^port /{print $2}')
[ -n "$EXT_IF" ] && [ -n "$SSH_PORTS" ] || { echo "Не удалось определить сетевой интерфейс или порт SSH"; exit 1; }

# что выбрано в setup.sh
SSH_MODE=""; SSH_IPS=""
if [ -r "$CONF_DIR/ssh.conf" ]; then
  SSH_MODE=$(sed -n 's/^MODE=//p' "$CONF_DIR/ssh.conf")
  SSH_IPS=$(sed -n 's/^IPS="\(.*\)"$/\1/p' "$CONF_DIR/ssh.conf")
  valid_ips "$SSH_IPS" || { echo "Повреждён файл $CONF_DIR/ssh.conf. Запустите setup.sh ещё раз."; exit 1; }
fi
if [ "$SSH_MODE" = ip ] && [ -z "$SSH_IPS" ]; then SSH_MODE=""; fi

# --- 1. Сканирование своих портов (ничего не меняет) ---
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
role_name() {
  case "$1" in
    ssh) echo "SSH" ;; public) echo "web" ;; vpn) echo "client" ;;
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

# Адреса, с которых подключались к туннелю (подсказка для входных серверов)
PEERS=""
if [ "$HAVE_DOCKER" = 1 ] && [ -z "$ENTRY_IPS" ]; then
  PEERS=$(for c in $(docker ps --format '{{.Names}}' | grep -Ei 'awg|wireguard' || true); do
    docker exec "$c" sh -c 'wg show all endpoints 2>/dev/null || awg show all endpoints 2>/dev/null' 2>/dev/null || true
  done | awk '{print $NF}' | grep -v '(none)' | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//' | sort -u || true)
  PEERS=$(echo $PEERS)
fi

ssh_state() {
  case "$SSH_MODE" in
    ip)  echo "вход по паролю, только с: $SSH_IPS" ;;
    key) echo "вход по ключу, с любого адреса" ;;
    *)   echo "setup.sh не запускался, порт открыт всем" ;;
  esac
}

KEYS=$(printf '%s\n' "${!CLASS[@]}" | sort -n)
echo "=== Порты, доступные снаружи ==="
printf '%-11s %-22s %s\n' PORT PROCESS ROLE
for k in $KEYS; do
  printf '%-11s %-22s %s\n' "$k" "${WHO[$k]}" "$(role_name "${CLASS[$k]}")"
done
echo
echo "SSH (настраивается в setup.sh): $(ssh_state)"
if [ -z "$SSH_MODE" ]; then
  echo "ВНИМАНИЕ: вход по SSH ещё не защищён. Сначала лучше запустить setup.sh."
fi

# --- 2. Вопросы ---
if [ "$INTERACTIVE" = 1 ]; then
  echo
  echo "=== Три вопроса (Enter пропускает вопрос) ==="
  echo "Ваш нынешний IP: ${MYIP:-неизвестен}. Он не будет попадать в бан."
fi

if [ -n "$PEERS" ] && [ -z "$ENTRY_IPS" ] && [ "$INTERACTIVE" = 1 ]; then
  echo
  echo "Подсказка: к туннелю на этом сервере подключались адреса: $PEERS"
  echo "Если это ваш входной сервер, введите в первом вопросе слово auto."
fi
ask ENTRY_IPS ips \
  "Вопрос 1 из 3. IP входных серверов: тех, с которых идёт трафик на этот сервер. К клиентским портам (client) смогут подключаться только они." \
  "адреса через пробел, IPv4 и/или IPv6, можно подсеть. Пример: 203.0.113.10 198.51.100.0/24" \
  "клиентские порты открыты всем"
ask ADMIN_IPS ips \
  "Вопрос 2 из 3. IP сервера с панелью управления. Только ему открываются порты управления (admin), и он не попадает в бан." \
  "адреса через пробел, как в вопросе 1. Пример: 203.0.113.20" \
  "порты управления закрыты для всех"

if [ "$INTERACTIVE" = 1 ] && [ -z "$OPEN_ALL$OPEN_ENTRY$OPEN_ADMIN" ]; then
  echo
  echo "Вопрос 3 из 3. Изменить роли портов вручную? Нужно, только если в таблице что-то определено неверно"
  echo "  (например, порт с ролью unknown, а он вам нужен)."
  read -r -p "  Изменить? [y/N] > " yn <"$TTY_DEV" || yn=""
  case "$yn" in
    [yYдД]*)
      ask OPEN_ALL ports \
        "3a) Открыть порты ВСЕМ." \
        "порт/протокол через пробел. Пример: 8443/tcp 51821/udp" "пропустить"
      ask OPEN_ENTRY ports \
        "3b) Считать клиентским портом (откроется входным серверам из вопроса 1, а без них — всем)." \
        "порт/протокол через пробел. Пример: 51820/udp" "пропустить"
      ask OPEN_ADMIN ports \
        "3c) Считать портом управления (откроется только IP панели из вопроса 2)." \
        "порт/протокол через пробел. Пример: 19443/tcp" "пропустить"
      ;;
  esac
fi

# Ручные роли; порт SSH переопределить нельзя
for k in $OPEN_ALL;   do if [ "${CLASS[$k]}" != ssh ]; then CLASS[$k]="public"; WHO[$k]="${WHO[$k]:-manual}"; fi; done
for k in $OPEN_ENTRY; do if [ "${CLASS[$k]}" != ssh ]; then CLASS[$k]="vpn";    WHO[$k]="${WHO[$k]:-manual}"; fi; done
for k in $OPEN_ADMIN; do if [ "${CLASS[$k]}" != ssh ]; then CLASS[$k]="admin";  WHO[$k]="${WHO[$k]:-manual}"; fi; done

# Кого никогда не банить
TRUST=$(printf '%s\n' $ENTRY_IPS $ADMIN_IPS $MYIP | awk 'NF && !seen[$0]++' | paste -sd' ' -)

# --- 3. Итог и подтверждение ---
KEYS=$(printf '%s\n' "${!CLASS[@]}" | sort -n)
echo
echo "================ ИТОГ: что будет сделано ================"
printf '%-11s %-22s %-9s %s\n' PORT PROCESS ROLE ACCESS
for k in $KEYS; do
  c=${CLASS[$k]}; s=$(sources_for "$c")
  if [ "$c" = ssh ]; then
    if [ "$SSH_MODE" = ip ]; then a="только: $SSH_IPS"; else a="все"; fi
  elif [ "$s" = ANY ]; then a="все"
  elif [ "$s" = NONE ]; then a="ЗАКРЫТ"
  else a="только: $s"; fi
  printf '%-11s %-22s %-9s %s\n' "$k" "${WHO[$k]}" "$(role_name "$c")" "$a"
done
echo
echo "SSH:                  $(ssh_state)"
echo "Пинг:                 сервер не отвечает"
echo "Сканирование портов:  15 попыток в закрытые порты = бан по всем портам на 1 день"
echo "                      (повторно: 7 дней, потом 30 дней)"
echo "Не банятся:           $(printf '%s\n' $TRUST $SSH_IPS | awk 'NF && !seen[$0]++' | paste -sd' ' -)"
echo "Правила UFW будут заменены новыми. Автооткат через $ROLLBACK_MIN мин., если не выполнить fw-confirm."
echo "========================================================="
if [ "$SSH_MODE" = ip ]; then
  if [ -n "$MYIP" ] && ! ip_covered "$MYIP" "$SSH_IPS"; then
    echo "ВНИМАНИЕ: ваш нынешний IP $MYIP не входит в список SSH из setup.sh, новые входы с него будут закрыты."
  fi
  for ip in $ADMIN_IPS; do
    ip_covered "$ip" "$SSH_IPS" || echo "ВНИМАНИЕ: IP панели $ip не входит в список SSH. Панель не сможет заходить на этот сервер по SSH: добавьте его, запустив setup.sh ещё раз."
  done
fi
if [ "$INTERACTIVE" = 1 ]; then
  echo
  read -r -p "Применить? [y/N] > " yn <"$TTY_DEV" || yn=""
  case "$yn" in
    [yYдД]*) ;;
    *) echo "Отменено. Ничего не изменено."; exit 0 ;;
  esac
fi

# --- Резервные копии и установка пакетов (до любых изменений) ---
BK="/root/harden-backup-$(date +%F-%H%M%S)"; mkdir -p "$BK"
cp -a /etc/ufw "$BK/" 2>/dev/null || true
cp -a /etc/fail2ban "$BK/" 2>/dev/null || true
iptables-save > "$BK/iptables.rules" 2>/dev/null || true
ip6tables-save > "$BK/ip6tables.rules" 2>/dev/null || true

export DEBIAN_FRONTEND=noninteractive
if ! command -v ufw >/dev/null 2>&1 || ! command -v nft >/dev/null 2>&1 || ! command -v iptables >/dev/null 2>&1; then
  apt-get update </dev/null
  apt-get install -y ufw nftables iptables </dev/null
fi

# --- Авто-откат: включается ДО изменений ---
cat > /usr/local/sbin/fw-rollback.sh <<'EOF'
#!/bin/bash
# отключает защиту, которую включил harden.sh
systemctl disable --now harden-scan.path harden-scan.service 2>/dev/null
[ -x /usr/local/sbin/harden-scan ] && /usr/local/sbin/harden-scan stop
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

DONE=0
on_exit() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ] && [ "$DONE" != 1 ]; then
    echo
    echo "!!! Что-то пошло не так, отключаю защиту, чтобы вы не потеряли доступ..."
    systemctl stop fw-rollback.timer 2>/dev/null || true
    /usr/local/sbin/fw-rollback.sh || true
    echo "Копия старых настроек: $BK"
  fi
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- 4. UFW (защита самого сервера, IPv4 и IPv6 одновременно) ---
echo
echo "Настраиваю фаервол..."
systemctl stop harden-scan.path 2>/dev/null || true
sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null

for p in $SSH_PORTS; do
  if [ "$SSH_MODE" = ip ]; then
    for ip in $SSH_IPS; do ufw allow proto tcp from "$ip" to any port "$p" comment harden-ssh >/dev/null; done
  else
    ufw allow "$p/tcp" comment harden-ssh >/dev/null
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
ufw logging off >/dev/null     # журнал отброшенных пакетов не пишется: не занимает диск
ufw --force enable >/dev/null

# --- 5. Docker-порты: фильтр DOCKER-USER для IPv4 и IPv6 ---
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

# --- 6. Не отвечать на пинг и поменьше говорить о себе (IPv4 и IPv6) ---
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

# У UFW есть свой файл настроек ядра: при каждом запуске и перезагрузке он
# снова разрешает пинг. Поэтому запрет прописываем и туда.
UFW_SYSCTL=/etc/ufw/sysctl.conf
if [ -f "$UFW_SYSCTL" ]; then
  for k in net/ipv4/icmp_echo_ignore_all net/ipv6/icmp/echo_ignore_all; do
    sed -i "\\#^[[:space:]]*${k}[[:space:]]*=#d" "$UFW_SYSCTL"
    echo "$k=1" >> "$UFW_SYSCTL"
  done
fi

# --- 7. Защита от сканирования портов (nftables, всё хранится в памяти) ---
mkdir -p "$CONF_DIR"
echo "$TRUST" > "$CONF_DIR/trusted"
printf '%s\n' "$EXT_IF" "$EXT6_IF" | sort -u > "$CONF_DIR/ifaces"

cat > /usr/local/sbin/harden-scan <<'PYEOF'
#!/usr/bin/python3 -I
# harden-scan: защита от сканирования портов. Создан скриптом harden.sh.
#   harden-scan list              кто сейчас забанен
#   harden-scan unban АДРЕС|all   снять бан
#   harden-scan apply|sync|stop   служебные команды (их вызывает systemd)
import ipaddress
import json
import subprocess
import sys

TABLE = ['inet', 'harden_scan']
T = 'inet harden_scan'
UFW_RULES = ('/etc/ufw/user.rules', '/etc/ufw/user6.rules')
TRUSTED = '/etc/harden/trusted'   # адреса, которые не банятся
IFACES = '/etc/harden/ifaces'     # внешние сетевые интерфейсы
ATTEMPTS = 15                     # столько попыток в закрытые порты = бан
SILENCE = '10m'                   # счётчик обнуляется после такой паузы
BANS = ('1d', '7d', '30d')        # первый, второй и следующие баны
V6NET = 'ip6 saddr and ffff:ffff:ffff:ffff::'   # IPv6 банится подсетью /64


def nft(script):
    subprocess.run(['nft', '-f', '-'], input=script, text=True, check=True)


def quiet(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        return None


def loaded():
    return quiet(['nft', 'list', 'table', *TABLE]).returncode == 0


def words(path):
    try:
        with open(path) as f:
            return f.read().split()
    except FileNotFoundError:
        return []


def from_ufw(ifaces):
    """Из правил UFW: TCP-порты, открытые всем, и адреса с отдельным доступом."""
    ports, trusted = [], []
    for path in UFW_RULES:
        try:
            with open(path) as f:
                lines = f.read().splitlines()
        except FileNotFoundError:
            continue
        for line in lines:
            if not line.startswith('### tuple ### '):
                continue
            p = [x for x in line[14:].split() if not x.startswith('comment=')]
            action, proto, dport, src, direction = p[0], p[1], p[2], p[5], p[-1]
            if action.split('_')[0] not in ('allow', 'limit'):
                continue
            if direction != 'in' and not (direction.startswith('in_') and direction[3:] in ifaces):
                continue
            if src not in ('0.0.0.0/0', '::/0'):
                trusted.append(src)
            elif proto in ('tcp', 'any'):
                for part in ('1:65535' if dport == 'any' else dport).split(','):
                    lo, _, hi = part.partition(':')
                    ports.append((int(lo), int(hi or lo)))
    return ports, trusted


def port_items(ports):
    merged = []
    for lo, hi in sorted(ports):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return [str(a) if a == b else f'{a}-{b}' for a, b in merged]


def net_items(addresses, version):
    nets = []
    for a in addresses:
        try:
            net = ipaddress.ip_network(a, strict=False)
        except ValueError:
            continue
        if net.version == version and net.prefixlen > 0:
            nets.append(net)
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def lists_script():
    """Команды nft, обновляющие списки «открытые порты» и «свои адреса»."""
    ports, trusted = from_ufw(words(IFACES))
    trusted += words(TRUSTED)
    out = []
    for name, items in (('open_tcp', port_items(ports)),
                        ('trust4', net_items(trusted, 4)),
                        ('trust6', net_items(trusted, 6))):
        out.append(f'flush set {T} {name}')
        if items:
            out.append(f'add element {T} {name} {{ {", ".join(items)} }}')
    return '\n'.join(out) + '\n'


def apply():
    ifaces = words(IFACES)
    if not ifaces:
        sys.exit('harden-scan: не задан внешний интерфейс, запустите harden.sh')
    names = ', '.join(f'"{i}"' for i in ifaces)
    limit = f'limit rate over 1/hour burst {ATTEMPTS - 1} packets'
    syn = 'tcp flags & (fin|syn|rst|ack) == syn'

    sets = ['set open_tcp { type inet_service; flags interval; }']
    for v in '46':
        t = f'ipv{v}_addr'
        dyn = 'size 65535; flags dynamic,timeout;'
        sets += [
            f'set trust{v} {{ type {t}; flags interval; }}',
            f'set try{v} {{ type {t} . inet_service . inet_service; {dyn} timeout 2m; }}',
            f'set count{v} {{ type {t}; {dyn} timeout {SILENCE}; }}',
            f'set ban{v} {{ type {t}; {dyn} }}',
            f'set once{v} {{ type {t}; {dyn} timeout 60d; }}',
            f'set twice{v} {{ type {t}; {dyn} timeout 60d; }}',
        ]

    common = f'''
        iifname != {{ {names} }} accept
        ct state established,related accept
        ip saddr @trust4 accept
        ip6 saddr @trust6 accept
        ip6 saddr fe80::/10 accept
        ip saddr @ban4 drop
        {V6NET} @ban6 drop'''

    chains = [f'''chain input {{
        type filter hook input priority -10; policy accept;{common}
        {syn} tcp dport != @open_tcp jump probe
    }}''', f'''chain forward {{
        type filter hook forward priority -10; policy accept;{common}
        ct status dnat {syn} ct original proto-dst != @open_tcp jump probe
    }}''']

    probe = []
    for v, saddr, key in (('4', 'ip saddr', 'ip saddr'), ('6', 'ip6 saddr', V6NET)):
        # повторы одного и того же SYN считаются одной попыткой
        conn = f'{saddr} . tcp sport . tcp dport'
        probe.append(f'{conn} != @try{v} add @try{v} {{ {conn} }} '
                     f'update @count{v} {{ {key} {limit} }} goto punish{v}')
        chains.append(f'''chain punish{v} {{
        {key} @twice{v} update @twice{v} {{ {key} }} add @ban{v} {{ {key} timeout {BANS[2]} }} drop
        {key} @once{v} add @twice{v} {{ {key} }} add @ban{v} {{ {key} timeout {BANS[1]} }} drop
        add @once{v} {{ {key} }} add @ban{v} {{ {key} timeout {BANS[0]} }} drop
    }}''')
    chains.append('chain probe {\n        ' + '\n        '.join(probe) + '\n    }')

    body = '\n    '.join(sets + chains)
    nft(f'add table {T}\ndelete table {T}\ntable {T} {{\n    {body}\n}}\n' + lists_script())


def sync():
    if loaded():
        nft(lists_script())
    else:
        apply()


def stop():
    if loaded():
        nft(f'delete table {T}\n')


def elements(name):
    r = quiet(['nft', '-j', 'list', 'set', *TABLE, name])
    out = []
    if r.returncode == 0:
        for item in json.loads(r.stdout)['nftables']:
            for e in item.get('set', {}).get('elem', []):
                e = e['elem'] if isinstance(e, dict) and 'elem' in e else {'val': e}
                out.append((e['val'], e.get('expires', 0)))
    return out


def left(seconds):
    d, rest = divmod(int(seconds), 86400)
    h, rest = divmod(rest, 3600)
    return f'{d} дн {h} ч {rest // 60} мин'


def show():
    if not loaded():
        sys.exit('Защита от сканирования не включена.')
    bans = elements('ban4') + [(f'{a}/64', s) for a, s in elements('ban6')]
    if not bans:
        print('Сейчас никто не забанен за сканирование.')
        return
    print(f'Забанено за сканирование: {len(bans)}')
    for addr, seconds in sorted(bans, key=lambda x: -x[1]):
        print(f'  {addr:40} ещё {left(seconds)}')


def unban(target):
    if target == 'all':
        if loaded():
            nft(''.join(f'flush set {T} {n}{v}\n' for n in ('ban', 'once', 'twice', 'count') for v in '46'))
        quiet(['fail2ban-client', 'unban', '--all'])
        print('Все баны сняты.')
        return
    try:
        addr = ipaddress.ip_address(target.split('/')[0])
    except ValueError:
        sys.exit(f'«{target}» — это не IP-адрес.')
    key = str(addr)
    if addr.version == 6:
        key = str(ipaddress.ip_network(f'{addr}/64', strict=False).network_address)
    if loaded():
        for n in ('ban', 'once', 'twice', 'count'):
            quiet(['nft', 'delete', 'element', *TABLE, f'{n}{addr.version}', '{', key, '}'])
    quiet(['fail2ban-client', 'unban', str(addr)])
    print(f'{addr}: бан снят.')


def main():
    args = sys.argv[1:]
    cmd = args[0] if args else 'list'
    if cmd == 'unban' and len(args) == 2:
        unban(args[1])
    elif cmd in ('apply', 'sync', 'stop', 'list') and len(args) <= 1:
        {'apply': apply, 'sync': sync, 'stop': stop, 'list': show}[cmd]()
    else:
        sys.exit('Использование: harden-scan list | harden-scan unban АДРЕС | harden-scan unban all')


main()
PYEOF
chmod 750 /usr/local/sbin/harden-scan

cat > /etc/systemd/system/harden-scan.service <<'EOF'
[Unit]
Description=Port scan protection (nftables)
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/harden-scan apply
ExecStop=/usr/local/sbin/harden-scan stop

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/harden-scan-sync.service <<'EOF'
[Unit]
Description=Port scan protection: reload lists after UFW changes
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/harden-scan sync
EOF
cat > /etc/systemd/system/harden-scan.path <<'EOF'
[Unit]
Description=Watch UFW rules for port scan protection

[Path]
PathChanged=/etc/ufw/user.rules
PathChanged=/etc/ufw/user6.rules
Unit=harden-scan-sync.service

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable harden-scan.service harden-scan.path >/dev/null 2>&1
systemctl restart harden-scan.service
systemctl restart harden-scan.path

# --- 8. Диск: системный журнал не больше 200 МБ ---
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=200M\n' > /etc/systemd/journald.conf.d/harden.conf
systemctl restart systemd-journald 2>/dev/null || true
journalctl --vacuum-size=200M >/dev/null 2>&1 || true

# --- 9. fail2ban: убрать старые правила harden.sh и не банить своих по SSH ---
if command -v fail2ban-client >/dev/null 2>&1; then
  rm -f /etc/fail2ban/jail.d/hardening.conf /etc/fail2ban/filter.d/ufw-portscan.conf
  IGN="127.0.0.1/8 ::1"
  if [ "$SSH_MODE" = ip ]; then IGN="$IGN $SSH_IPS"; fi
  IGN="$IGN $TRUST"
  mkdir -p /etc/fail2ban/jail.d
  printf '# кого не банить за неудачные входы (пишут setup.sh и harden.sh)\n[sshd]\nignoreip = %s\n' "$IGN" > "$F2B_LOCAL"
  if fail2ban-client -t >/dev/null 2>&1; then systemctl restart fail2ban || true
  else echo "ВНИМАНИЕ: fail2ban не перезапущен, проверьте: fail2ban-client -t"; fi
fi
DONE=1

# --- Отчёт ---
echo; echo "=== Правила фаервола (UFW) ==="; ufw status numbered

# --- Самопроверка ---
echo; echo "=== Самопроверка ==="
chk() { if eval "$2" >/dev/null 2>&1; then echo "  [OK] $1"; else echo "  [!!] $1"; fi; }
chk "фаервол включён"                          "LANG=C ufw status | grep -q 'Status: active'"
chk "IPv4: правила фаервола загружены"         "iptables -S | grep -q ufw-before-input"
if [ -e /proc/net/if_inet6 ]; then
  chk "IPv6: правила фаервола загружены"       "ip6tables -S | grep -q ufw6-before-input"
  chk "IPv6: на пинг не отвечает"              "[ \"\$(sysctl -n net.ipv6.icmp.echo_ignore_all)\" = 1 ]"
else
  echo "  [--] IPv6 на этом сервере выключен"
fi
chk "IPv4: на пинг не отвечает"                "[ \"\$(sysctl -n net.ipv4.icmp_echo_ignore_all)\" = 1 ]"
chk "пинг останется закрыт после перезагрузки" "grep -qx 'net/ipv4/icmp_echo_ignore_all=1' /etc/ufw/sysctl.conf"
if [ "$HAVE_DOCKER" = 1 ]; then
  chk "IPv4: фильтр Docker-портов"             "iptables -S HARDEN-DOCKER"
  if [ -e /proc/net/if_inet6 ]; then chk "IPv6: фильтр Docker-портов" "ip6tables -S HARDEN-DOCKER"; fi
fi
for p in $SSH_PORTS; do chk "SSH слушает порт $p" "ss -H -tln | awk '{print \$4}' | grep -q ':$p\$'"; done
chk "защита от сканирования работает"          "nft list chain inet harden_scan input"
chk "она включится после перезагрузки"         "systemctl is-enabled harden-scan.service"
chk "она следит за изменениями в UFW"          "systemctl is-active harden-scan.path"

echo
echo "=============================================================="
echo " НЕ ЗАКРЫВАЙТЕ это окно. Откройте новое и проверьте:"
echo "   1) вход по SSH:  ssh -p $(echo $SSH_PORTS | cut -d' ' -f1) root@IP_СЕРВЕРА"
echo "   2) клиенты подключаются, панель видит сервер"
echo " Затем выполните здесь:  fw-confirm"
echo " Если не подтвердить, через $ROLLBACK_MIN мин. защита отключится."
echo
echo " Кто забанен за сканирование:  harden-scan list"
echo " Снять бан:                    harden-scan unban АДРЕС"
echo " Копия старых настроек:        $BK"
echo "=============================================================="
