#!/usr/bin/env bash
# adguard.sh: весь обычный DNS (порт 53) из туннеля выходной ноды идёт в AdGuard Home.
# IPv4 работает сразу. IPv6 включается сам, когда у туннеля появляется IPv6-адрес.
# Правила переживают перезагрузку сервера и перезапуск выходной ноды:
# таймер раз в минуту проверяет их и при необходимости возвращает.
# Запускать под root на ВЫХОДНОМ сервере. Повторный запуск безопасен.
set -u

AG=172.29.172.253          # AdGuard Home в режиме «Рядом с AmneziaDNS»
AGC=amnezia-adguard        # контейнер AdGuard Home
C=amnezia-exit             # контейнер выходной ноды
IF=transit0                # интерфейс туннеля внутри контейнера

# IPv6: прямое соединение «выходная нода - AdGuard» (сети Docker не меняются)
LINK=agdns6                # имя интерфейса на обоих концах
EX6=fd53:ad6:53::2         # конец в выходной ноде
AG6=fd53:ad6:53::53        # конец в AdGuard Home

CHECK=/usr/local/sbin/dns2adguard.sh
SERVICE=/etc/systemd/system/dns2adguard.service
TIMER=/etc/systemd/system/dns2adguard.timer

die() { echo "ОШИБКА: $*" >&2; exit 1; }

running() { [ "$(docker inspect -f '{{.State.Running}}' "$C" 2>/dev/null)" = "true" ]; }

has_v6() { docker exec "$C" ip -6 addr show dev "$IF" 2>/dev/null | grep 'inet6 ' | grep -qv 'inet6 fe80'; }

# rule iptables|ip6tables АДРЕС udp|tcp  — стоит ли перенаправление
rule() {
    docker exec "$C" "$1" -t nat -C PREROUTING -i "$IF" -p "$3" --dport 53 \
        -j DNAT --to-destination "$2" 2>/dev/null
}

write_files() {
    mkdir -p "${CHECK%/*}"

    # эту проверку запускает таймер
    {
        echo '#!/bin/sh'
        echo '# Создано скриптом adguard.sh. Если AdGuard не отвечает, перенаправление снимается.'
        printf '%s=%s\n' C "$C" AGC "$AGC" IF "$IF" AG "$AG" LINK "$LINK" EX6 "$EX6" AG6 "$AG6"
        cat <<'EOF'

# ---------- IPv4 ----------
docker exec -i "$C" sh -s -- "$AG" "$IF" <<'IN'
set -f
AG=$1; IF=$2
if timeout 8 nslookup -type=a google.com $AG >/dev/null 2>&1; then ON=1; else ON=0; fi
for p in udp tcp; do
  r="PREROUTING -i $IF -p $p --dport 53 -j DNAT --to-destination $AG:53"
  if iptables -t nat -C $r 2>/dev/null; then HAS=1; else HAS=0; fi
  [ $ON = $HAS ] && continue
  if [ $ON = 1 ]; then iptables -t nat -A $r; else iptables -t nat -D $r; fi
  conntrack -D -p $p --dport 53 >/dev/null 2>&1
done
exit 0
IN

# ---------- IPv6 ----------
# Работает, только когда у туннеля есть IPv6-адрес. Без него ничего не меняется.
pid() { docker inspect -f '{{if .State.Running}}{{.State.Pid}}{{end}}' "$1" 2>/dev/null; }
end_up() {  # end_up PID АДРЕС
  nsenter -t "$1" -n sysctl -qw "net.ipv6.conf.$LINK.disable_ipv6=0"
  nsenter -t "$1" -n ip link set "$LINK" up
  nsenter -t "$1" -n ip -6 addr replace "$2/64" dev "$LINK" nodad
}
MODE=off
P1=$(pid "$C"); P2=$(pid "$AGC")
if [ -n "$P1" ] && [ -n "$P2" ] \
   && docker exec "$C" ip -6 addr show dev "$IF" 2>/dev/null | grep 'inet6 ' | grep -qv 'inet6 fe80'; then
  modprobe ip6table_nat 2>/dev/null
  # после перезапуска любого из контейнеров соединение пропадает - создаём заново
  if ! nsenter -t "$P1" -n ip link show "$LINK" >/dev/null 2>&1 \
     || ! nsenter -t "$P2" -n ip link show "$LINK" >/dev/null 2>&1; then
    nsenter -t "$P1" -n ip link del "$LINK" 2>/dev/null
    nsenter -t "$P2" -n ip link del "$LINK" 2>/dev/null
    ip link add "$LINK" netns "$P1" type veth peer name "$LINK" netns "$P2"
  fi
  end_up "$P1" "$EX6" && end_up "$P2" "$AG6" && MODE=on
fi

docker exec -i "$C" sh -s -- "$MODE" "$AG6" "$IF" <<'IN'
set -f
MODE=$1; A6=$2; IF=$3
command -v ip6tables >/dev/null 2>&1 || exit 0
ON=0
if [ $MODE = on ]; then
  sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1
  timeout 8 nslookup -type=a google.com $A6 >/dev/null 2>&1 && ON=1
fi
for p in udp tcp; do
  r="PREROUTING -i $IF -p $p --dport 53 -j DNAT --to-destination [$A6]:53"
  m="POSTROUTING -d $A6/128 -p $p --dport 53 -j MASQUERADE"
  if [ $MODE = on ]; then ip6tables -t nat -C $m 2>/dev/null || ip6tables -t nat -A $m; fi
  if ip6tables -t nat -C $r 2>/dev/null; then HAS=1; else HAS=0; fi
  [ $ON = $HAS ] && continue
  if [ $ON = 1 ]; then ip6tables -t nat -A $r; else ip6tables -t nat -D $r; fi
  conntrack -D -f ipv6 -p $p --dport 53 >/dev/null 2>&1
done
exit 0
IN
exit 0
EOF
    } > "$CHECK"
    chmod 755 "$CHECK"

    cat > "$SERVICE" <<EOF
[Unit]
Description=DNS from tunnel to AdGuard Home
After=docker.service

[Service]
Type=oneshot
ExecStart=$CHECK
EOF

    cat > "$TIMER" <<EOF
[Unit]
Description=Check DNS redirect every minute

[Timer]
OnBootSec=30s
OnUnitActiveSec=1min
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
}

install_all() {
    running || die "контейнер $C не запущен. Это точно выходной сервер? Ничего не изменено."
    write_files
    systemctl daemon-reload
    systemctl enable --now dns2adguard.timer >/dev/null 2>&1 \
        || die "не удалось включить таймер. Проверьте: systemctl status dns2adguard.timer"
    systemctl start dns2adguard.service \
        || die "проверка не запустилась. Смотрите: journalctl -u dns2adguard -n 20"
    echo
    if rule iptables "$AG:53" udp && rule iptables "$AG:53" tcp; then
        echo "ГОТОВО (IPv4): DNS идёт в AdGuard Home."
        echo "После перезагрузки или перезапуска выходной ноды правило вернётся само (до 1-2 минут)."
    else
        echo "Установлено, но ПОКА НЕ РАБОТАЕТ: AdGuard Home не отвечает на $AG."
        echo "Проверьте: AdGuard установлен «Рядом с AmneziaDNS» и мастер настройки пройден."
        echo "Когда AdGuard заработает, правило включится само в течение минуты."
    fi
    if ! has_v6; then
        echo "IPv6: у туннеля пока нет IPv6-адреса. Когда появится, перехват включится сам."
    elif rule ip6tables "[$AG6]:53" udp && rule ip6tables "[$AG6]:53" tcp; then
        echo "ГОТОВО (IPv6): DNS по IPv6 тоже идёт в AdGuard Home."
    else
        echo "IPv6: у туннеля он есть, но перехват не включился."
        echo "Проверьте: в AdGuard Home DNS слушает «Все интерфейсы». Затем: journalctl -u dns2adguard -n 20"
    fi
}

remove_all() {
    local p pid1
    # сначала таймер, иначе он вернёт правила
    systemctl disable --now dns2adguard.timer >/dev/null 2>&1
    systemctl stop dns2adguard.service >/dev/null 2>&1
    rm -f "$TIMER" "$SERVICE" "$CHECK"
    systemctl daemon-reload
    if running; then
        for p in udp tcp; do
            while docker exec "$C" iptables -t nat -D PREROUTING -i "$IF" -p "$p" --dport 53 \
                      -j DNAT --to-destination "$AG:53" 2>/dev/null; do :; done
            while docker exec "$C" ip6tables -t nat -D PREROUTING -i "$IF" -p "$p" --dport 53 \
                      -j DNAT --to-destination "[$AG6]:53" 2>/dev/null; do :; done
            docker exec "$C" ip6tables -t nat -D POSTROUTING -d "$AG6/128" -p "$p" --dport 53 -j MASQUERADE 2>/dev/null
            docker exec "$C" conntrack -D -p "$p" --dport 53 >/dev/null 2>&1
            rule iptables "$AG:53" "$p" && die "правило ($p) удалить не удалось."
        done
        pid1=$(docker inspect -f '{{.State.Pid}}' "$C")
        nsenter -t "$pid1" -n ip link del "$LINK" 2>/dev/null   # второй конец пропадёт сам
    else
        echo "Контейнер $C не запущен, значит, правил в нём нет."
    fi
    echo "ГОТОВО: правила и таймер удалены."
}

[ "$(id -u)" -eq 0 ] || die "запустите под root."
command -v docker >/dev/null 2>&1 || die "Docker не найден. Это точно выходной сервер?"

echo "DNS из туннеля -> AdGuard Home ($AG), IPv4 и IPv6, с автовосстановлением"
echo "  1) установить"
echo "  2) удалить"
choice=""
read -rp "Введите 1 или 2: " choice </dev/tty || echo

case "$choice" in
    1) install_all ;;
    2) remove_all ;;
    *)
        echo "Нужно ввести 1 или 2. Ничего не изменено."
        exit 1
        ;;
esac
