#!/usr/bin/env bash
# Весь обычный DNS (порт 53) из туннеля выходной ноды отправляет в AdGuard Home.
# Правило переживает перезагрузку сервера и перезапуск выходной ноды:
# таймер раз в минуту проверяет его и при необходимости возвращает.
# Запускать под root на ВЫХОДНОМ сервере. Повторный запуск безопасен.
set -u

AG=172.29.172.253    # AdGuard Home в режиме «Рядом с AmneziaDNS»
C=amnezia-exit       # контейнер выходной ноды
IF=transit0          # интерфейс туннеля внутри контейнера

CHECK=/usr/local/sbin/dns2adguard.sh
SERVICE=/etc/systemd/system/dns2adguard.service
TIMER=/etc/systemd/system/dns2adguard.timer

die() { echo "ОШИБКА: $*" >&2; exit 1; }

running() { [ "$(docker inspect -f '{{.State.Running}}' "$C" 2>/dev/null)" = "true" ]; }

# rule -C|-D udp|tcp  — проверить или удалить правило
rule() {
    docker exec "$C" iptables -t nat "$1" PREROUTING -i "$IF" -p "$2" --dport 53 \
        -j DNAT --to-destination "$AG:53" 2>/dev/null
}

write_files() {
    mkdir -p "${CHECK%/*}"

    # эту проверку запускает таймер
    cat > "$CHECK" <<EOF
#!/bin/sh
# Создано скриптом dns2adguard. Если AdGuard не отвечает, правило снимается.
docker exec $C sh -c '
AG=$AG
if timeout 8 nslookup -type=a google.com \$AG >/dev/null 2>&1; then ON=1; else ON=0; fi
for p in udp tcp; do
  r="PREROUTING -i $IF -p \$p --dport 53 -j DNAT --to-destination \$AG:53"
  if iptables -t nat -C \$r 2>/dev/null; then HAS=1; else HAS=0; fi
  [ \$ON = \$HAS ] && continue
  if [ \$ON = 1 ]; then iptables -t nat -A \$r; else iptables -t nat -D \$r; fi
  conntrack -D -p \$p --dport 53 >/dev/null 2>&1
done
exit 0
'
EOF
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
    if rule -C udp && rule -C tcp; then
        echo "ГОТОВО: DNS идёт в AdGuard Home."
        echo "После перезагрузки или перезапуска выходной ноды правило вернётся само (до 1-2 минут)."
    else
        echo "Установлено, но ПОКА НЕ РАБОТАЕТ: AdGuard Home не отвечает на $AG."
        echo "Проверьте: AdGuard установлен «Рядом с AmneziaDNS» и мастер настройки пройден."
        echo "Когда AdGuard заработает, правило включится само в течение минуты."
    fi
}

remove_all() {
    local p
    # сначала таймер, иначе он вернёт правило
    systemctl disable --now dns2adguard.timer >/dev/null 2>&1
    systemctl stop dns2adguard.service >/dev/null 2>&1
    rm -f "$TIMER" "$SERVICE" "$CHECK"
    systemctl daemon-reload
    if running; then
        for p in udp tcp; do
            while rule -D "$p"; do :; done
            docker exec "$C" conntrack -D -p "$p" --dport 53 >/dev/null 2>&1
            rule -C "$p" && die "правило ($p) удалить не удалось."
        done
    else
        echo "Контейнер $C не запущен, значит, правил в нём нет."
    fi
    echo "ГОТОВО: правило и таймер удалены."
}

[ "$(id -u)" -eq 0 ] || die "запустите под root."

echo "DNS из туннеля -> AdGuard Home ($AG), с автовосстановлением"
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
