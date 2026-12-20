#!/bin/sh
# Установка SysAudit.
#   ./install.sh            — зависимости для текущего пользователя (запуск из этой папки)
#   sudo ./install.sh --system  — установка в /opt/sysaudit + служба systemd
set -e
DIR=$(cd "$(dirname "$0")" && pwd)

install_deps() {
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get install -y python3 python3-pyqt5 python3-psutil python3-matplotlib libnotify-bin || true
    elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y python3 python3-qt5 python3-psutil python3-matplotlib libnotify || true
    elif command -v pacman >/dev/null 2>&1; then
        sudo pacman -S --needed --noconfirm python python-pyqt5 python-psutil python-matplotlib libnotify || true
    fi
    python3 -c "import PyQt5, psutil, matplotlib" 2>/dev/null || \
        python3 -m pip install --user -r "$DIR/requirements.txt"
}

if [ "$1" = "--system" ]; then
    [ "$(id -u)" -eq 0 ] || { echo "Нужен root: sudo $0 --system"; exit 1; }
    install_deps
    id sysaudit >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin sysaudit
    getent group systemd-journal >/dev/null && usermod -aG systemd-journal sysaudit
    getent group adm >/dev/null && usermod -aG adm sysaudit
    mkdir -p /opt/sysaudit /var/lib/sysaudit
    cp -r "$DIR/sysaudit" "$DIR/scripts" "$DIR/README.md" /opt/sysaudit/
    chown -R root:root /opt/sysaudit && chmod -R go-w /opt/sysaudit
    chown sysaudit:sysaudit /var/lib/sysaudit && chmod 700 /var/lib/sysaudit
    cp "$DIR/packaging/sysaudit.service" /etc/systemd/system/
    install -m 755 "$DIR/packaging/sysaudit-gui" /usr/local/bin/sysaudit-gui
    install -m 644 "$DIR/packaging/sysaudit.desktop" /usr/share/applications/sysaudit.desktop
    systemctl daemon-reload
    systemctl enable --now sysaudit.service
    echo "Готово. Служба: systemctl status sysaudit; интерфейс: sysaudit-gui (или меню приложений)."
else
    install_deps
    echo "Готово. Запуск интерфейса: python3 -m sysaudit (из папки $DIR)"
fi
