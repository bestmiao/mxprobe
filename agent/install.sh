#!/bin/sh
# One-click install: bash <(curl -fsSL PANEL/install.sh) TOKEN [服务器名称]
# Uninstall:       bash <(curl -fsSL PANEL/install.sh) uninstall
set -e
PANEL="${MXPROBE_PANEL:-__PANEL__}"
TOKEN="${1:-}"
NAME="${2:-}"

if [ "$TOKEN" = "uninstall" ]; then
  systemctl disable --now mxprobe 2>/dev/null || true
  rc-service mxprobe stop 2>/dev/null || true
  rc-update del mxprobe default 2>/dev/null || true
  rm -f /etc/systemd/system/mxprobe.service /etc/init.d/mxprobe \
        /usr/local/bin/mxprobe-agent.py /etc/mxprobe.conf /usr/local/bin/mxprobe
  rm -rf /var/lib/mxprobe
  systemctl daemon-reload 2>/dev/null || true
  echo "mxprobe 已卸载"
  exit 0
fi

[ -n "$TOKEN" ] || { echo "用法: bash <(curl -fsSL $PANEL/install.sh) 令牌 [服务器名称]"; exit 1; }
[ "$(id -u)" = "0" ] || { echo "请用 root 运行"; exit 1; }

if ! command -v python3 >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq python3 curl iputils-ping
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache python3 curl iputils
  elif command -v yum >/dev/null 2>&1; then yum install -y python3 curl iputils
  else echo "找不到包管理器，请先装 python3"; exit 1; fi
fi
if ! command -v ping >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq iputils-ping || true
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache iputils || true
  elif command -v yum >/dev/null 2>&1; then yum install -y iputils || true; fi
fi
command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || { echo "需要 curl 或 wget"; exit 1; }
if ! command -v traceroute >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq traceroute || true
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache traceroute || true
  elif command -v yum >/dev/null 2>&1; then yum install -y traceroute || true; fi
fi

dl() { if if ! command -v ping >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq iputils-ping || true
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache iputils || true
  elif command -v yum >/dev/null 2>&1; then yum install -y iputils || true; fi
fi
command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"; else wget -qO "$2" "$1"; fi; }
dl "$PANEL/agent.py" /usr/local/bin/mxprobe-agent.py
chmod +x /usr/local/bin/mxprobe-agent.py
printf 'PANEL=%s\nTOKEN=%s\nNAME=%s\n' "$PANEL" "$TOKEN" "$NAME" > /etc/mxprobe.conf
chmod 600 /etc/mxprobe.conf

cat > /usr/local/bin/mxprobe <<'EOF'
#!/bin/sh
case "$1" in
  status) systemctl status mxprobe 2>/dev/null || rc-service mxprobe status ;;
  restart) systemctl restart mxprobe 2>/dev/null || rc-service mxprobe restart ;;
  log) journalctl -u mxprobe -f 2>/dev/null || tail -f /var/log/mxprobe.log ;;
  *) echo "mxprobe status|restart|log" ;;
esac
EOF
chmod +x /usr/local/bin/mxprobe

if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/mxprobe.service <<'EOF'
[Unit]
Description=MX Probe Agent
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/bin/env python3 /usr/local/bin/mxprobe-agent.py
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable mxprobe
  systemctl restart mxprobe
elif command -v rc-service >/dev/null 2>&1; then
  cat > /etc/init.d/mxprobe <<'EOF'
#!/sbin/openrc-run
name="mxprobe"
command="/usr/bin/env"
command_args="python3 /usr/local/bin/mxprobe-agent.py"
command_background=true
pidfile="/run/mxprobe.pid"
output_log="/var/log/mxprobe.log"
error_log="/var/log/mxprobe.log"
depend() { need net; }
EOF
  chmod +x /etc/init.d/mxprobe
  rc-update add mxprobe default
  rc-service mxprobe restart
else
  nohup python3 /usr/local/bin/mxprobe-agent.py >/var/log/mxprobe.log 2>&1 &
fi
echo "安装完成，探针面板里即可看到这台服务器。mxprobe status 查看状态。"
