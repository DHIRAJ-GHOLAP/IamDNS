#!/bin/bash

# IamDNS - Dashboard Starter Script
# ─────────────────────────────────────────────────────────

# ANSI Colors
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
GREEN='\033[0;32m'
RESET='\033[0m'

echo -e "${CYAN}"
echo ' ___               ____  _   _ ____  '
echo '|_ _| __ _ _ __ |  _ \| \ | / ___| '
echo ' | | / _` | '"'"'_ \| | | |  \| \___ \ '
echo ' | || (_| | | | | |_| | |\  |___) |'
echo '|___|\__,_|_| |_|____/|_| \_|____/ '
echo '  Web Control Interface — Starting...'
echo -e "${RESET}"

# Check for Python 3
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}[ERROR] python3 is not installed.${RESET}"
    exit 1
fi

# Check for dependencies
echo -e "${YELLOW}[*] Validating dependencies for root user...${RESET}"
sudo $(which python3) -c "import flask, flask_socketio, eventlet, scapy" 2>/dev/null
if [ $? -ne 0 ]; then
    echo -e "${YELLOW}[!] Some dependencies are missing in the root environment. Installing...${RESET}"
    sudo $(which python3) -m pip install -r requirements.txt --break-system-packages
fi

# Inform about port
echo -e "${GREEN}[+] Dashboard will be available at: http://localhost:5000${RESET}"

# Run with sudo (required for Scapy raw sockets)
echo -e "${CYAN}[*] Starting server with sudo...${RESET}"
sudo $(which python3) server.py --host 0.0.0.0 --port 5000
