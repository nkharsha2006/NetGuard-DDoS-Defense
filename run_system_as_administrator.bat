@echo off
:: ==============================================================================
:: NetGuard DDoS Protection System - Administrator Launcher
:: Automatically requests Administrator privileges to enable native OS firewall
:: rule enforcement (netsh advfirewall) and high-speed packet capture (Npcap).
:: ==============================================================================

:: Check for Administrator privileges
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [NETGUARD] Requesting Administrator elevation for native firewall control...
    powershell -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)

title NetGuard DDoS Protection - Elevated Engine
cd /d "%~dp0"
echo ============================================================================
echo      NETGUARD DDoS PROTECTION - ACTIVE FIREWALL & MITIGATION ENGINE
echo ============================================================================
echo [STATUS] Running with FULL ADMINISTRATOR PRIVILEGES.
echo [STATUS] Native Windows Firewall (netsh) enforcement: ACTIVE
echo [STATUS] Application WAF Filter: ACTIVE
echo.

:: 1. Start Live Packet Capture & Mitigation Daemon
echo [1/2] Starting Packet Capture Engine on Wi-Fi...
start "NetGuard Live Capture" cmd /k ".\.venv\Scripts\python.exe src/live_capture.py --interface Wi-Fi --protected-ip 192.168.0.143 --allowlist 192.168.0.1"

:: 2. Start Protected Backend & Web Application Server
echo [2/2] Starting Protected API & Web Server on 0.0.0.0:8000...
start "NetGuard API & WAF Server" cmd /k ".\.venv\Scripts\python.exe -m uvicorn main:app --app-dir dashboard-api --host 0.0.0.0 --port 8000 --reload"

echo.
echo All services launched!
echo Access the protected dashboard locally or on your network:
echo   - Local  : http://localhost:8000
echo   - Network: http://192.168.0.143:8000
echo ============================================================================
pause
