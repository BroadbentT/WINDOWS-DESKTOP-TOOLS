@echo off
title Localhost Enumeration
color 0A

echo ==================================================
echo          LOCALHOST ENUMERATION
echo ==================================================
echo.
pause

echo.
echo [1] COMPUTER INFORMATION
echo ==================================================
hostname
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"System Type"
echo.
pause

echo.
echo [2] CURRENT USER
echo ==================================================
whoami
echo.
pause

echo.
echo [3] NETWORK CONFIGURATION
echo ==================================================
ipconfig /all
echo.
pause

echo.
echo [4] ARP TABLE
echo ==================================================
arp -a
echo.
pause

echo.
echo [5] ACTIVE NETWORK CONNECTIONS
echo ==================================================
netstat -ano
echo.
pause

echo.
echo [6] LISTENING PORTS
echo ==================================================
netstat -ano | findstr LISTENING
echo.
pause

echo.
echo [7] ROUTING TABLE
echo ==================================================
route print
echo.
pause

echo.
echo [8] DNS CACHE
echo ==================================================
ipconfig /displaydns
echo.
pause

echo.
echo [9] RUNNING PROCESSES
echo ==================================================
tasklist
echo.
pause

echo.
echo [10] NETWORK INTERFACES
echo ==================================================
netsh interface show interface
echo.
pause

echo.
echo ==================================================
echo          ENUMERATION COMPLETE
echo ==================================================
echo.
pause

exit