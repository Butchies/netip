@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo IP Monitor auf dem NAS einrichten
echo.
set /p NAS=IP-Adresse des NAS (z. B. 192.168.178.50): 
set /p USR=Benutzer (Enter = sshd): 
if "%USR%"=="" set USR=sshd
echo.
echo Gleich wird das Passwort des NAS-Benutzers abgefragt (einmal). Beim Tippen erscheint nichts, das ist normal.
echo.
ssh -o StrictHostKeyChecking=accept-new %USR%@%NAS% "cat > /tmp/ipmonitor-nas.tar.gz && tar -xzf /tmp/ipmonitor-nas.tar.gz -C /tmp ipmonitor/einrichten.sh && sh /tmp/ipmonitor/einrichten.sh" < ipmonitor-nas-ordner.tar.gz
echo.
echo Fertig. Oeffne jetzt im Browser: http://%NAS%:8766/  und lege den Zugangscode fest.
pause
