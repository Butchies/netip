@echo off
rem Baut IP-Monitor.exe (einmal ausfuehren, Python muss installiert sein)
cd /d "%~dp0"
py -m pip install --upgrade pyinstaller pystray pillow
py -m PyInstaller --onefile --noconsole --hidden-import pystray._win32 --name IP-Monitor --icon icon.ico --clean ip_monitor.py
echo.
echo Fertig: dist\IP-Monitor.exe
echo Installer (optional): Inno Setup installieren und installer.iss kompilieren
pause
