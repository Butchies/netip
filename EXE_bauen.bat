@echo off
rem Baut IP-Monitor.exe (einmal ausfuehren, Python muss installiert sein)
cd /d "%~dp0"
py -m pip install --upgrade pyinstaller customtkinter pystray pillow bleak
py -m PyInstaller --onefile --noconsole --name IP-Monitor --icon icon.ico --collect-all customtkinter --collect-submodules bleak --collect-submodules winrt --hidden-import pystray._win32 --hidden-import PIL._tkinter_finder --add-data "icon.ico;." --clean ip_monitor.py
echo.
echo Fertig: dist\IP-Monitor.exe
echo Installer (optional): Inno Setup installieren und installer.iss kompilieren
pause
