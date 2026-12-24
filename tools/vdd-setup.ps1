# Laeuft mit Admin-Rechten (vom Installer gestartet)
param([string]$Ordner)
winget install --id=VirtualDrivers.Virtual-Display-Driver -e --silent --accept-package-agreements --accept-source-agreements
$skript = Join-Path $Ordner 'monitor-auto.ps1'
$aktion = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $skript + '"')
$t1 = New-ScheduledTaskTrigger -AtStartup
$rechte = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
Register-ScheduledTask -TaskName 'IPMonitor-Bildschirm-Auto' -Action $aktion -Trigger $t1 -Principal $rechte -Force | Out-Null
Start-ScheduledTask -TaskName 'IPMonitor-Bildschirm-Auto'
