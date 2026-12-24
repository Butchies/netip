# Laeuft mit Admin-Rechten (vom Installer gestartet)
param([string]$Ordner)
winget install --id=VirtualDrivers.Virtual-Display-Driver -e --silent --accept-package-agreements --accept-source-agreements
$skript = Join-Path $Ordner 'monitor-auto.ps1'
$aktion = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $skript + '"')
$t1 = New-ScheduledTaskTrigger -AtStartup
$t2 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
$rechte = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
Register-ScheduledTask -TaskName 'IPMonitor-Bildschirm-Auto' -Action $aktion -Trigger @($t1,$t2) -Principal $rechte -Force | Out-Null
