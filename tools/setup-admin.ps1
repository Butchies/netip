# Laeuft mit Administrator-Rechten (vom Installer gestartet, mit Windows-Bestaetigung)
param([string]$Ordner, [int]$Vdd = 0, [int]$Monitore = 2, [int]$Pcs = 0, [string]$Benutzer = "")
$ErrorActionPreference = 'Continue'
$log = Join-Path $env:ProgramData 'IP-Monitor-Installation.log'
function L($t) { Add-Content $log ((Get-Date -f 'dd.MM.yyyy HH:mm:ss') + '  ' + $t) }

if ($Vdd -eq 1) {
  # virtueller Bildschirm + Automatik (einmal pro Neustart)
  L 'Virtual Display Driver wird installiert'
  winget install --id=VirtualDrivers.Virtual-Display-Driver -e --silent --accept-package-agreements --accept-source-agreements 2>&1 | ForEach-Object { L $_ }
  Start-Sleep -Seconds 5
  Set-Content (Join-Path $Ordner 'vdd-anzahl.txt') $Monitore
  & (Join-Path $Ordner 'vdd-monitore.ps1') -Anzahl $Monitore -Neustart
  $skript = Join-Path $Ordner 'monitor-auto.ps1'
  $aktion = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $skript + '"')
  $rechte = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
  Register-ScheduledTask -TaskName 'IPMonitor-Bildschirm-Auto' -Action $aktion -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $rechte -Force | Out-Null
  Start-ScheduledTask -TaskName 'IPMonitor-Bildschirm-Auto'
}

if ($Pcs -eq 1) {
  # PC Steuerung: Firewall nur fuer das eigene Heimnetz, Start bei der Anmeldung mit Administrator-Rechten
  L 'PC Steuerung wird eingerichtet'
  Remove-NetFirewallRule -DisplayName 'PC Steuerung' -ErrorAction SilentlyContinue
  New-NetFirewallRule -DisplayName 'PC Steuerung' -Direction Inbound -Protocol TCP -LocalPort 8770 -RemoteAddress LocalSubnet -Action Allow -Profile Any | Out-Null
  $exe = Join-Path $Ordner 'PC-Steuerung.exe'
  $aktion = New-ScheduledTaskAction -Execute $exe -Argument '--still'
  $trigger = New-ScheduledTaskTrigger -AtLogOn -User $Benutzer
  $rechte = New-ScheduledTaskPrincipal -UserId $Benutzer -LogonType Interactive -RunLevel Highest
  $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
  Register-ScheduledTask -TaskName 'PC-Steuerung' -Action $aktion -Trigger $trigger -Principal $rechte -Settings $set -Force | Out-Null
  Stop-Process -Name 'PC-Steuerung' -Force -ErrorAction SilentlyContinue
  Start-ScheduledTask -TaskName 'PC-Steuerung'
}
L 'fertig'
