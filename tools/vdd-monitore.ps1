# IP Monitor - Anzahl der virtuellen Bildschirme einstellen (Standard 2)
# Schreibt <monitors><count> in C:\VirtualDisplayDriver\vdd_settings.xml und startet den Treiber neu, wenn er gerade an ist.
param([int]$Anzahl = 2)
$ErrorActionPreference = 'SilentlyContinue'
$datei = 'C:\VirtualDisplayDriver\vdd_settings.xml'
$log = Join-Path $env:ProgramData 'IP-Monitor-Bildschirm.log'
if (-not (Test-Path $datei)) { exit 1 }
[xml]$xml = Get-Content $datei -Raw -Encoding UTF8
$wurzel = $xml.vdd_settings
if (-not $wurzel) { exit 1 }
$m = $wurzel.monitors
if (-not $m) {
  $m = $xml.CreateElement('monitors')
  $c = $xml.CreateElement('count')
  $m.AppendChild($c) | Out-Null
  $wurzel.PrependChild($m) | Out-Null
}
if ([int]$m.count -eq $Anzahl) { exit 0 }
Copy-Item $datei ($datei + '.bak') -Force
$m.count = [string]$Anzahl
$xml.Save($datei)
Add-Content $log ((Get-Date -f 'dd.MM.yyyy HH:mm:ss') + '  Virtuelle Bildschirme: ' + $Anzahl)
# Treiber neu starten, damit die neue Anzahl gilt (nur wenn er gerade an ist; ist er aus, gilt sie beim naechsten Einschalten)
$virt = @(Get-PnpDevice -Class Display | Where-Object { $_.Status -eq 'OK' -and ($_.FriendlyName -match 'Virtual Display|IddSample|MTT' -or $_.InstanceId -match 'ROOT\\DISPLAY|MTTVDD') })
foreach ($v in $virt) {
  Disable-PnpDevice -InstanceId $v.InstanceId -Confirm:$false
  Start-Sleep -Seconds 2
  Enable-PnpDevice -InstanceId $v.InstanceId -Confirm:$false
}
