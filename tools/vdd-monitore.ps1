# IP Monitor - virtuelle Bildschirme: nur die Anzahl (<count>) wird geaendert, Aufloesungen/Hz bleiben wie vom Treiber vorgegeben
# Schreibt C:\VirtualDisplayDriver\vdd_settings.xml und startet den Treiber neu, wenn sich etwas geaendert hat.
param([int]$Anzahl = 2, [switch]$Neustart)
$ErrorActionPreference = 'SilentlyContinue'
$datei = 'C:\VirtualDisplayDriver\vdd_settings.xml'
$log = Join-Path $env:ProgramData 'IP-Monitor-Bildschirm.log'
if (-not (Test-Path $datei)) { exit 1 }
[xml]$xml = Get-Content $datei -Raw -Encoding UTF8
$w = $xml.vdd_settings
if (-not $w) { exit 1 }
$geaendert = $false

# 1) Anzahl
$m = $w.monitors
if (-not $m) {
  $m = $xml.CreateElement('monitors'); $c = $xml.CreateElement('count'); $m.AppendChild($c) | Out-Null
  $w.PrependChild($m) | Out-Null
}
if ([int]$m.count -ne $Anzahl) { $m.count = [string]$Anzahl; $geaendert = $true }

if (-not $geaendert -and -not $Neustart) { exit 0 }
if ($geaendert) {
  if (-not (Test-Path ($datei + '.bak'))) { Copy-Item $datei ($datei + '.bak') -Force }
  $xml.Save($datei)
}
Add-Content $log ((Get-Date -f 'dd.MM.yyyy HH:mm:ss') + '  Virtuelle Bildschirme: ' + $Anzahl + '')
function Virtuelle { @(Get-PnpDevice -Class Display | Where-Object { $_.FriendlyName -match 'Virtual Display|IddSample|MTT' -or $_.InstanceId -match 'ROOT\\DISPLAY|MTTVDD' }) }
function Zaehle { @(Get-PnpDevice -Class Monitor -PresentOnly | Where-Object { $_.Status -eq 'OK' -and (($_.InstanceId + ' ' + $_.FriendlyName + ' ' + ($_.HardwareID -join ' ')) -match 'MTT|Virtual|IDD|VDD') }).Count }
$virt = @(Virtuelle | Where-Object { $_.Status -eq 'OK' })
if ($virt.Count -eq 0) { exit 0 }      # Treiber ist aus (echter Monitor da): gilt beim naechsten Einschalten
foreach ($v in $virt) {
  Disable-PnpDevice -InstanceId $v.InstanceId -Confirm:$false
  Start-Sleep -Seconds 3
  Enable-PnpDevice -InstanceId $v.InstanceId -Confirm:$false
}
Start-Sleep -Seconds 6
$n = Zaehle
if ($n -lt $Anzahl) {       # zweiter Versuch: Geraet hart neu starten
  foreach ($v in (Virtuelle)) { pnputil /restart-device "$($v.InstanceId)" | Out-Null }
  Start-Sleep -Seconds 8
  $n = Zaehle
}
Add-Content $log ((Get-Date -f 'dd.MM.yyyy HH:mm:ss') + '  Virtuelle Monitore erkannt: ' + $n + ' von ' + $Anzahl)
