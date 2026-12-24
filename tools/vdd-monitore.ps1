# IP Monitor - virtuelle Bildschirme: Anzahl (Standard 2) und leichte Modi (nur 60 Hz, bis 1920x1080) fuer fluessiges Chrome Remote Desktop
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

# 2) nur 60 Hz (global)
$g = $w.global
if (-not $g) { $g = $xml.CreateElement('global'); $w.AppendChild($g) | Out-Null }
$raten = @($g.SelectNodes('g_refresh_rate'))
if ($raten.Count -ne 1 -or $raten[0].InnerText -ne '60') {
  foreach ($r in $raten) { $g.RemoveChild($r) | Out-Null }
  $n = $xml.CreateElement('g_refresh_rate'); $n.InnerText = '60'; $g.AppendChild($n) | Out-Null
  $geaendert = $true
}

# 3) Aufloesungen: 1920x1080, 1600x900, 1280x720 mit 60 Hz (4K/hohe Hz machen Fernzugriff traege)
$res = $w.resolutions
if (-not $res) { $res = $xml.CreateElement('resolutions'); $w.AppendChild($res) | Out-Null }
$soll = '1920x1080x60,1600x900x60,1280x720x60'
$ist = (@($res.SelectNodes('resolution')) | ForEach-Object { "$($_.width)x$($_.height)x$($_.refresh_rate)" }) -join ','
if ($ist -ne $soll) {
  $res.RemoveAll()
  foreach ($e in @(@(1920,1080), @(1600,900), @(1280,720))) {
    $r = $xml.CreateElement('resolution')
    foreach ($p in @(@('width',$e[0]), @('height',$e[1]), @('refresh_rate',60))) {
      $x = $xml.CreateElement($p[0]); $x.InnerText = [string]$p[1]; $r.AppendChild($x) | Out-Null
    }
    $res.AppendChild($r) | Out-Null
  }
  $geaendert = $true
}

if (-not $geaendert -and -not $Neustart) { exit 0 }
if ($geaendert) {
  if (-not (Test-Path ($datei + '.bak'))) { Copy-Item $datei ($datei + '.bak') -Force }
  $xml.Save($datei)
}
Add-Content $log ((Get-Date -f 'dd.MM.yyyy HH:mm:ss') + '  Virtuelle Bildschirme: ' + $Anzahl + ' (60 Hz, max. 1080p)')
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
