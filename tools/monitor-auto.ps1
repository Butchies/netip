# IP Monitor - Bildschirm-Automatik
# Laeuft EINMAL bei jedem Neustart.
# Echter Monitor da  -> virtueller Bildschirm AUS (echter wird bevorzugt)
# Kein echter Monitor -> virtueller Bildschirm AN (PC laeuft ohne Monitor mit Aufloesung)
$ErrorActionPreference = 'SilentlyContinue'
# Einmal pro Windows-Start: kurz warten, bis Windows die Monitore erkannt hat
Start-Sleep -Seconds 40
$log = Join-Path $env:ProgramData 'IP-Monitor-Bildschirm.log'
$anz = 2
try { $anz = [int](Get-Content (Join-Path $PSScriptRoot 'vdd-anzahl.txt') -ErrorAction Stop | Select-Object -First 1) } catch {}
& (Join-Path $PSScriptRoot 'vdd-monitore.ps1') -Anzahl $anz

function Ist-Virtuell($d) {
  $t = ($d.InstanceId + ' ' + $d.FriendlyName + ' ' + $d.HardwareID) -join ' '
  return ($t -match 'MTT|Virtual|IDD|VDD|Parsec|Dummy')
}

# Alle aktuell vorhandenen Monitore, die NICHT virtuell sind
$echte = @(Get-PnpDevice -Class Monitor -PresentOnly | Where-Object { -not (Ist-Virtuell $_) -and $_.Status -eq 'OK' })
# Virtuelle Grafikkarte(n)
$virt = @(Get-PnpDevice -Class Display | Where-Object { $_.FriendlyName -match 'Virtual Display|IddSample|MTT' -or $_.InstanceId -match 'ROOT\\DISPLAY|MTTVDD' })
if ($virt.Count -eq 0) { exit 0 }

$sollAus = ($echte.Count -gt 0)
foreach ($v in $virt) {
  $an = ($v.Status -eq 'OK')
  if ($sollAus -and $an) {
    Disable-PnpDevice -InstanceId $v.InstanceId -Confirm:$false
    Add-Content $log ((Get-Date -f 'dd.MM.yyyy HH:mm:ss') + '  Echter Monitor erkannt (' + $echte.Count + ') -> virtueller Bildschirm AUS')
  } elseif ((-not $sollAus) -and (-not $an)) {
    Enable-PnpDevice -InstanceId $v.InstanceId -Confirm:$false
    Add-Content $log ((Get-Date -f 'dd.MM.yyyy HH:mm:ss') + '  Kein echter Monitor -> virtueller Bildschirm AN')
  }
}
