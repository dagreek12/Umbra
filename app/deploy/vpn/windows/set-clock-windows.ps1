# Has Windows set this computer's clock from its own time server ("Find the problem" on the VPN page).
# Nothing about which server that is gets changed.
$ErrorActionPreference = 'Stop'
trap { Write-Host ('The clock could not be set: ' + ($_.Exception.Message -replace '\s+', ' ')); exit 1 }
$s = Get-Service w32time
if ($s.StartType -eq 'Disabled') { Set-Service w32time -StartupType Manual }
if ($s.Status -ne 'Running') { Start-Service w32time }
for ($i = 0; $i -lt 4; $i++) {
  & "$env:windir\System32\w32tm.exe" /resync /force | Out-Null
  if ($LASTEXITCODE -eq 0) { Write-Host 'The clock was set.'; exit 0 }
  Start-Sleep -Seconds 3
}
throw 'the time server did not answer. Open Settings > Time & language > Date & time, and press "Sync now"'
