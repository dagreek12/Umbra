# Removes the Umbra VPN helper: its service, its tunnel, its firewall rules and its folder.
# In an administrator PowerShell: powershell -ExecutionPolicy Bypass -File uninstall-helper-windows.ps1
$ErrorActionPreference = 'Stop'
$name = 'UmbraVpnHelper'
if (Get-Service $name -ErrorAction SilentlyContinue) {
  # tell it to turn everything off first: a kill switch would otherwise stay until the next restart
  try {
    $p = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'umbra-vpn', 'InOut')
    $p.Connect(5000)
    $b = [Text.Encoding]::UTF8.GetBytes('{"op":"down","disarm":true}' + "`n")
    $p.Write($b, 0, $b.Length); $p.Flush()
    (New-Object IO.StreamReader($p)).ReadLine() | Out-Null
    $p.Dispose()
  } catch { Write-Host "The helper did not answer: if the internet stays blocked, restart the computer." }
  Stop-Service $name -Force
  & sc.exe delete $name | Out-Null
}
Remove-Item -Recurse -Force "$env:ProgramFiles\Umbra VPN" -ErrorAction SilentlyContinue
Write-Host 'Umbra VPN helper removed.'
