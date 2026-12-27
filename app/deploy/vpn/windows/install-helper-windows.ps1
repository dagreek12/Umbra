# Installs the Umbra VPN helper as a Windows service.
# The app runs this for you with an administrator prompt. By hand, in an administrator PowerShell:
#   powershell -ExecutionPolicy Bypass -File install-helper-windows.ps1 <your user SID: whoami /user>
# It compiles UmbraVpnHelper.cs, which lies next to this script, with the C# compiler that is part of Windows.
# -Fresh: what an earlier helper left (its settings, a tunnel, a kill switch) goes first. For the VPN page's
# "Reinstall VPN helper"; an update keeps the kill switch on instead.
param([Parameter(Mandatory = $true)][ValidatePattern('^S-1-5-21(-\d{1,10}){4}$')][string]$UserSid, [switch]$Fresh)
$ErrorActionPreference = 'Stop'
# (whatever goes wrong is said in one line: the app shows the last line of this)
trap { Write-Host ('The VPN helper could not be installed: ' + ($_.Exception.Message -replace '\s+', ' ')); exit 1 }

# What stands behind a Windows error number, in words a person can act on.
function Reason([int]$code) {
  $what = switch ($code) {
    { $_ -in 225, 226 } { "Windows Security (or another antivirus) blocked Umbra's helper. Look in Windows Security > Virus & threat protection > Protection history" }
    { $_ -in 2, 3 } { "the helper's program is gone right after it was made: an antivirus has probably removed it. Look in Windows Security > Virus & threat protection > Protection history" }
    { $_ -in 4551, 577, 1260 } { "Windows does not let programs without a signature run here (Smart App Control, or a rule of this computer's administrator). Umbra's Windows programs are not signed yet" }
    5 { 'Windows refused access to the helper. An antivirus or a rule of this computer''s administrator can do that' }
    1053 { 'the helper took too long to start. Restart the computer and try again' }
    1058 { "the service was switched off (disabled) on this computer" }
    1072 { 'an earlier helper is still being removed. Restart the computer and try again' }
    default { ([ComponentModel.Win32Exception]$code).Message }
  }
  "$what (Windows error $code)"
}
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Run this as administrator.'; exit 3 }
if (-not (Test-Path "$env:ProgramFiles\WireGuard\wireguard.exe")) {
  Write-Host 'WireGuard for Windows is missing. Install it first from https://www.wireguard.com/install/'; exit 2
}
$name = 'UmbraVpnHelper'
$dir = "$env:ProgramFiles\Umbra VPN"
$fw = "$env:windir\Microsoft.NET\Framework64\v4.0.30319"
if (-not (Test-Path "$fw\csc.exe")) { Write-Host 'The .NET Framework 4 compiler is missing from this Windows.'; exit 4 }

if ($Fresh -and (Get-Service $name -ErrorAction SilentlyContinue).Status -eq 'Running') {
  # (it takes its firewall rules and its tunnel away itself, if it still answers)
  try {
    $p = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'umbra-vpn', 'InOut', 'Asynchronous')
    $p.Connect(5000)
    $b = [Text.Encoding]::UTF8.GetBytes('{"op":"down","disarm":true}' + "`n")
    $p.Write($b, 0, $b.Length); $p.Flush()
    (New-Object IO.StreamReader($p)).ReadLineAsync().Wait(30000) | Out-Null
  } catch { } finally { if ($p) { $p.Dispose() } }
}
if (Get-Service $name -ErrorAction SilentlyContinue) {
  Stop-Service $name -Force -ErrorAction SilentlyContinue
  try { (Get-Service $name).WaitForStatus('Stopped', '00:00:40') }
  catch {
    # (it hangs)
    Get-Process umbra-vpn-helper -ErrorAction SilentlyContinue | Stop-Process -Force
    (Get-Service $name).WaitForStatus('Stopped', '00:00:20')
  }
}
if ($Fresh) {
  if (Get-Service 'WireGuardTunnel$umbra0' -ErrorAction SilentlyContinue) {
    Start-Process "$env:ProgramFiles\WireGuard\wireguard.exe" -ArgumentList '/uninstalltunnelservice', 'umbra0' -Wait
  }
  if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
}
New-Item -ItemType Directory -Force $dir | Out-Null
# only administrators and the system may write here (or read: the tunnel's key passes through it)
& icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'could not set the rights of the folder' }
Copy-Item -Force "$PSScriptRoot\UmbraVpnHelper.cs" "$dir\UmbraVpnHelper.cs"
& "$fw\csc.exe" /nologo /optimize+ /target:exe /platform:x64 "/out:$dir\umbra-vpn-helper.exe" `
  /reference:System.ServiceProcess.dll /reference:System.Web.Extensions.dll /reference:System.Core.dll "$dir\UmbraVpnHelper.cs"
if ($LASTEXITCODE -ne 0) { throw 'the helper did not compile' }

# Once by itself, before Windows starts it as a service (it says how it is meant to be started, and
# ends with 2). A program that is not allowed to run shows here why; and the virus check of a file
# that Windows has never seen can take longer than the 30 seconds that a service has for its start.
$info = New-Object Diagnostics.ProcessStartInfo "$dir\umbra-vpn-helper.exe"
$info.UseShellExecute = $false; $info.CreateNoWindow = $true; $info.RedirectStandardError = $true
$code = 0
try {
  $p = [Diagnostics.Process]::Start($info)
  if (-not $p.WaitForExit(120000)) { $p.Kill(); $code = 1053 }
  elseif ($p.ExitCode -ne 2) { throw "its program ended with $($p.ExitCode)" }
} catch {
  $e = $_.Exception
  while ($e -and $e -isnot [ComponentModel.Win32Exception]) { $e = $e.InnerException }
  if (-not $e) { throw }
  $code = $e.NativeErrorCode
}
if ($code -ne 0) { throw (Reason $code) }

$bin = "`"$dir\umbra-vpn-helper.exe`" $UserSid"
if (Get-Service $name -ErrorAction SilentlyContinue) {
  $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
  $r = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $bin; StartMode = 'Automatic' }
  if ($r.ReturnValue -ne 0) { throw "could not change the service ($($r.ReturnValue))" }
} else {
  New-Service -Name $name -BinaryPathName $bin -DisplayName 'Umbra VPN helper' -StartupType Automatic `
    -Description "Switches this computer's traffic into Umbra's tunnels when the Umbra app asks for it." | Out-Null
}
& sc.exe failure $name reset= 86400 actions= restart/2000/restart/10000/restart/60000 | Out-Null
# (sc.exe gives Windows' own number for what went wrong; Start-Service keeps it to itself)
for ($try = 1; ; $try++) {
  & sc.exe start $name | Out-Null
  $code = $LASTEXITCODE
  if ($code -eq 1056) { $code = 0 } # (it runs already)
  if ($code -eq 0) {
    try { (Get-Service $name).WaitForStatus('Running', '00:00:40'); break }
    catch { $code = [int](Get-CimInstance Win32_Service -Filter "Name='$name'").ExitCode; if ($code -eq 0) { $code = 1053 } }
  }
  if ($try -ge 3 -or $code -ne 1053) { throw (Reason $code) }
  Start-Sleep -Seconds 3
}
Write-Host 'Umbra VPN helper installed.'
