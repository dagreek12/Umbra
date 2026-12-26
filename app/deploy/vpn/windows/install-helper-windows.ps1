# Installs the Umbra VPN helper as a Windows service.
# The app runs this for you with an administrator prompt. By hand, in an administrator PowerShell:
#   powershell -ExecutionPolicy Bypass -File install-helper-windows.ps1 <your user SID: whoami /user>
# It compiles UmbraVpnHelper.cs, which lies next to this script, with the C# compiler that is part of Windows.
param([Parameter(Mandatory = $true)][ValidatePattern('^S-1-5-21(-\d{1,10}){4}$')][string]$UserSid)
$ErrorActionPreference = 'Stop'
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Run this as administrator.'; exit 3 }
if (-not (Test-Path "$env:ProgramFiles\WireGuard\wireguard.exe")) {
  Write-Host 'WireGuard for Windows is missing. Install it first from https://www.wireguard.com/install/'; exit 2
}
$name = 'UmbraVpnHelper'
$dir = "$env:ProgramFiles\Umbra VPN"
$fw = "$env:windir\Microsoft.NET\Framework64\v4.0.30319"
if (-not (Test-Path "$fw\csc.exe")) { Write-Host 'The .NET Framework 4 compiler is missing from this Windows.'; exit 4 }

if (Get-Service $name -ErrorAction SilentlyContinue) {
  Stop-Service $name -Force -ErrorAction SilentlyContinue
  (Get-Service $name).WaitForStatus('Stopped', '00:00:40')
}
New-Item -ItemType Directory -Force $dir | Out-Null
# only administrators and the system may write here (or read: the tunnel's key passes through it)
& icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'could not set the rights of the folder' }
Copy-Item -Force "$PSScriptRoot\UmbraVpnHelper.cs" "$dir\UmbraVpnHelper.cs"
& "$fw\csc.exe" /nologo /optimize+ /target:exe /platform:x64 "/out:$dir\umbra-vpn-helper.exe" `
  /reference:System.ServiceProcess.dll /reference:System.Web.Extensions.dll /reference:System.Core.dll "$dir\UmbraVpnHelper.cs"
if ($LASTEXITCODE -ne 0) { throw 'the helper did not compile' }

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
Start-Service $name
Write-Host 'Umbra VPN helper installed.'
