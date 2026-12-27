# Repairs WireGuard for Windows, or installs it if it is missing. The VPN page's "Reinstall WireGuard"
# runs this with an administrator prompt. By hand, in an administrator PowerShell:
#   powershell -ExecutionPolicy Bypass -File reinstall-wireguard-windows.ps1
# What is installed is put back in place file by file and never uninstalled first: other tunnels that
# this person keeps in WireGuard have to stay. Only where Windows has no copy to repair from, the
# current one is fetched from wireguard.com, and run only with WireGuard's own valid signature.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$tmp = "$env:ProgramFiles\Umbra VPN Setup"
trap {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Write-Host ('WireGuard could not be reinstalled: ' + ($_.Exception.Message -replace '\s+', ' ')); exit 1
}
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run this as administrator' }

function Signed($file) {
  $s = Get-AuthenticodeSignature -LiteralPath $file
  $s.Status -eq 'Valid' -and $s.SignerCertificate.GetNameInfo('SimpleName', $false) -ceq 'WireGuard LLC'
}
function Whole {
  foreach ($f in 'wireguard.exe', 'wg.exe') {
    $p = "$env:ProgramFiles\WireGuard\$f"
    if (-not (Test-Path -LiteralPath $p) -or -not (Signed $p)) { return $false }
  }
  $true
}
function Msi([string]$what) {
  $p = Start-Process "$env:windir\System32\msiexec.exe" -ArgumentList "$what /qn /norestart DO_NOT_LAUNCH=1" -Wait -PassThru
  if ($p.ExitCode -eq 1618) { throw 'Windows is installing something else right now. Wait until it is done and try again' }
  $p.ExitCode
}
function Done([int]$code, [string]$how) {
  $more = if ($code -eq 3010) { ' Restart the computer to finish.' } else { '' }
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Write-Host "WireGuard was $how.$more"
  exit 0
}

$have = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' |
  Where-Object { $_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' -and $_.GetValue('DisplayName') -eq 'WireGuard' } |
  Select-Object -First 1
if ($have) {
  $code = Msi "/fa $($have.PSChildName)"
  if ($code -in 0, 3010 -and (Whole)) { Done $code 'repaired' }
}

# (a folder that only administrators can write to: nobody can swap the file after it was checked)
Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
New-Item -ItemType Directory $tmp | Out-Null
& icacls.exe $tmp /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'could not set the rights of the folder' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$from = 'https://download.wireguard.com/windows-client/'
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
try { $page = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 $from).Content }
catch { throw 'wireguard.com could not be reached. Check the internet connection and try again' }
$v = [regex]::Matches($page, "wireguard-$arch-(\d+(?:\.\d+){1,3})\.msi") |
  ForEach-Object { [version]$_.Groups[1].Value } | Sort-Object -Descending | Select-Object -First 1
if (-not $v) { throw 'wireguard.com offers no installer that Umbra knows. Get it from wireguard.com/install' }
$msi = "$tmp\wireguard-$arch-$v.msi"
try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 300 "${from}wireguard-$arch-$v.msi" -OutFile $msi }
catch { throw 'the download from wireguard.com broke off. Try again' }
if (-not (Signed $msi)) { throw 'the downloaded file does not have the signature of WireGuard LLC. It was deleted and not run' }
$code = Msi "/i `"$msi`""
if ($code -in 0, 3010 -and -not (Whole)) { $code = Msi "/i `"$msi`" REINSTALL=ALL REINSTALLMODE=vamus" } # (this version is there already, damaged)
if ($code -notin 0, 3010) { throw "the installer of WireGuard ended with $(([ComponentModel.Win32Exception]$code).Message) (Windows error $code)" }
if (-not (Whole)) { throw 'its programs are still missing or changed. An antivirus may have removed them: look in Windows Security > Virus & threat protection > Protection history' }
Done $code 'installed'
