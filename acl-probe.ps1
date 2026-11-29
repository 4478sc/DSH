$ErrorActionPreference = 'Continue'
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Add-Type -Namespace P -Name F -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateFileW")]
public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(IntPtr h);
'@
function TryRight([string]$label, [string]$path, [uint32]$access) {
  $h = [P.F]::CreateFileW($path, $access, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
  if ($h -eq [IntPtr]::new(-1)) { "$label`: DENIED (err=" + [Runtime.InteropServices.Marshal]::GetLastWin32Error() + ")" } else { [void][P.F]::CloseHandle($h); "$label`: OK" }
}
$base = Join-Path $env:TEMP ('acl-probe6-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base -Force | Out-Null
Write-Host "me=$me"

Write-Host '==== D1: setowner to me, then strip Administrators ===='
$d1 = Join-Path $base 'd1'; New-Item -ItemType Directory -Path $d1 | Out-Null
icacls $d1 /inheritance:r /grant:r "*$me`:(M)" | Out-Null
icacls $d1 /setowner "*$me" | Out-Null
icacls $d1 /remove:g '*S-1-5-32-544' | Out-Null
icacls $d1 | Write-Host
TryRight 'D1 WRITE_DAC' $d1 0x40000
TryRight 'D1 WRITE_OWNER' $d1 0x80000
TryRight 'D1 WRITE_DATA' $d1 0x2
$grant = icacls $d1 /grant "*$me`:(F)" 2>&1
Write-Host ('D1 icacls grant result: ' + ($grant -join ' '))
TryRight 'D1 WRITE_OWNER after grant' $d1 0x80000

Write-Host '==== D2: child created before the parent is hardened ===='
$d2 = Join-Path $base 'd2'; New-Item -ItemType Directory -Path $d2 | Out-Null
$d2c = Join-Path $d2 'child'; New-Item -ItemType Directory -Path $d2c | Out-Null
icacls $d2c /inheritance:r /grant:r "*$me`:(M)" | Out-Null
icacls $d2c /setowner "*$me" | Out-Null
icacls $d2c /remove:g '*S-1-5-32-544' | Out-Null
TryRight 'D2-child WRITE_DAC' $d2c 0x40000
TryRight 'D2-child WRITE_OWNER' $d2c 0x80000
