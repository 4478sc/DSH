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
$base = Join-Path $env:TEMP ('acl-probe7-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base -Force | Out-Null
Write-Host "me=$me"
$d = Join-Path $base 'e1'; New-Item -ItemType Directory -Path $d | Out-Null
icacls $d /inheritance:r /remove:g "*$me" '*S-1-5-32-544' 'NT AUTHORITY\SYSTEM' /grant:r "*$me`:(M)" | Out-Null
Write-Host '--- e1 acl ---'; icacls $d
Write-Host ('owner=' + (Get-Acl $d).Owner)
TryRight 'E1 WRITE_DAC' $d 0x40000
TryRight 'E1 WRITE_OWNER' $d 0x80000
TryRight 'E1 WRITE_DATA' $d 0x2
TryRight 'E1 DELETE_CHILD' $d 0x40
$g = icacls $d /grant "*$me`:(F)" 2>&1; Write-Host ('E1 grant: ' + ($g -join ' '))
TryRight 'E1 WRITE_OWNER after grant' $d 0x80000

$d2 = Join-Path $base 'e2'; New-Item -ItemType Directory -Path $d2 | Out-Null
$c2 = Join-Path $d2 'child'; New-Item -ItemType Directory -Path $c2 | Out-Null
icacls $c2 /inheritance:r /remove:g "*$me" '*S-1-5-32-544' 'NT AUTHORITY\SYSTEM' /grant:r "*$me`:(M)" | Out-Null
Write-Host '--- e2 child acl ---'; icacls $c2
TryRight 'E2-child WRITE_DAC' $c2 0x40000
TryRight 'E2-child WRITE_OWNER' $c2 0x80000
