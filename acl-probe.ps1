$ErrorActionPreference = 'Continue'
Write-Host ('os=' + [Environment]::OSVersion.Version + ' product=' + (Get-CimInstance Win32_OperatingSystem).Caption + ' build=' + (Get-CimInstance Win32_OperatingSystem).BuildNumber)
Add-Type -Namespace P -Name F -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateFileW")]
public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(IntPtr h);
'@
function TryOpen([string]$label, [string]$path, [uint32]$access) {
  $h = [P.F]::CreateFileW($path, $access, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
  if ($h -eq [IntPtr]::new(-1)) { $e = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); "$label`: DENIED (err=$e)" }
  else { [void][P.F]::CloseHandle($h); "$label`: OK" }
}
function AddDeny([string]$path, [string]$sid, $rights, $inheritance) {
  $acl = Get-Acl $path
  $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, $rights, $inheritance, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Deny))
  Set-Acl -Path $path -AclObject $acl
}
$base = Join-Path $env:TEMP ('acl-probe5-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base -Force | Out-Null

Write-Host '==== A: inherited deny FILE_ADD_FILE (0x2), container-inherit ===='
$a = Join-Path $base 'a'; New-Item -ItemType Directory -Path $a | Out-Null
AddDeny $a 'Everyone' ([System.Security.AccessControl.FileSystemRights]'WriteData') ([System.Security.AccessControl.InheritanceFlags]'ContainerInherit')
$ac = Join-Path $a 'child'; New-Item -ItemType Directory -Path $ac | Out-Null
Write-Host ('A child sddl=' + (Get-Acl $ac).Sddl)
icacls $ac | Write-Host
TryOpen 'A8 child 0x2 (ADD_FILE)' $ac 0x2
TryOpen 'A child GENERIC_ALL' $ac 0x10000000

Write-Host '==== B: inherited deny WRITE_DAC (0x40000), container-inherit ===='
$b = Join-Path $base 'b'; New-Item -ItemType Directory -Path $b | Out-Null
AddDeny $b 'Everyone' ([System.Security.AccessControl.FileSystemRights]'ChangePermissions') ([System.Security.AccessControl.InheritanceFlags]'ContainerInherit')
$bc = Join-Path $b 'child'; New-Item -ItemType Directory -Path $bc | Out-Null
Write-Host ('B child sddl=' + (Get-Acl $bc).Sddl)
TryOpen 'B child 0x40000 (WRITE_DAC)' $bc 0x40000

Write-Host '==== C: icacls-authored inherited deny FILE_DELETE_CHILD ===='
$c = Join-Path $base 'c'; New-Item -ItemType Directory -Path $c | Out-Null
icacls $c /deny '*S-1-1-0:(CI)(DC)' | Out-Null
$cc = Join-Path $c 'child'; New-Item -ItemType Directory -Path $cc | Out-Null
Write-Host ('C parent sddl=' + (Get-Acl $c).Sddl)
Write-Host ('C child sddl=' + (Get-Acl $cc).Sddl)
TryOpen 'C child 0x40 (DELETE_CHILD)' $cc 0x40
TryOpen 'C child GENERIC_ALL' $cc 0x10000000

Write-Host '==== D: icacls-authored explicit deny on the child ===='
$d = Join-Path $base 'd'; New-Item -ItemType Directory -Path $d | Out-Null
$dc = Join-Path $d 'child'; New-Item -ItemType Directory -Path $dc | Out-Null
icacls $dc /deny '*S-1-1-0:(DC)' | Out-Null
Write-Host ('D child sddl=' + (Get-Acl $dc).Sddl)
TryOpen 'D child 0x40 (DELETE_CHILD)' $dc 0x40
