$ErrorActionPreference = 'Continue'
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Write-Host "caller=$me"
Add-Type -Namespace P -Name F -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateFileW")]
public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(IntPtr h);
'@
function TryOpen([string]$label, [string]$path, [uint32]$access, [uint32]$flags = 0x02000000) {
  $h = [P.F]::CreateFileW($path, $access, 7, [IntPtr]::Zero, 3, $flags, [IntPtr]::Zero)
  if ($h -eq [IntPtr]::new(-1)) { $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); "$label`: DENIED (err=$err)" }
  else { [void][P.F]::CloseHandle($h); "$label`: OK" }
}
function Show([string]$p) {
  Write-Host "-- ACL $p (owner=$((Get-Acl $p).Owner)) --"
  (Get-Acl $p).Access | ForEach-Object { "   $($_.IdentityReference) | $($_.FileSystemRights) | inh=$($_.InheritanceFlags) | $($_.AccessControlType) | inherited=$($_.IsInherited)" }
  icacls $p
}
$base = Join-Path $env:TEMP ('acl-probe3-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base -Force | Out-Null

Write-Host '==== B1: container-inherit deny on the parent ===='
$r1 = Join-Path $base 'b1'; $c1 = Join-Path $r1 'child'
New-Item -ItemType Directory -Path $c1 -Force | Out-Null
$acl = Get-Acl $r1
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new('Everyone',
  [System.Security.AccessControl.FileSystemRights]'DeleteSubdirectoriesAndFiles',
  [System.Security.AccessControl.InheritanceFlags]'ContainerInherit',
  [System.Security.AccessControl.PropagationFlags]'None',
  [System.Security.AccessControl.AccessControlType]'Deny'))
Set-Acl -Path $r1 -AclObject $acl
Show $c1
TryOpen 'B1 GENERIC_ALL(flags=BACKUP)' $c1 0x10000000 0x02000000
TryOpen 'B1 DELETE_CHILD' $c1 0x40 0x02000000
TryOpen 'B1 WRITE_DAC' $c1 0x40000 0x02000000

Write-Host '==== B2: explicit deny on the child itself ===='
$r2 = Join-Path $base 'b2'; $c2 = Join-Path $r2 'child'
New-Item -ItemType Directory -Path $c2 -Force | Out-Null
$acl2 = Get-Acl $c2
$acl2.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new('Everyone',
  [System.Security.AccessControl.FileSystemRights]'DeleteSubdirectoriesAndFiles',
  [System.Security.AccessControl.InheritanceFlags]'None',
  [System.Security.AccessControl.PropagationFlags]'None',
  [System.Security.AccessControl.AccessControlType]'Deny'))
Set-Acl -Path $c2 -AclObject $acl2
Show $c2
TryOpen 'B2 GENERIC_ALL(flags=BACKUP)' $c2 0x10000000 0x02000000
TryOpen 'B2 DELETE_CHILD' $c2 0x40 0x02000000

Write-Host '==== B3: deny the caller SID on the child ===='
$r3 = Join-Path $base 'b3'; $c3 = Join-Path $r3 'child'
New-Item -ItemType Directory -Path $c3 -Force | Out-Null
$acl3 = Get-Acl $c3
$acl3.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($me,
  [System.Security.AccessControl.FileSystemRights]'DeleteSubdirectoriesAndFiles',
  [System.Security.AccessControl.InheritanceFlags]'None',
  [System.Security.AccessControl.PropagationFlags]'None',
  [System.Security.AccessControl.AccessControlType]'Deny'))
Set-Acl -Path $c3 -AclObject $acl3
Show $c3
TryOpen 'B3 GENERIC_ALL(flags=BACKUP)' $c3 0x10000000 0x02000000
TryOpen 'B3 DELETE_CHILD' $c3 0x40 0x02000000
