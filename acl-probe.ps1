$ErrorActionPreference = 'Continue'
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Write-Host "caller=$me"
Write-Host ('isElevated=' + (([System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)))

Add-Type -Namespace P -Name F -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateFileW")]
public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(IntPtr h);
'@
function TryOpen([string]$label, [string]$path, [uint32]$access) {
  $h = [P.F]::CreateFileW($path, $access, 7, [IntPtr]::Zero, 3, 0x02200000, [IntPtr]::Zero)
  if ($h -eq [IntPtr]::new(-1)) { $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); "$label`: DENIED (err=$err)" }
  else { [void][P.F]::CloseHandle($h); "$label`: OK" }
}

Write-Host '==== scenario A: the diagnose-test precondition ===='
$root = Join-Path $env:TEMP ('acl-probe2-' + [guid]::NewGuid().ToString('N'))
$target = Join-Path $root 'missing-write-owner'
New-Item -ItemType Directory -Path $target -Force | Out-Null
icacls $target /setintegritylevel L | Out-Null
icacls $target /inheritance:r /grant:r "*$me`:(M)" | Out-Null
Write-Host '-- icacls output --'
icacls $target
Write-Host '-- ACEs --'
$acl = Get-Acl $target
( 'owner=' + $acl.Owner )
$acl.Access | ForEach-Object { "  $($_.IdentityReference) | $($_.FileSystemRights) | inh=$($_.InheritanceFlags) | $($_.AccessControlType) | inherited=$($_.IsInherited)" }
TryOpen 'WRITE_DAC' $target 0x40000
TryOpen 'WRITE_OWNER' $target 0x80000

Write-Host '==== scenario B: Everyone deny on the parent, container-inherit only ===='
$root2 = Join-Path $env:TEMP ('acl-probe2-' + [guid]::NewGuid().ToString('N'))
$child = Join-Path $root2 'child'
New-Item -ItemType Directory -Path $child -Force | Out-Null
Set-Content (Join-Path $root2 'file.txt') 'x'
Set-Content (Join-Path $child 'deep.txt') 'x'
$acl2 = Get-Acl $root2
$rule = [System.Security.AccessControl.FileSystemAccessRule]::new('Everyone',
  [System.Security.AccessControl.FileSystemRights]'DeleteSubdirectoriesAndFiles',
  [System.Security.AccessControl.InheritanceFlags]'ContainerInherit',
  [System.Security.AccessControl.PropagationFlags]'None',
  [System.Security.AccessControl.AccessControlType]'Deny')
$acl2.AddAccessRule($rule)
Set-Acl -Path $root2 -AclObject $acl2
Write-Host '-- root ACEs --'
(Get-Acl $root2).Access | ForEach-Object { "  $($_.IdentityReference) | $($_.FileSystemRights) | inh=$($_.InheritanceFlags) | $($_.AccessControlType) | inherited=$($_.IsInherited)" }
Write-Host '-- child ACEs --'
(Get-Acl $child).Access | ForEach-Object { "  $($_.IdentityReference) | $($_.FileSystemRights) | inh=$($_.InheritanceFlags) | $($_.AccessControlType) | inherited=$($_.IsInherited)" }
Write-Host ('child owner=' + (Get-Acl $child).Owner)
TryOpen 'FILE' (Join-Path $root2 'file.txt') 0x10000000
TryOpen 'NESTED-FILE' (Join-Path $child 'deep.txt') 0x10000000
TryOpen 'DIRECTORY' $child 0x10000000
TryOpen 'DIRECTORY-DELETE_CHILD' $child 0x40
