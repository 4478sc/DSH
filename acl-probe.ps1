$ErrorActionPreference = 'Continue'
Write-Host '== whoami /user =='
whoami /user
Write-Host '== whoami /priv =='
whoami /priv
Write-Host '== whoami /groups (filtered) =='
whoami /groups | Select-String -Pattern 'Administrators|Mandatory Level|S-1-16'

Add-Type -Namespace P -Name F -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateFileW")]
public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(IntPtr h);
'@

function TryOpen([string]$label, [string]$path, [uint32]$access = 0x10000000) {
  $h = [P.F]::CreateFileW($path, $access, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
  if ($h -eq [IntPtr]::new(-1)) { $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); "$label`: DENIED (err=$err)" }
  else { [void][P.F]::CloseHandle($h); "$label`: OK" }
}

$root = Join-Path $env:TEMP ('acl-probe-' + [guid]::NewGuid().ToString('N'))
$child = Join-Path $root 'child'
New-Item -ItemType Directory -Path $child -Force | Out-Null
Set-Content (Join-Path $root 'file.txt') 'x'
Set-Content (Join-Path $child 'deep.txt') 'x'

$acl = Get-Acl $root
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule('Everyone','DeleteSubdirectoriesAndFiles','ContainerInherit','Deny')
$acl.AddAccessRule($rule)
Set-Acl -Path $root -AclObject $acl

Write-Host "== root: $root"
Write-Host '== child ACL after the parent deny =='
(Get-Acl $child).Access | ForEach-Object { "  $($_.IdentityReference) | $($_.FileSystemRights) | $($_.InheritanceFlags) | $($_.AccessControlType) | inherited=$($_.IsInherited)" }
Write-Host ('== child owner: ' + (Get-Acl $child).Owner)

TryOpen 'FILE' (Join-Path $root 'file.txt')
TryOpen 'NESTED-FILE' (Join-Path $child 'deep.txt')
TryOpen 'DIRECTORY' $child
TryOpen 'DIRECTORY-WRITE_DAC' $child 0x40000
TryOpen 'DIRECTORY-WRITE_OWNER' $child 0x80000

$prep = Join-Path $root 'missing-write-owner'
New-Item -ItemType Directory -Path $prep -Force | Out-Null
$acl2 = Get-Acl $prep
foreach ($right in 'ChangePermissions','TakeOwnership') {
  $acl2.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('Everyone', $right, 'None', 'Deny')))
}
Set-Acl -Path $prep -AclObject $acl2
Write-Host '== prepared directory ACL (Everyone denied ChangePermissions/TakeOwnership) =='
(Get-Acl $prep).Access | ForEach-Object { "  $($_.IdentityReference) | $($_.FileSystemRights) | $($_.AccessControlType)" }
TryOpen 'PREP-WRITE_DAC' $prep 0x40000
TryOpen 'PREP-WRITE_OWNER' $prep 0x80000
Write-Host ('== volume: ' + (Get-Volume -DriveLetter (Split-Path -Qualifier $root).TrimEnd(':')).FileSystem + ' ==')
