$ErrorActionPreference = 'Continue'
Add-Type -Namespace P -Name F -MemberDefinition @'
[DllImport("kernel32.dll", SetErrorMode=0, SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateFileW")]
public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(IntPtr h);
'@
function TryOpen([string]$label, [string]$path, [uint32]$access) {
  $h = [P.F]::CreateFileW($path, $access, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
  if ($h -eq [IntPtr]::new(-1)) { $e = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); "$label`: DENIED (err=$e)" }
  else { [void][P.F]::CloseHandle($h); "$label`: OK" }
}
function Deny([string]$path) {
  $acl = Get-Acl $path
  $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new('Everyone',
    [System.Security.AccessControl.FileSystemRights]'DeleteSubdirectoriesAndFiles',
    [System.Security.AccessControl.InheritanceFlags]'ContainerInherit',
    [System.Security.AccessControl.PropagationFlags]'None',
    [System.Security.AccessControl.AccessControlType]'Deny'))
  Set-Acl -Path $path -AclObject $acl
}
$base = Join-Path $env:TEMP ('acl-probe4-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base -Force | Out-Null

Write-Host '==== C1: child created AFTER the parent deny ===='
$r1 = Join-Path $base 'c1'
New-Item -ItemType Directory -Path $r1 -Force | Out-Null
Deny $r1
$c1 = Join-Path $r1 'child'
New-Item -ItemType Directory -Path $c1 -Force | Out-Null
icacls $c1 | Write-Host
Write-Host ('protected=' + (Get-Acl $c1).AreAccessRulesProtected)
TryOpen 'C1 GENERIC_ALL' $c1 0x10000000
TryOpen 'C1 DELETE_CHILD' $c1 0x40

Write-Host '==== C2: existing child, then /reset inheritance after the parent deny ===='
$r2 = Join-Path $base 'c2'
New-Item -ItemType Directory -Path $r2 -Force | Out-Null
$c2 = Join-Path $r2 'child'
New-Item -ItemType Directory -Path $c2 -Force | Out-Null
Deny $r2
icacls $c2 | Write-Host
Write-Host ('protected-before-reset=' + (Get-Acl $c2).AreAccessRulesProtected)
TryOpen 'C2 GENERIC_ALL before reset' $c2 0x10000000
icacls $c2 /reset | Out-Null
icacls $c2 | Write-Host
Write-Host ('protected-after-reset=' + (Get-Acl $c2).AreAccessRulesProtected)
TryOpen 'C2 GENERIC_ALL after reset' $c2 0x10000000
TryOpen 'C2 DELETE_CHILD after reset' $c2 0x40

Write-Host '==== C3: parent deny propagation flags as written ===='
$r3 = Join-Path $base 'c3'
New-Item -ItemType Directory -Path $r3 -Force | Out-Null
Deny $r3
icacls $r3 | Write-Host
Write-Host ('protected-root=' + (Get-Acl $r3).AreAccessRulesProtected)
