/**
 * Product-path repro for the inherited deny that fails to deny on the hosted
 * Windows image: materialize the real workspace grant, then read back the ACEs
 * the product wrote and run the same CreateFileW access checks.
 */
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { AclWriteGrant } from '../packages/sandbox/sandbox-windows-acl/src/grant.ts'
import { workspaceWriteSid } from '../packages/sandbox/sandbox-windows-acl/src/workspace-sid.ts'

function sh(file: string, args: readonly string[]): string {
  const result = spawnSync(file, args, { encoding: 'utf8' })
  return `${result.stdout ?? ''}${result.stderr ?? ''}`
}

function sddl(path: string): string {
  return sh('powershell', ['-NoLogo', '-NoProfile', '-Command', `(Get-Acl '${path}').Sddl`]).trim()
}

const root = mkdtempSync(join(tmpdir(), 'acl-repro-'))
const granted = join(root, 'fullcontrol-root')
const child = join(granted, 'child')
mkdirSync(child, { recursive: true })
writeFileSync(join(granted, 'file.txt'), 'x')
writeFileSync(join(child, 'deep.txt'), 'x')

console.log('root=' + granted)
console.log('before root sddl=' + sddl(granted))
console.log('before child sddl=' + sddl(child))

const grant = AclWriteGrant.create(workspaceWriteSid(granted))
grant.add(granted, true)
try {
  console.log('after root sddl=' + sddl(granted))
  console.log('after child sddl=' + sddl(child))
  console.log('after root icacls=' + sh('icacls', [granted]).replace(/\r?\n/gu, ' | '))
  console.log('after child icacls=' + sh('icacls', [child]).replace(/\r?\n/gu, ' | '))
  const probe = `
Add-Type -Namespace P -Name F -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, EntryPoint="CreateFileW")]
public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(IntPtr h);
'@
function TryOpen([string]$label, [string]$path, [uint32]$access) {
  $h = [P.F]::CreateFileW($path, $access, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
  if ($h -eq [IntPtr]::new(-1)) { "$label: DENIED (err=" + [Runtime.InteropServices.Marshal]::GetLastWin32Error() + ")" } else { [void][P.F]::CloseHandle($h); "$label: OK" }
}
TryOpen 'FILE' '${join(granted, 'file.txt')}' 0x10000000
TryOpen 'NESTED-FILE' '${join(child, 'deep.txt')}' 0x10000000
TryOpen 'DIRECTORY' '${child}' 0x10000000
TryOpen 'DIRECTORY-0x40' '${child}' 0x40
`
  console.log(sh('pwsh', ['-NoLogo', '-NonInteractive', '-NoProfile', '-Command', probe]).trim())
} finally {
  grant.dispose()
}
