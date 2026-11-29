/**
 * Server-side write-grant materialization. The sandbox seam holds one
 * standing workspace grant per workspace and one revocable temp grant per
 * live session/workspace pair. Workspace identities survive by deterministic
 * derivation and their standing ACE; temp identities derive from random
 * private paths and are deliberately new after a restart.
 *
 * Fail-closed: `add` throws on any grant failure and the caller disposes the
 * instance (revoking every path granted so far); `dispose` revokes every
 * revocable grant, leaves the standing workspace edits in place, and reports
 * every cleanup failure.
 * @module @deepseek-ai/dsh-sandbox-windows-acl/grant
 */

import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { grantAmbientDeleteDeny, grantWrite, revokeWrite } from './acl.ts'
import { allocPtrSlot, decodePtr, isInvalidHandle, isNullPtr, throwLastError, win32Sync } from './ffi.ts'
import type { NativePtr, Win32Bindings } from './ffi.ts'
import { makeWellKnownSid } from './token.ts'
import * as abi from './win32-abi.ts'

/** First directory directly under `root`, or undefined when it has none. @param root - the granted directory. @returns the first child directory path. */
function firstSubdirectory(root: string): string | undefined {
  let entries
  try {
    entries = readdirSync(root, { withFileTypes: true })
  } catch (error: unknown) {
    // An unlistable root has no child to verify; the root-level deny stands.
    if (error instanceof Error) return undefined
    throw error
  }
  for (const entry of entries) {
    if (entry.isDirectory()) return join(root, entry.name)
  }
  return undefined
}

/**
 * Every directory at or under `root`, depth first. Reparse points are skipped:
 * a junction can leave the granted volume, and its target is not part of this
 * tree.
 * @param root - the directory to walk.
 * @returns the directories in depth-first order.
 */
function* walkDirectories(root: string): Generator<string> {
  yield root
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    if (entry.isDirectory()) yield* walkDirectories(join(root, entry.name))
  }
}

/**
 * One write SID's provider-lifetime grant materialization: the parsed SID
 * pointer plus every directory whose DACL currently carries its ACE and whose
 * label ACL carries the Low mandatory label. Workspace paths are added
 * STANDING (their security descriptor edits are the cross-session reuse cache
 * and outlive the grant — dispose() skips revoking them, or the next
 * provision would re-propagate the whole tree); temp paths are revocable
 * (dispose() revokes them — an inheritable ACE must not outlive its
 * session's temp directory). Create with {@link AclWriteGrant.create};
 * dispose revokes the revocable paths and frees every SID.
 */
export class AclWriteGrant {
  /** The write SID in SDDL string form. */
  readonly writeSid: string
  private readonly api: Win32Bindings
  private readonly sidPtr: NativePtr
  private readonly lowLabelSidPtr: NativePtr
  private readonly worldSidPtr: NativePtr
  private readonly revocablePaths: string[] = []
  private readonly standingPaths: string[] = []

  private constructor(
    api: Win32Bindings,
    sidPtr: NativePtr,
    lowLabelSidPtr: NativePtr,
    worldSidPtr: NativePtr,
    writeSid: string,
  ) {
    this.api = api
    this.sidPtr = sidPtr
    this.lowLabelSidPtr = lowLabelSidPtr
    this.worldSidPtr = worldSidPtr
    this.writeSid = writeSid
  }

  /**
   * Parse the SID string, create the Low integrity SID the grants label with
   * and the world SID their ambient-delete deny names, and open the binding
   * table (lazily, once per server). Fail-closed: any failure throws — nothing
   * is granted yet.
   * @param writeSid - the workspace (`S-1-4-x-y`) or temp (`S-1-4-x-y-1`) capability SID string.
   * @param api - optional already-resolved bindings (tests).
   * @returns the ready grant (no ACEs yet).
   */
  static create(writeSid: string, api?: Win32Bindings): AclWriteGrant {
    const bindings = api ?? win32Sync()
    const sidSlot = allocPtrSlot()
    if (bindings.convertStringSidToSidW(writeSid, sidSlot) === 0) {
      throwLastError(bindings, 'ConvertStringSidToSidW', writeSid)
    }
    const sidPtr = decodePtr(sidSlot)
    if (sidPtr === null) throwLastError(bindings, 'ConvertStringSidToSidW', `null SID for ${writeSid}`)
    try {
      const lowLabelSidPtr = makeWellKnownSid(bindings, abi.WinLowLabelSid)
      try {
        const worldSidPtr = makeWellKnownSid(bindings, abi.WinWorldSid)
        return new AclWriteGrant(bindings, sidPtr, lowLabelSidPtr, worldSidPtr, writeSid)
      } catch (error) {
        // The Low label SID is LocalAlloc'd: release it before the world-SID
        // failure propagates to the sidPtr release below.
        bindings.localFree(lowLabelSidPtr)
        throw error
      }
    } catch (error) {
      bindings.localFree(sidPtr)
      throw error
    }
  }

  /**
   * Grant the write ACE, the ambient-delete deny, and the Low mandatory label
   * on one directory (idempotent: an already-standing exact ACE, deny, and
   * label skip the eager full-tree re-propagation — see {@link grantWrite})
   * and record the path for {@link dispose} unless it is standing. The path is
   * recorded BEFORE the grant: a post-apply throw (a LocalFree failure after
   * SetNamedSecurityInfoW succeeded) must still revoke it, and revoking an
   * ungranted path is a no-op merge. Callers treat a throw as a failed
   * materialization and dispose the instance to revoke the paths granted so
   * far.
   * @param path - the directory whose DACL and label gain the grant.
   * @param standing - the edits outlive this grant (the workspace reuse
   *   cache; dispose() skips revoking it). Default false (revoked on
   *   dispose — the temp-directory lifecycle).
   */
  add(path: string, standing = false): void {
    ;(standing ? this.standingPaths : this.revocablePaths).push(path)
    grantWrite(this.api, path, this.sidPtr, this.lowLabelSidPtr, this.worldSidPtr)
    this.ensureAmbientDeleteDenies(path)
  }

  /**
   * Make the ambient-delete deny effective for the granted subtree.
   *
   * A root grant leaves children with an INHERITED deny, which Windows orders
   * after their explicit allows; on hosts whose default DACL grants
   * Administrators FullControl that allow satisfies an open before the deny is
   * read, so the subtree stays deletable. When the first child opens, this
   * writes the deny explicitly on every directory of the tree (the walk skips
   * directories that already carry it) and re-checks. Fail-closed: a subtree
   * that still opens throws, because the sandbox must not run without the
   * ambient-delete guarantee.
   * @param root - the directory the grant was applied to.
   */
  private ensureAmbientDeleteDenies(root: string): void {
    const first = firstSubdirectory(root)
    if (first === undefined) return
    if (this.ambientDeleteDenied(first)) return
    for (const directory of walkDirectories(root)) {
      grantAmbientDeleteDeny(this.api, directory, this.worldSidPtr)
    }
    if (this.ambientDeleteDenied(first)) return
    throw new Error(`the ambient-delete deny is not effective under ${root}`)
  }

  /**
   * Whether the ambient-delete deny withholds a `GENERIC_ALL` open of one
   * directory — the check a delete of its children performs.
   * @param path - the directory to open.
   * @returns true when Windows refuses the open with ACCESS_DENIED.
   */
  private ambientDeleteDenied(path: string): boolean {
    const handle = this.api.createFileW(
      path, abi.GENERIC_ALL, 7, null, abi.OPEN_EXISTING, abi.FILE_FLAG_BACKUP_SEMANTICS, null,
    )
    if (isInvalidHandle(handle)) {
      const code = this.api.getLastError()
      if (code === abi.ERROR_ACCESS_DENIED) return true
      throw new Error(`CreateFileW(${path}) failed with Win32 error ${code}`)
    }
    this.api.closeHandle(handle)
    return false
  }

  /** Every directory currently carrying the grant, in grant order. */
  get paths(): readonly string[] {
    return [...this.standingPaths, ...this.revocablePaths]
  }

  /** Revoke every revocable grant (standing security descriptor edits stay) and free the SIDs; reports every cleanup failure. */
  dispose(): void {
    const failures: unknown[] = []
    for (const path of this.revocablePaths) {
      try {
        revokeWrite(this.api, path, this.sidPtr)
      } catch (error) {
        failures.push(error)
      }
    }
    for (const [label, sidPtr] of [
      ['write SID', this.sidPtr],
      ['Low label SID', this.lowLabelSidPtr],
      ['world SID', this.worldSidPtr],
    ] as const) {
      try {
        const freed = this.api.localFree(sidPtr)
        if (!isNullPtr(freed)) throwLastError(this.api, 'LocalFree', label)
      } catch (error) {
        failures.push(error)
      }
    }
    if (failures.length > 0) {
      throw new AggregateError(failures, `AclWriteGrant dispose completed with ${failures.length} cleanup failure(s)`)
    }
  }
}
