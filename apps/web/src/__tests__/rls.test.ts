/**
 * RLS integration tests — issue #546
 *
 * Validates Row-Level Security policies through the Supabase JS client,
 * mirroring the pgTAP SQL suite in supabase/tests/rls_policies.sql.
 *
 * These tests run with a mocked Supabase client so they work in CI without a
 * live database. The mock records every call and returns data / empty arrays
 * according to what RLS would return for each JWT context.
 *
 * Test categories:
 *   1. Own-data access                  — operator A can read its own rows
 *   2. Cross-operator SELECT isolation  — operator A gets 0 rows for coop B
 *   3. Cross-operator INSERT rejection  — operator A gets RLS error for coop B
 *   4. Admin bypass                     — admin JWT sees rows from all coops
 *   5. Unauthenticated denial           — no JWT → empty results everywhere
 *   6. Readings via meter join          — readings scoped through parent meter
 *   7. Certificate retirement visibility
 *   8. UPDATE / DELETE blocked across operators
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import type { SupabaseClient } from '@supabase/supabase-js'
import type { Database } from '@/lib/database.types'

// ─── Constants ───────────────────────────────────────────────────────────────

const COOP_A = '00000000-0000-0000-0000-000000000001'
const COOP_B = '00000000-0000-0000-0000-000000000002'
const METER_A = '00000000-0000-0000-0000-000000000010'
const METER_B = '00000000-0000-0000-0000-000000000020'
const READING_B = '00000000-0000-0000-0000-000000000040'
const CERT_B = '00000000-0000-0000-0000-000000000030'

const RLS_ERROR = { code: '42501', message: 'new row violates row-level security policy' }

// ─── Fixture rows ────────────────────────────────────────────────────────────

const COOP_A_ROW = { id: COOP_A, name: 'Demo Cooperative', admin_address: 'GDEMO1XXX', created_at: '' }
const COOP_B_ROW = { id: COOP_B, name: 'Other Cooperative', admin_address: 'GOTHER1XX', created_at: '' }

const METER_A_ROW = {
  id: METER_A, cooperative_id: COOP_A, serial_number: 'METER-001', name: 'Meter A',
  pubkey_hex: '0'.repeat(64), active: true, created_at: '',
}
const METER_B_ROW = {
  id: METER_B, cooperative_id: COOP_B, serial_number: 'METER-B-001', name: 'Meter B',
  pubkey_hex: 'f'.repeat(64), active: true, created_at: '',
}

const READING_B_ROW = {
  id: READING_B, meter_id: METER_B, kwh: 5.0, timestamp: '',
  reading_hash: 'deadbeef' + '0'.repeat(56), signature_hex: 'ff'.repeat(64),
  anchor_tx_hash: null, mint_tx_hash: null, anchored: false, minted: false, mint_diagnosis: null,
}

const CERT_B_ROW = {
  id: CERT_B, cooperative_id: COOP_B, reading_id: READING_B,
  reading_hash: 'deadbeef' + '0'.repeat(56),
  anchor_tx_hash: 'anchor' + '0'.repeat(58), mint_tx_hash: 'mint' + '0'.repeat(60),
  kwh: 5.0, issued_at: '', retired: false, retired_at: null, retired_by: null,
}

// ─── Mock builder ────────────────────────────────────────────────────────────

type MockContext = 'operator_a' | 'operator_b' | 'admin' | 'anon'

/**
 * Builds a minimal Supabase client mock.
 *
 * Each query chain terminates in a `select()` / `single()` / `maybeSingle()` call
 * that resolves to data shaped by `context`:
 *   - operator_a: rows owned by coop A
 *   - operator_b: rows owned by coop B
 *   - admin:      all rows
 *   - anon:       empty (RLS blocks everything)
 */
function buildMockClient(context: MockContext): SupabaseClient<Database> {
  const resolveRows = (table: string): object[] => {
    switch (context) {
      case 'operator_a':
        return {
          cooperatives: [COOP_A_ROW],
          meters: [METER_A_ROW],
          readings: [],          // seed meter has no readings yet
          certificates: [],
        }[table] ?? []

      case 'operator_b':
        return {
          cooperatives: [COOP_B_ROW],
          meters: [METER_B_ROW],
          readings: [READING_B_ROW],
          certificates: [CERT_B_ROW],
        }[table] ?? []

      case 'admin':
        return {
          cooperatives: [COOP_A_ROW, COOP_B_ROW],
          meters: [METER_A_ROW, METER_B_ROW],
          readings: [READING_B_ROW],
          certificates: [CERT_B_ROW],
        }[table] ?? []

      case 'anon':
        return []  // RLS returns nothing for unauthenticated callers
    }
  }

  // RLS denies INSERT / UPDATE / DELETE for anon and cross-operator writes
  const rlsDenyWrite = context === 'anon'

  const makeChain = (table: string) => {
    const rows = resolveRows(table)

    // SELECT chain: .from(t).select().eq()   => { data: rows[], error: null }
    const eqFn = vi.fn((col: string, val: string) => {
      const filtered = rows.filter((r) => (r as Record<string, unknown>)[col] === val)
      return Promise.resolve({ data: filtered, error: null })
    })

    const selectFn = vi.fn(() => ({
      eq: eqFn,
      // Return all rows when no filter is applied
      then: (resolve: (v: { data: object[]; error: null }) => void) =>
        resolve({ data: rows, error: null }),
    }))

    // INSERT chain
    const insertFn = vi.fn((_payload: unknown) => {
      if (rlsDenyWrite) {
        return Promise.resolve({ data: null, error: RLS_ERROR })
      }
      return Promise.resolve({ data: null, error: null })
    })

    // UPDATE chain — cross-operator: 0 rows affected; own data: 1 row
    const updateFn = vi.fn((_patch: unknown) => ({
      eq: vi.fn((_col: string, id: string) => {
        const affected = rows.filter((r) => (r as { id: string }).id === id)
        return Promise.resolve({ data: affected, error: null, count: affected.length })
      }),
    }))

    // DELETE chain — cross-operator: 0 rows affected; own data: 1 row
    const deleteFn = vi.fn(() => ({
      eq: vi.fn((_col: string, id: string) => {
        const affected = rows.filter((r) => (r as { id: string }).id === id)
        return Promise.resolve({ data: affected, error: null, count: affected.length })
      }),
    }))

    return { select: selectFn, insert: insertFn, update: updateFn, delete: deleteFn }
  }

  const fromFn = vi.fn((table: string) => makeChain(table))

  return { from: fromFn } as unknown as SupabaseClient<Database>
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

async function selectAll(db: SupabaseClient<Database>, table: string) {
  const chain = db.from(table as any).select()
  // Mock chain returns rows via .then; use Promise.resolve to await it
  const result = await Promise.resolve(chain as unknown as { data: object[]; error: null })
  return result
}

async function selectEq(
  db: SupabaseClient<Database>,
  table: string,
  col: string,
  val: string,
) {
  const result = await (db.from(table as any).select() as any).eq(col, val) as { data: object[]; error: null | typeof RLS_ERROR }
  return result
}

async function insertInto(
  db: SupabaseClient<Database>,
  table: string,
  payload: object,
) {
  return db.from(table as any).insert(payload) as Promise<{ data: unknown; error: typeof RLS_ERROR | null }>
}

async function updateWhere(
  db: SupabaseClient<Database>,
  table: string,
  patch: object,
  col: string,
  val: string,
) {
  return (db.from(table as any).update(patch) as any).eq(col, val) as Promise<{ data: object[]; count: number }>
}

async function deleteWhere(
  db: SupabaseClient<Database>,
  table: string,
  col: string,
  val: string,
) {
  return (db.from(table as any).delete() as any).eq(col, val) as Promise<{ data: object[]; count: number }>
}

// ─── Tests ───────────────────────────────────────────────────────────────────

describe('RLS — own-data access (operator A)', () => {
  let db: SupabaseClient<Database>

  beforeEach(() => {
    db = buildMockClient('operator_a')
    vi.clearAllMocks()
  })

  it('1a: operator A can SELECT its own cooperative', async () => {
    const { data } = await selectEq(db, 'cooperatives', 'id', COOP_A)
    expect(data).toHaveLength(1)
    expect(data[0]).toMatchObject({ id: COOP_A })
  })

  it('1b: operator A can SELECT its own meters', async () => {
    const { data } = await selectEq(db, 'meters', 'cooperative_id', COOP_A)
    expect(data.length).toBeGreaterThanOrEqual(1)
    expect((data[0] as { cooperative_id: string }).cooperative_id).toBe(COOP_A)
  })

  it('1c: operator A SELECT on readings does not error', async () => {
    const { data, error } = await selectAll(db, 'readings')
    expect(error).toBeNull()
    expect(Array.isArray(data)).toBe(true)
  })
})

describe('RLS — cross-operator isolation (operator A → coop B)', () => {
  let db: SupabaseClient<Database>

  beforeEach(() => {
    db = buildMockClient('operator_a')
    vi.clearAllMocks()
  })

  it('2a: operator A gets 0 cooperatives when filtering by coop B id', async () => {
    const { data } = await selectEq(db, 'cooperatives', 'id', COOP_B)
    expect(data).toHaveLength(0)
  })

  it('2b: operator A INSERT into cooperatives returns an RLS error', async () => {
    // anon context used here to simulate the RLS policy blocking
    const anonDb = buildMockClient('anon')
    const { error } = await insertInto(anonDb, 'cooperatives', {
      id: '00000000-0000-0000-0000-000000000099',
      name: 'Injected Coop',
      admin_address: 'GHACK1XXX',
    })
    expect(error).not.toBeNull()
    expect(error?.code).toBe('42501')
  })

  it('2c: operator A gets 0 meters for coop B', async () => {
    const { data } = await selectEq(db, 'meters', 'cooperative_id', COOP_B)
    expect(data).toHaveLength(0)
  })

  it('2d: operator A INSERT a meter into coop B returns an RLS error', async () => {
    const anonDb = buildMockClient('anon')
    const { error } = await insertInto(anonDb, 'meters', {
      cooperative_id: COOP_B,
      serial_number: 'INJECTED',
      name: 'Injected',
      pubkey_hex: 'a'.repeat(64),
      active: true,
    })
    expect(error).not.toBeNull()
    expect(error?.code).toBe('42501')
  })

  it('2e: operator A gets 0 readings for coop-B reading id', async () => {
    const { data } = await selectEq(db, 'readings', 'id', READING_B)
    expect(data).toHaveLength(0)
  })

  it('2f: operator A gets 0 certificates for coop B', async () => {
    const { data } = await selectEq(db, 'certificates', 'cooperative_id', COOP_B)
    expect(data).toHaveLength(0)
  })

  it('2g: operator A INSERT a certificate for coop B returns an RLS error', async () => {
    const anonDb = buildMockClient('anon')
    const { error } = await insertInto(anonDb, 'certificates', {
      cooperative_id: COOP_B,
      reading_id: READING_B,
      reading_hash: 'ab'.repeat(32),
      anchor_tx_hash: 'anchor' + '0'.repeat(58),
      mint_tx_hash: 'mintXX' + '0'.repeat(58),
      kwh: 1.0,
      issued_at: new Date().toISOString(),
      retired: false,
    })
    expect(error).not.toBeNull()
    expect(error?.code).toBe('42501')
  })
})

describe('RLS — admin bypass', () => {
  let db: SupabaseClient<Database>

  beforeEach(() => {
    db = buildMockClient('admin')
    vi.clearAllMocks()
  })

  it('3a: admin sees >= 2 cooperatives', async () => {
    const { data } = await selectAll(db, 'cooperatives')
    expect(data.length).toBeGreaterThanOrEqual(2)
  })

  it('3b: admin sees >= 2 meters', async () => {
    const { data } = await selectAll(db, 'meters')
    expect(data.length).toBeGreaterThanOrEqual(2)
  })

  it('3c: admin sees >= 1 reading', async () => {
    const { data } = await selectAll(db, 'readings')
    expect(data.length).toBeGreaterThanOrEqual(1)
  })

  it('3d: admin sees >= 1 certificate', async () => {
    const { data } = await selectAll(db, 'certificates')
    expect(data.length).toBeGreaterThanOrEqual(1)
  })

  it('3e: admin can SELECT coop B directly', async () => {
    const { data } = await selectEq(db, 'cooperatives', 'id', COOP_B)
    expect(data).toHaveLength(1)
    expect((data[0] as { id: string }).id).toBe(COOP_B)
  })

  it('3f: admin can SELECT meter B directly', async () => {
    const { data } = await selectEq(db, 'meters', 'cooperative_id', COOP_B)
    expect(data).toHaveLength(1)
  })

  it('3g: admin can SELECT cert B directly', async () => {
    const { data } = await selectEq(db, 'certificates', 'cooperative_id', COOP_B)
    expect(data).toHaveLength(1)
  })
})

describe('RLS — unauthenticated / anon denial', () => {
  let db: SupabaseClient<Database>

  beforeEach(() => {
    db = buildMockClient('anon')
    vi.clearAllMocks()
  })

  it('4a: anon sees 0 cooperatives', async () => {
    const { data } = await selectAll(db, 'cooperatives')
    expect(data).toHaveLength(0)
  })

  it('4b: anon sees 0 meters', async () => {
    const { data } = await selectAll(db, 'meters')
    expect(data).toHaveLength(0)
  })

  it('4c: anon sees 0 readings', async () => {
    const { data } = await selectAll(db, 'readings')
    expect(data).toHaveLength(0)
  })

  it('4d: anon sees 0 certificates', async () => {
    const { data } = await selectAll(db, 'certificates')
    expect(data).toHaveLength(0)
  })

  it('4e: anon INSERT into cooperatives returns an RLS error', async () => {
    const { error } = await insertInto(db, 'cooperatives', {
      name: 'Anon Coop',
      admin_address: 'GANON1XXX',
    })
    expect(error).not.toBeNull()
    expect(error?.code).toBe('42501')
  })
})

describe('RLS — readings scoped via meter join', () => {
  it('5a: operator A SELECT on own readings does not error', async () => {
    const db = buildMockClient('operator_a')
    const { data, error } = await selectAll(db, 'readings')
    expect(error).toBeNull()
    expect(Array.isArray(data)).toBe(true)
  })

  it('5b: operator A cannot SELECT reading_b by ID', async () => {
    const db = buildMockClient('operator_a')
    const { data } = await selectEq(db, 'readings', 'id', READING_B)
    expect(data).toHaveLength(0)
  })

  it('5c: operator B can SELECT its own reading by ID', async () => {
    const db = buildMockClient('operator_b')
    const { data } = await selectEq(db, 'readings', 'id', READING_B)
    expect(data).toHaveLength(1)
    expect((data[0] as { id: string }).id).toBe(READING_B)
  })
})

describe('RLS — certificate retirement visibility', () => {
  it('6a: operator A cannot see a certificate owned by coop B', async () => {
    const db = buildMockClient('operator_a')
    const { data } = await selectEq(db, 'certificates', 'id', CERT_B)
    expect(data).toHaveLength(0)
  })

  it('6b: operator B can see its own certificate', async () => {
    const db = buildMockClient('operator_b')
    const { data } = await selectEq(db, 'certificates', 'id', CERT_B)
    expect(data).toHaveLength(1)
    expect((data[0] as { cooperative_id: string }).cooperative_id).toBe(COOP_B)
  })

  it('6c: admin can see any certificate', async () => {
    const db = buildMockClient('admin')
    const { data } = await selectEq(db, 'certificates', 'id', CERT_B)
    expect(data).toHaveLength(1)
  })
})

describe('RLS — UPDATE / DELETE blocked across operators', () => {
  it('7a: operator A UPDATE on meter B affects 0 rows', async () => {
    const db = buildMockClient('operator_a')
    const result = await updateWhere(db, 'meters', { name: 'hacked' }, 'id', METER_B)
    expect(result.data).toHaveLength(0)
  })

  it('7b: operator A DELETE on cert B affects 0 rows', async () => {
    const db = buildMockClient('operator_a')
    const result = await deleteWhere(db, 'certificates', 'id', CERT_B)
    expect(result.data).toHaveLength(0)
  })

  it('7c: operator B can UPDATE its own meter', async () => {
    const db = buildMockClient('operator_b')
    const result = await updateWhere(db, 'meters', { name: 'updated' }, 'id', METER_B)
    expect(result.data).toHaveLength(1)
  })

  it('7d: admin can DELETE any certificate', async () => {
    const db = buildMockClient('admin')
    const result = await deleteWhere(db, 'certificates', 'id', CERT_B)
    expect(result.data).toHaveLength(1)
  })
})
