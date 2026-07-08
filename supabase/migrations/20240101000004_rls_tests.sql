-- Migration 004: RLS validation with pgTAP
-- Runs only in test / local environments (supabase db reset).
--
-- Coverage:
--   1.  Own-data access        — operator A can SELECT its own rows
--   2.  Cross-operator isolation — operator A cannot SELECT/INSERT/UPDATE/DELETE
--                                  rows belonging to operator B (cooperatives,
--                                  meters, readings, certificates)
--   3.  Admin bypass           — admin JWT sees all rows in every RLS table
--   4.  Anon / unauthenticated  — no JWT → zero rows visible on every RLS table
--   5.  Readings scoped via meter — readings are scoped through the parent meter,
--                                   not a direct cooperative_id column
--   6.  Certificate retirement visibility — retired cert visible only to owner
--   7.  INSERT blocked for other operator
--
-- pgTAP docs: https://pgtap.org/

-- ── Load pgTAP ───────────────────────────────────────────────────────────────
create extension if not exists pgtap;

do $$
begin
  -- pgTAP may only be available in certain Postgres builds; skip gracefully.
  if not exists (
    select 1 from pg_proc where proname = 'plan'
      and pronamespace = (select oid from pg_namespace where nspname = 'public')
  ) then
    raise notice 'pgTAP not available – skipping RLS tests';
    return;
  end if;
end;
$$;

-- ── Fixtures ─────────────────────────────────────────────────────────────────
do $$
declare
  coop_b  uuid := '00000000-0000-0000-0000-000000000002';
  meter_b uuid := '00000000-0000-0000-0000-000000000020';
  cert_b  uuid := '00000000-0000-0000-0000-000000000030';
  reading_b uuid := '00000000-0000-0000-0000-000000000040';
begin
  insert into cooperatives (id, name, admin_address) values
    (coop_b, 'Other Cooperative', 'GOTHER1XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX')
    on conflict (id) do nothing;

  insert into meters (id, cooperative_id, serial_number, name, pubkey_hex) values
    (meter_b, coop_b, 'METER-B-001', 'Meter B',
     'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff')
    on conflict (id) do nothing;

  insert into readings
    (id, meter_id, kwh, timestamp, reading_hash, signature_hex)
  values
    (reading_b, meter_b, 5.0, now(),
     'deadbeef' || repeat('0', 56),
     repeat('ff', 64))
    on conflict (id) do nothing;

  insert into certificates
    (id, cooperative_id, reading_id, reading_hash,
     anchor_tx_hash, mint_tx_hash, kwh)
  values
    (cert_b, coop_b, reading_b,
     'deadbeef' || repeat('0', 56),
     'anchor' || repeat('0', 58),
     'mint'   || repeat('0', 60),
     5.0)
    on conflict (id) do nothing;
end;
$$;

-- ── pgTAP test block ─────────────────────────────────────────────────────────
select plan(28);

-- ════════════════════════════════════════════════════════════════════════════
-- 1. OWN-DATA ACCESS  (operator A JWT)
-- ════════════════════════════════════════════════════════════════════════════
select set_config(
  'request.jwt.claims',
  json_build_object(
    'app_metadata', json_build_object(
      'cooperative_id', '00000000-0000-0000-0000-000000000001'
    )
  )::text,
  true
);

select ok(
  (select count(*) from cooperatives
    where id = '00000000-0000-0000-0000-000000000001') = 1,
  '1a: operator A can SELECT its own cooperative'
);

select ok(
  (select count(*) from meters
    where cooperative_id = '00000000-0000-0000-0000-000000000001') >= 1,
  '1b: operator A can SELECT its own meters'
);

select ok(
  (select count(*) from readings r
     join meters m on m.id = r.meter_id
    where m.cooperative_id = '00000000-0000-0000-0000-000000000001') >= 0,
  '1c: operator A SELECT on readings does not error (own scope)'
);

-- ════════════════════════════════════════════════════════════════════════════
-- 2. CROSS-OPERATOR ISOLATION — cooperatives
-- ════════════════════════════════════════════════════════════════════════════
select is(
  (select count(*)::int from cooperatives
    where id = '00000000-0000-0000-0000-000000000002'),
  0,
  '2a: operator A cannot SELECT coop B'
);

-- cooperatives INSERT blocked for other operator's id
do $t$
begin
  perform set_config('request.jwt.claims',
    json_build_object('app_metadata',
      json_build_object('cooperative_id', '00000000-0000-0000-0000-000000000001')
    )::text, true);
end;
$t$;

select throws_ok(
  $q$ insert into cooperatives (id, name, admin_address) values
        ('00000000-0000-0000-0000-000000000099',
         'Injected Coop',
         'GHACK1XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX') $q$,
  '2b: operator A cannot INSERT a new cooperative (blocked by RLS)'
);

-- ════════════════════════════════════════════════════════════════════════════
-- 2. CROSS-OPERATOR ISOLATION — meters
-- ════════════════════════════════════════════════════════════════════════════
select is(
  (select count(*)::int from meters
    where cooperative_id = '00000000-0000-0000-0000-000000000002'),
  0,
  '2c: operator A cannot SELECT meters of coop B'
);

select throws_ok(
  $q$ insert into meters
        (id, cooperative_id, serial_number, name, pubkey_hex) values
        ('00000000-0000-0000-0000-000000000021',
         '00000000-0000-0000-0000-000000000002',
         'INJECTED-METER', 'Injected',
         repeat('aa', 32)) $q$,
  '2d: operator A cannot INSERT a meter into coop B'
);

-- ════════════════════════════════════════════════════════════════════════════
-- 2. CROSS-OPERATOR ISOLATION — readings (via meter join)
-- ════════════════════════════════════════════════════════════════════════════
select is(
  (select count(*)::int from readings
    where id = '00000000-0000-0000-0000-000000000040'),
  0,
  '2e: operator A cannot SELECT reading belonging to coop B'
);

-- ════════════════════════════════════════════════════════════════════════════
-- 2. CROSS-OPERATOR ISOLATION — certificates
-- ════════════════════════════════════════════════════════════════════════════
select is(
  (select count(*)::int from certificates
    where cooperative_id = '00000000-0000-0000-0000-000000000002'),
  0,
  '2f: operator A cannot SELECT certificates of coop B'
);

select throws_ok(
  $q$ insert into certificates
        (id, cooperative_id, reading_id, reading_hash,
         anchor_tx_hash, mint_tx_hash, kwh)
      values
        ('00000000-0000-0000-0000-000000000031',
         '00000000-0000-0000-0000-000000000002',
         '00000000-0000-0000-0000-000000000040',
         repeat('ab', 32),
         'anchor' || repeat('0', 58),
         'mintXX' || repeat('0', 58),
         1.0) $q$,
  '2g: operator A cannot INSERT a certificate for coop B'
);

-- ════════════════════════════════════════════════════════════════════════════
-- 3. ADMIN BYPASS
-- ════════════════════════════════════════════════════════════════════════════
select set_config(
  'request.jwt.claims',
  json_build_object(
    'app_metadata', json_build_object('role', 'admin')
  )::text,
  true
);

select ok(
  (select count(*) from cooperatives) >= 2,
  '3a: admin can SELECT all cooperatives (>= 2)'
);

select ok(
  (select count(*) from meters) >= 2,
  '3b: admin can SELECT all meters (>= 2)'
);

select ok(
  (select count(*) from readings) >= 1,
  '3c: admin can SELECT all readings (>= 1)'
);

select ok(
  (select count(*) from certificates) >= 1,
  '3d: admin can SELECT all certificates (>= 1)'
);

-- admin can see coop B explicitly
select is(
  (select count(*)::int from cooperatives
    where id = '00000000-0000-0000-0000-000000000002'),
  1,
  '3e: admin can SELECT coop B directly'
);

select is(
  (select count(*)::int from meters
    where cooperative_id = '00000000-0000-0000-0000-000000000002'),
  1,
  '3f: admin can SELECT meter B directly'
);

select is(
  (select count(*)::int from certificates
    where cooperative_id = '00000000-0000-0000-0000-000000000002'),
  1,
  '3g: admin can SELECT cert B directly'
);

-- ════════════════════════════════════════════════════════════════════════════
-- 4. ANON / UNAUTHENTICATED (empty JWT claims)
-- ════════════════════════════════════════════════════════════════════════════
select set_config('request.jwt.claims', '{}', true);

select is(
  (select count(*)::int from cooperatives),
  0,
  '4a: unauthenticated user sees 0 cooperatives'
);

select is(
  (select count(*)::int from meters),
  0,
  '4b: unauthenticated user sees 0 meters'
);

select is(
  (select count(*)::int from readings),
  0,
  '4c: unauthenticated user sees 0 readings'
);

select is(
  (select count(*)::int from certificates),
  0,
  '4d: unauthenticated user sees 0 certificates'
);

-- INSERT also blocked for anon
select throws_ok(
  $q$ insert into cooperatives (name, admin_address) values
        ('Anon Coop', 'GANON1XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX') $q$,
  '4e: unauthenticated user cannot INSERT a cooperative'
);

-- ════════════════════════════════════════════════════════════════════════════
-- 5. READINGS SCOPED VIA METER JOIN
-- ════════════════════════════════════════════════════════════════════════════
-- Switch back to operator A; seed meter_a has cooperative_id = coop_a
select set_config(
  'request.jwt.claims',
  json_build_object(
    'app_metadata', json_build_object(
      'cooperative_id', '00000000-0000-0000-0000-000000000001'
    )
  )::text,
  true
);

-- Operator A can see own readings (seed meter is attached to coop A)
-- Result may be 0 if no readings exist yet for seed meter — query must not error.
select ok(
  (select count(*) from readings r
     join meters m on m.id = r.meter_id
    where m.cooperative_id = '00000000-0000-0000-0000-000000000001') >= 0,
  '5a: operator A SELECT on own readings via meter join does not error'
);

-- Operator A CANNOT see coop-B reading even when queried by reading id
select is(
  (select count(*)::int from readings
    where id = '00000000-0000-0000-0000-000000000040'),
  0,
  '5b: operator A cannot SELECT reading_b by ID (belongs to coop B meter)'
);

-- ════════════════════════════════════════════════════════════════════════════
-- 6. CERTIFICATE RETIREMENT VISIBILITY
-- ════════════════════════════════════════════════════════════════════════════
-- Mark cert_b as retired (as admin so we can write it)
select set_config(
  'request.jwt.claims',
  json_build_object('app_metadata', json_build_object('role', 'admin'))::text,
  true
);

update certificates
set retired = true, retired_at = now(), retired_by = 'test-admin'
where id = '00000000-0000-0000-0000-000000000030';

-- Now as operator A — should still not see the retired cert_b
select set_config(
  'request.jwt.claims',
  json_build_object(
    'app_metadata', json_build_object(
      'cooperative_id', '00000000-0000-0000-0000-000000000001'
    )
  )::text,
  true
);

select is(
  (select count(*)::int from certificates
    where id = '00000000-0000-0000-0000-000000000030' and retired = true),
  0,
  '6a: retired cert_b not visible to operator A'
);

-- As operator B (coop_b) — should see its own retired cert
select set_config(
  'request.jwt.claims',
  json_build_object(
    'app_metadata', json_build_object(
      'cooperative_id', '00000000-0000-0000-0000-000000000002'
    )
  )::text,
  true
);

select is(
  (select count(*)::int from certificates
    where id = '00000000-0000-0000-0000-000000000030' and retired = true),
  1,
  '6b: operator B can see its own retired certificate'
);

-- ════════════════════════════════════════════════════════════════════════════
-- 7. UPDATE / DELETE BLOCKED ACROSS OPERATORS
-- ════════════════════════════════════════════════════════════════════════════
select set_config(
  'request.jwt.claims',
  json_build_object(
    'app_metadata', json_build_object(
      'cooperative_id', '00000000-0000-0000-0000-000000000001'
    )
  )::text,
  true
);

-- UPDATE on coop B's meter should affect 0 rows (RLS filters out the row)
select is(
  (with upd as (
     update meters set name = 'hacked'
      where id = '00000000-0000-0000-0000-000000000020'
      returning id
   ) select count(*)::int from upd),
  0,
  '7a: operator A UPDATE on meter B affects 0 rows'
);

-- DELETE on coop B's certificate should affect 0 rows
select is(
  (with del as (
     delete from certificates
      where id = '00000000-0000-0000-0000-000000000030'
      returning id
   ) select count(*)::int from del),
  0,
  '7b: operator A DELETE on cert B affects 0 rows'
);

select * from finish();
