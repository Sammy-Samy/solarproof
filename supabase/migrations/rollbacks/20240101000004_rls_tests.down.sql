-- Rollback 004: Remove pgTAP test fixtures inserted by the migration.
-- The pgTAP extension itself is left in place as other tests may use it.
-- The RLS policies themselves are defined in migration 003 and rolled back there.

delete from certificates where id = '00000000-0000-0000-0000-000000000030';
delete from readings     where id = '00000000-0000-0000-0000-000000000040';
delete from meters       where id = '00000000-0000-0000-0000-000000000020';
delete from cooperatives where id = '00000000-0000-0000-0000-000000000002';
