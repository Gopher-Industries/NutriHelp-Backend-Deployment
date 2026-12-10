-- Apply after migration 005, with Supabase Cron enabled. Re-run under the same
-- scheduler role to update its named job. The role must be allowed to delete
-- expired audit rows under RLS.
SELECT cron.schedule(
  'nutrihelp-mcp-audit-retention',
  '* * * * *',
  $$SELECT public.purge_expired_mcp_audit_events()$$
);
