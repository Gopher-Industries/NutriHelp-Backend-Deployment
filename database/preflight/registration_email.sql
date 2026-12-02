-- Read-only. Run on the target database before migration 006.
-- Return counts only; reconcile affected accounts with their owners first.
SELECT
  count(*) FILTER (WHERE copies > 1) AS conflicting_email_groups,
  coalesce(sum(noncanonical), 0) AS noncanonical_email_rows
FROM (
  SELECT count(*) AS copies,
         count(*) FILTER (WHERE email <> lower(btrim(email))) AS noncanonical
  FROM public.users
  WHERE email IS NOT NULL
  GROUP BY lower(btrim(email))
) AS grouped;
