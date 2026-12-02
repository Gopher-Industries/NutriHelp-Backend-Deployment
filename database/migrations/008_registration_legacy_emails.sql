-- Compatible with databases that have historical duplicate emails or already ran 006.
BEGIN;
SET LOCAL lock_timeout = '5s';

ALTER TABLE public.users ADD COLUMN IF NOT EXISTS registration_email_key text;
CREATE UNIQUE INDEX IF NOT EXISTS users_registration_email_key_unique
  ON public.users (registration_email_key);

CREATE OR REPLACE FUNCTION public.registration_email_exists(p_email text)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path = ''
AS $$
  SELECT EXISTS (SELECT 1 FROM public.users WHERE lower(btrim(email)) = lower(btrim(p_email)));
$$;
REVOKE ALL ON FUNCTION public.registration_email_exists(text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.registration_email_exists(text) TO service_role;

-- NULL keys identify pre-migration rows. Never choose a winner among those rows.
CREATE OR REPLACE FUNCTION public.set_registration_email_key()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF lower(btrim(OLD.email)) IS NOT DISTINCT FROM lower(btrim(NEW.email)) THEN
      NEW.registration_email_key := OLD.registration_email_key;
      RETURN NEW;
    END IF;
  END IF;
  NEW.registration_email_key := lower(btrim(NEW.email));
  IF EXISTS (
    SELECT 1 FROM public.users u
    WHERE u.registration_email_key IS NULL
      AND lower(btrim(u.email)) = NEW.registration_email_key
  ) THEN
    RAISE EXCEPTION USING ERRCODE = 'NH409', MESSAGE = 'Email is already registered';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.set_registration_email_key() FROM PUBLIC, anon, authenticated;
CREATE OR REPLACE TRIGGER users_set_registration_email_key
  BEFORE INSERT OR UPDATE OF email, registration_email_key ON public.users
  FOR EACH ROW EXECUTE FUNCTION public.set_registration_email_key();
NOTIFY pgrst, 'reload schema';
COMMIT;
