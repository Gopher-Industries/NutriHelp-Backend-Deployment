BEGIN;

-- An older server may have left multiple unused challenges. Refuse the
-- migration in that case rather than silently choosing a user's valid code.
CREATE UNIQUE INDEX IF NOT EXISTS mfatokens_one_unused_per_user
  ON public.mfatokens (user_id) WHERE is_used = false;

CREATE OR REPLACE FUNCTION public.issue_mfa_token(p_user_id integer, p_token integer)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $$
BEGIN
  -- Serialize replacement even when the user has no previous challenge.
  PERFORM 1 FROM public.users WHERE user_id = p_user_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'MFA account unavailable';
  END IF;
  UPDATE public.mfatokens SET is_used = true WHERE user_id = p_user_id AND is_used = false;
  INSERT INTO public.mfatokens (user_id, token, expiry, is_used)
    VALUES (p_user_id, p_token, clock_timestamp() + interval '10 minutes', false);
END;
$$;

REVOKE ALL ON FUNCTION public.issue_mfa_token(integer, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.issue_mfa_token(integer, integer) TO service_role;
COMMIT;
