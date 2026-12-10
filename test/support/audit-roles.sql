\getenv fixture_password POSTGRES_PASSWORD
CREATE ROLE anon;
CREATE ROLE authenticated;
CREATE ROLE service_role BYPASSRLS;
CREATE ROLE authenticator LOGIN NOINHERIT PASSWORD :'fixture_password';
GRANT anon, authenticated, service_role TO authenticator;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, DELETE ON TABLES TO service_role;
