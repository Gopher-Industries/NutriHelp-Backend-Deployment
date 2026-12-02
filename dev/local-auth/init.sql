\getenv auth_password REG_AUTH
\getenv rest_password REG_REST
CREATE ROLE supabase_auth_admin LOGIN PASSWORD :'auth_password';
CREATE SCHEMA auth AUTHORIZATION supabase_auth_admin;
ALTER ROLE supabase_auth_admin SET search_path TO auth, public;
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE service_role NOLOGIN BYPASSRLS;
CREATE ROLE authenticator LOGIN NOINHERIT PASSWORD :'rest_password';
GRANT anon, authenticated, service_role TO authenticator;
CREATE TABLE user_roles(id serial PRIMARY KEY, role_name text NOT NULL);
INSERT INTO user_roles(role_name) VALUES ('user');
CREATE TABLE users(user_id serial PRIMARY KEY, email text NOT NULL, name text NOT NULL,
  password text NOT NULL, mfa_enabled boolean NOT NULL DEFAULT true, role_id int DEFAULT 1 REFERENCES user_roles,
  contact_number jsonb, address jsonb);
CREATE TABLE mfatokens(id serial PRIMARY KEY, user_id int REFERENCES users,
  token int NOT NULL, expiry timestamptz NOT NULL, is_used boolean NOT NULL);
CREATE TABLE profiles(id uuid PRIMARY KEY, email text NOT NULL, name text, contact_number text, address text);
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_profile ON profiles TO authenticated USING (id::text = (current_setting('request.jwt.claims',true)::json->>'sub'))
 WITH CHECK (id::text = (current_setting('request.jwt.claims',true)::json->>'sub'));
CREATE TABLE brute_force_logs(id serial PRIMARY KEY, email text, ip_address text, success boolean, created_at timestamptz DEFAULT now());
CREATE TABLE audit_logs(user_id text, event_type text, ip_address text, user_agent text, details jsonb);
GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
GRANT ALL ON ALL TABLES IN SCHEMA public TO service_role;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO service_role;
GRANT INSERT ON audit_logs TO anon;
GRANT INSERT, SELECT ON profiles TO authenticated;
