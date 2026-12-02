-- Only for the isolated registration database. Preserve existing test accounts.
BEGIN;
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS first_name text, ADD COLUMN IF NOT EXISTS last_name text,
  ADD COLUMN IF NOT EXISTS image_id int, ADD COLUMN IF NOT EXISTS registration_date timestamptz DEFAULT now(),
  ADD COLUMN IF NOT EXISTS last_login timestamptz, ADD COLUMN IF NOT EXISTS account_status text DEFAULT 'active',
  ADD COLUMN IF NOT EXISTS profile_encrypted text, ADD COLUMN IF NOT EXISTS profile_encryption_iv text,
  ADD COLUMN IF NOT EXISTS profile_encryption_auth_tag text, ADD COLUMN IF NOT EXISTS profile_encryption_key_version text;
DO $$
DECLARE item record;
BEGIN
  FOR item IN SELECT * FROM (VALUES
    ('dietary_requirements','dietary_requirement_id'),('allergies','allergy_id'),('cuisines','cuisine_id'),
    ('dislikes','dislike_id'),('health_conditions','health_condition_id'),('spice_levels','spice_level_id'),
    ('cooking_methods','cooking_method_id')) AS refs(tbl,col)
  LOOP
    EXECUTE format('CREATE TABLE IF NOT EXISTS %I(id serial PRIMARY KEY,name text)',item.tbl);
    EXECUTE format('CREATE TABLE IF NOT EXISTS %I(user_id integer REFERENCES users,%I integer REFERENCES %I,PRIMARY KEY(user_id,%I))','user_'||item.tbl,item.col,item.tbl,item.col);
  END LOOP;
END $$;
CREATE TABLE IF NOT EXISTS user_preference_states(user_id integer PRIMARY KEY REFERENCES users,
  health_context jsonb,notification_preferences jsonb,ui_settings jsonb);
CREATE TABLE IF NOT EXISTS meal_plan(id serial PRIMARY KEY,user_id integer REFERENCES users,meal_type text,recipes jsonb);
CREATE TABLE IF NOT EXISTS recipes(id serial PRIMARY KEY,recipe_name text,cuisine_id int REFERENCES cuisines,
  cooking_method_id int REFERENCES cooking_methods,total_servings numeric,preparation_time numeric,calories numeric,
  fat numeric,carbohydrates numeric,protein numeric,fiber numeric,vitamin_a numeric,vitamin_b numeric,vitamin_c numeric,
  vitamin_d numeric,sodium numeric,sugar numeric,allergy text,dislike text);
CREATE TABLE IF NOT EXISTS recipe_meal(user_id int REFERENCES users,mealplan_id int REFERENCES meal_plan,
  recipe_id int REFERENCES recipes,PRIMARY KEY(user_id,mealplan_id,recipe_id));
GRANT SELECT ON ALL TABLES IN SCHEMA public TO service_role;
NOTIFY pgrst,'reload schema';
COMMIT;
