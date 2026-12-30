-- Safe SQL samples
CREATE PROCEDURE find_user_safe @name NVARCHAR(50) AS
BEGIN
    SELECT id, display_name FROM users WHERE name = @name;
END;

CREATE FUNCTION safe_elevated_fn() RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    DELETE FROM sessions WHERE expires_at < NOW();
END;
$$;

GRANT SELECT, INSERT ON TABLE app_events TO app_reader;
