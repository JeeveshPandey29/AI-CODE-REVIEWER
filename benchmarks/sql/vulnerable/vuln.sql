-- Vulnerable SQL samples
CREATE PROCEDURE find_user @name NVARCHAR(50) AS
BEGIN
    DECLARE @sql NVARCHAR(500);
    EXEC('SELECT * FROM users WHERE name = ''' + @name + '''');
END;

EXEC xp_cmdshell 'whoami';

GRANT ALL PRIVILEGES ON DATABASE app TO PUBLIC;

CREATE USER app_svc WITH PASSWORD 'SuperSecretDbPassword99!';

SELECT MD5(password) FROM users;

CREATE FUNCTION elevated_fn() RETURNS void AS $$
BEGIN
    PERFORM 1;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DELETE FROM audit_logs;
