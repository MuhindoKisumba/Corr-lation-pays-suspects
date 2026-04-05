/* =====================================================
    CORRELATION PAYS SUSPECTS (SOC AVANCE)
===================================================== */

-------------------------------------------------------
-- 1 Pays suspects
-------------------------------------------------------

CREATE TABLE IF NOT EXISTS suspicious_countries (
    country_code TEXT PRIMARY KEY,
    country_name TEXT,
    risk_level TEXT
);

-- Exemple (à adapter)
INSERT INTO suspicious_countries VALUES
('RU','Russia','HIGH'),
('CN','China','HIGH'),
('KP','North Korea','CRITICAL'),
('IR','Iran','HIGH')
ON CONFLICT DO NOTHING;

-------------------------------------------------------
-- 2 Historique des connexions
-------------------------------------------------------

CREATE TABLE IF NOT EXISTS user_geo_history (
    id SERIAL PRIMARY KEY,
    username TEXT,
    ip TEXT,
    country TEXT,
    city TEXT,
    login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-------------------------------------------------------
-- 3 Fonction détection pays suspect
-------------------------------------------------------

CREATE OR REPLACE FUNCTION is_suspicious_country(p_country TEXT)
RETURNS BOOLEAN AS $$
BEGIN
    RETURN EXISTS (
        SELECT 1
        FROM suspicious_countries
        WHERE country_code = p_country
    );
END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 4 Détection impossible travel
-------------------------------------------------------

CREATE OR REPLACE FUNCTION detect_impossible_travel(
    p_username TEXT,
    p_country TEXT
)
RETURNS BOOLEAN AS $$
DECLARE
    last_country TEXT;
    last_time TIMESTAMP;
BEGIN

    SELECT country, login_time
    INTO last_country, last_time
    FROM user_geo_history
    WHERE username = p_username
    ORDER BY login_time DESC
    LIMIT 1;

    IF last_country IS NULL THEN
        RETURN FALSE;
    END IF;

    -- changement de pays rapide (< 1 heure)
    IF last_country <> p_country
       AND last_time >= NOW() - INTERVAL '1 hour' THEN
        RETURN TRUE;
    END IF;

    RETURN FALSE;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 5 Fonction corrélation globale
-------------------------------------------------------

CREATE OR REPLACE FUNCTION geo_correlation_engine()
RETURNS TRIGGER AS $$
DECLARE
    ip TEXT;
    country TEXT;
BEGIN

    ip := NEW.client_addr;

    IF ip IS NULL THEN
        RETURN NEW;
    END IF;

    --  récupérer pays
    country := get_country_from_ip(ip);

    -- stocker historique
    INSERT INTO user_geo_history(username, ip, country)
    VALUES (NEW.username, ip, country);

    ---------------------------------------------------
    --  CAS 1 : pays suspect
    ---------------------------------------------------
    IF is_suspicious_country(country) THEN

        INSERT INTO audit_log(username, action, query, client_addr)
        VALUES (
            NEW.username,
            'SUSPICIOUS_COUNTRY',
            'Connexion depuis pays à risque: ' || country,
            ip
        );

        PERFORM send_security_alert(
            NEW.username,
            70,
            ip
        );

    END IF;

    ---------------------------------------------------
    --  CAS 2 : impossible travel
    ---------------------------------------------------
    IF detect_impossible_travel(NEW.username, country) THEN

        INSERT INTO audit_log(username, action, query, client_addr)
        VALUES (
            NEW.username,
            'IMPOSSIBLE_TRAVEL',
            'Changement rapide de pays: ' || country,
            ip
        );

        -- score élevé
        PERFORM send_security_alert(
            NEW.username,
            90,
            ip
        );

        -- blocage
        EXECUTE format('ALTER ROLE %I NOLOGIN;', NEW.username);

        PERFORM block_ip_everywhere(
            ip,
            'Impossible travel attack'
        );

    END IF;

    RETURN NEW;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 6 Trigger corrélation
-------------------------------------------------------

DROP TRIGGER IF EXISTS geo_correlation_trigger ON audit_log;

CREATE TRIGGER geo_correlation_trigger
AFTER INSERT ON audit_log
FOR EACH ROW
EXECUTE FUNCTION geo_correlation_engine();

-------------------------------------------------------
-- 7 Dashboard
-------------------------------------------------------

CREATE OR REPLACE VIEW geo_security_dashboard AS
SELECT
    username,
    ip,
    country,
    login_time
FROM user_geo_history
ORDER BY login_time DESC;

-------------------------------------------------------
-- 8 Requêtes utiles
-------------------------------------------------------

-- Pays les plus suspects
-- SELECT country, COUNT(*)
-- FROM user_geo_history
-- GROUP BY country
-- ORDER BY COUNT(*) DESC;

-- Détection anomalies
-- SELECT * FROM audit_log
-- WHERE action IN ('SUSPICIOUS_COUNTRY','IMPOSSIBLE_TRAVEL');
