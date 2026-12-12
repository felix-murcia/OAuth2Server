-- Al deshabilitar o borrar un usuario se anulan sus códigos y tokens en su aplicación
CREATE FUNCTION revoke_user_authorizations() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    app VARCHAR(100) := (SELECT client_id FROM applications WHERE id = OLD.application_id);
BEGIN
    DELETE FROM oauth2_authorization WHERE principal_name = OLD.username AND registered_client_id = app;
    -- La revocación también deja rastro: el token borrado ya no dirá de quién era
    IF FOUND THEN
        INSERT INTO access_audit (occurred_at, event, username, client_id)
        VALUES (now(), 'TOKENS_REVOKED', OLD.username, app);
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER usuarios_revoke_on_disable
    AFTER UPDATE OF enabled ON usuarios
    FOR EACH ROW WHEN (OLD.enabled AND NOT NEW.enabled)
    EXECUTE FUNCTION revoke_user_authorizations();

CREATE TRIGGER usuarios_revoke_on_delete
    AFTER DELETE ON usuarios
    FOR EACH ROW EXECUTE FUNCTION revoke_user_authorizations();
