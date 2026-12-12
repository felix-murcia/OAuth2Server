-- Al deshabilitar o borrar un usuario se anulan sus códigos y tokens en su aplicación
CREATE FUNCTION revoke_user_authorizations() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM oauth2_authorization
    WHERE principal_name = OLD.username
      AND registered_client_id = (SELECT client_id FROM applications WHERE id = OLD.application_id);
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
