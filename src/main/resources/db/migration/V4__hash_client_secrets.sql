-- Cifra con BCrypt los secretos de cliente guardados en claro; las aplicaciones usan el mismo secreto
CREATE EXTENSION IF NOT EXISTS pgcrypto;

UPDATE applications
SET client_secret = '{bcrypt}' || crypt(regexp_replace(client_secret, '^\{noop\}', ''), gen_salt('bf', 10))
WHERE client_secret NOT LIKE '{bcrypt}%';
