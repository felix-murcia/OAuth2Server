-- Esquema de OAuth2Server. Sin usuarios, clientes ni secretos: se cargan aparte en cada entorno.

CREATE TABLE applications (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    description VARCHAR(255),
    client_id VARCHAR(100) NOT NULL UNIQUE,
    client_secret VARCHAR(255) NOT NULL,
    redirect_uri VARCHAR(500),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_applications_client_id ON applications(client_id);

-- Cada usuario pertenece a una sola aplicación; application_id NULL = administración de OAuth2Server
CREATE TABLE usuarios (
    id BIGSERIAL PRIMARY KEY,
    application_id BIGINT REFERENCES applications(id) ON DELETE CASCADE,
    username VARCHAR(50) NOT NULL,
    email VARCHAR(100) NOT NULL,
    password VARCHAR(255) NOT NULL,
    full_name VARCHAR(255),
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_password_change_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_usuarios_app_username UNIQUE NULLS NOT DISTINCT (application_id, username),
    CONSTRAINT uk_usuarios_app_email UNIQUE NULLS NOT DISTINCT (application_id, email)
);
CREATE INDEX idx_usuarios_username ON usuarios(username);
CREATE INDEX idx_usuarios_email ON usuarios(email);

CREATE TABLE roles (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(50) NOT NULL UNIQUE,
    description VARCHAR(255)
);

CREATE TABLE usuario_rol (
    id BIGSERIAL PRIMARY KEY,
    usuario_id BIGINT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    rol_id BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    granted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_usuario_rol UNIQUE (usuario_id, rol_id)
);
CREATE INDEX idx_usuario_rol_usuario ON usuario_rol(usuario_id);
CREATE INDEX idx_usuario_rol_rol ON usuario_rol(rol_id);

CREATE TABLE access_audit (
    id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL,
    event VARCHAR(30) NOT NULL,
    username VARCHAR(100),
    client_id VARCHAR(100),
    ip VARCHAR(45),
    detail VARCHAR(100)
);
CREATE INDEX idx_access_audit_occurred_at ON access_audit (occurred_at);
CREATE INDEX idx_access_audit_username ON access_audit (username, occurred_at);
CREATE INDEX idx_access_audit_client ON access_audit (client_id, occurred_at);

INSERT INTO roles (name, description) VALUES
    ('ROLE_ADMIN', 'Administrador del sistema'),
    ('ROLE_USER', 'Usuario estándar'),
    ('ROLE_API', 'Acceso a APIs');
