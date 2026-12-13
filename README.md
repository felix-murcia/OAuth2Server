[![CI](https://github.com/felix-murcia/OAuth2Server/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/felix-murcia/OAuth2Server/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Java](https://img.shields.io/badge/java-21-ED8B00?logo=openjdk&logoColor=white)](https://openjdk.org/)
[![Spring Boot](https://img.shields.io/badge/spring%20boot-3.5-6DB33F?logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Spring Authorization Server](https://img.shields.io/badge/spring%20authorization%20server-6DB33F?logo=spring&logoColor=white)](https://docs.spring.io/spring-security/reference/servlet/oauth2/authorization-server/index.html)
[![PostgreSQL](https://img.shields.io/badge/postgresql-15-blue?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Flyway](https://img.shields.io/badge/flyway-migrations-CC0200?logo=flyway&logoColor=white)](https://flywaydb.org/)
[![Maven](https://img.shields.io/badge/maven-3.9%2B-C71A36?logo=apachemaven&logoColor=white)](https://maven.apache.org/)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)](deploy/compose.yaml)
[![Kubernetes](https://img.shields.io/badge/kubernetes-manifests-326CE5?logo=kubernetes&logoColor=white)](deploy/kubernetes)
[![OpenID Connect](https://img.shields.io/badge/openid%20connect-1.0-F78C40?logo=openid&logoColor=white)](https://openid.net/developers/how-connect-works/)
[![OAuth2 / PKCE](https://img.shields.io/badge/auth-OAuth2%20%2B%20PKCE-orange?logo=openid&logoColor=white)](#5-comprobar-el-inicio-de-sesión)
[![Architecture](https://img.shields.io/badge/architecture-hexagonal-blueviolet)](#%EF%B8%8F-arquitectura)

# OAuth2Server

OAuth2Server es un servidor de autenticación basado en **Spring Boot** que emite tokens JWT firmados. Sirve para que otras aplicaciones puedan autenticar usuarios de forma segura.

---

## 🏗️ Arquitectura

Este proyecto implementa **Arquitectura Hexagonal** (Ports and Adapters) para mantener el código limpio, testeable y desacoplado del framework.

```
src/main/java/com/oauth/
├── domain/                    # 🔵 NÚCLEO (Domain) - Entidades puras y Records (Sin dependencias de frameworks)
│
├── application/               # 🟢 CASOS DE USO (Application)
│   ├── in/                    # Puertos de entrada (Interfaces que exponen los casos de uso)
│   ├── out/                   # Puertos de salida (Interfaces como RepositoryPorts)
│   └── service/               # Implementación agnóstica de los casos de uso
│
├── infrastructure/            # 🟠 INFRAESTRUCTURA Y ADAPTADORES (Infrastructure)
│   ├── config/                # Configuraciones de Spring, Flyway, y Beans
│   ├── input/                 # Adaptadores "Driven" (Controladores REST y Service Adapters)
│   ├── output/                # Adaptadores "Driving" (JPA Entities, adaptadores de DB concretos)
│   └── security/              # Tokens JWT, Filtros HTTP, y CustomUserDetailsServices
```



### Principios aplicados
- **Dominio limpio**: La lógica de negocio no depende de frameworks
- **Puertos**: Interfaces que definen contratos entre capas
- **Adaptadores**: Implementaciones concretas de los puertos
- **Inversión de dependencias**: Las dependencias apuntan hacia el dominio

### Refactorización y Limpieza Rigurosa (Implementado)
- **Dominio y Aplicación Pura**: El núcleo no conoce `jakarta.servlet`, `@Entity` de JPA ni lógicas web. Las dependencias externas en Beans incompatibles se extrajeron.
- **Seguridad segregada**: Todo el control de filtros web, extracción del Client ID, Detalles de autenticación explícitos, y OAuth2 Authorization Server operan estrictamente en `infrastructure/security` y `infrastructure/config`.
- **Adaptación en la Persistencia y Enrutamiento**: El flujo JWT se mantiene mediante adaptadores de infraestructura para evitar contaminar la lectura del Access Token con base de datos durante la autorización.

---

## 🚀 Instalación paso a paso

Con estos pasos tendrás el servidor funcionando con Docker, un usuario y una aplicación cliente que puede iniciar sesión.

### Requisitos

- Git
- Docker con Docker Compose v2
- `openssl` y `basenc` (incluidos en Linux) para probar el inicio de sesión

### 1. Descargar y configurar

```bash
git clone https://github.com/felix-murcia/OAuth2Server.git
cd OAuth2Server
cp deploy/.env.example deploy/.env
sed -i "s/^DB_PASSWORD=.*/DB_PASSWORD=$(openssl rand -hex 24)/" deploy/.env
```

Revisa `deploy/.env`. Para una prueba local no hace falta cambiar nada más. Si el puerto 8080 está ocupado, cambia `PORT` y también `ISSUER_URL`.

### 2. Arrancar

```bash
docker compose -f deploy/compose.yaml up -d --build --wait
curl http://localhost:8080/actuator/health
```

La última orden debe responder `{"status":"UP"...}`. Al arrancar, Flyway crea el esquema; no carga usuarios, aplicaciones ni secretos.

### 3. Registrar una aplicación cliente

Las contraseñas y los secretos se guardan con BCrypt. Esta función genera el hash de un valor:

```bash
bcrypt() { printf '%s' "$1" | docker run --rm -i httpd:alpine htpasswd -niBC 10 x | cut -d: -f2 | tr -d '\n'; }
db() { docker compose -f deploy/compose.yaml exec -T db psql -v ON_ERROR_STOP=1 -U oauth2 -d oauth2 "$@"; }
```

```bash
CLIENT_SECRET=$(openssl rand -hex 24)
echo "Secreto de application-1 (guárdalo): $CLIENT_SECRET"

db -v secret="{bcrypt}$(bcrypt "$CLIENT_SECRET")" <<'SQL'
INSERT INTO applications (name, client_id, client_secret, redirect_uri, description)
VALUES ('application-1', 'application-1', :'secret', 'http://localhost:3000/callback', 'Primera aplicación');
SQL
```

En una aplicación real, cambia la URL de callback por la suya. Debe coincidir exactamente con la que envíe.

### 4. Crear los usuarios

Cada usuario pertenece a una sola aplicación y solo puede iniciar sesión en ella.

```bash
read -rsp 'Contraseña para el usuario: ' USER_PASSWORD; echo

db -v password="{bcrypt}$(bcrypt "$USER_PASSWORD")" <<'SQL'
INSERT INTO usuarios (application_id, username, email, password)
SELECT id, 'usuario1', 'usuario1@example.com', :'password' FROM applications WHERE client_id = 'application-1';

INSERT INTO usuario_rol (usuario_id, rol_id)
SELECT u.id, r.id FROM usuarios u, roles r WHERE u.username = 'usuario1' AND r.name = 'ROLE_USER';
SQL
```

Para administrar el servidor (crear usuarios con `POST /user` o consultar `/actuator`) necesitas además un usuario sin aplicación y con `ROLE_ADMIN`:

```bash
read -rsp 'Contraseña para admin: ' ADMIN_PASSWORD; echo

db -v password="{bcrypt}$(bcrypt "$ADMIN_PASSWORD")" <<'SQL'
INSERT INTO usuarios (username, email, password) VALUES ('admin', 'admin@example.com', :'password');

INSERT INTO usuario_rol (usuario_id, rol_id)
SELECT u.id, r.id FROM usuarios u, roles r
WHERE u.username = 'admin' AND u.application_id IS NULL AND r.name = 'ROLE_ADMIN';
SQL
```

### 5. Comprobar el inicio de sesión

Genera el `code_verifier`, el `code_challenge` y la URL de autorización:

```bash
CODE_VERIFIER=$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')
CODE_CHALLENGE=$(printf %s "$CODE_VERIFIER" | openssl dgst -sha256 -binary | basenc --base64url | tr -d '=\n')
STATE=$(openssl rand -hex 16)
echo "http://localhost:8080/oauth2/authorize?response_type=code&client_id=application-1&redirect_uri=http://localhost:3000/callback&scope=openid%20profile%20email&state=$STATE&code_challenge=$CODE_CHALLENGE&code_challenge_method=S256"
```

Abre esa URL en el navegador e inicia sesión con `usuario1`. El navegador irá a `http://localhost:3000/callback?code=...&state=...`. Aunque allí no haya nada escuchando, copia el valor de `code` de la barra de direcciones, comprueba que `state` es el tuyo y canjéalo (caduca a los pocos minutos):

```bash
read -rp 'code: ' CODE
curl -X POST http://localhost:8080/oauth2/token \
  -u "application-1:$CLIENT_SECRET" \
  -d grant_type=authorization_code \
  -d "code=$CODE" \
  -d redirect_uri=http://localhost:3000/callback \
  -d "code_verifier=$CODE_VERIFIER"
```

Si recibes `access_token`, `refresh_token` e `id_token`, la instalación funciona.

### 6. Configurar tu aplicación

| Ajuste | Valor |
|--------|-------|
| Issuer / descubrimiento | `http://localhost:8080` (`/.well-known/openid-configuration`) |
| `client_id` | `application-1` |
| Secreto | el generado en el paso 3 |
| Flujo | Authorization Code con PKCE (`S256`) |
| Scopes | `openid profile email` |

Tu aplicación debe generar un `state` aleatorio en cada inicio de sesión, ligarlo al navegador y validarlo en el retorno. Aunque renueve el `refresh_token`, a los 30 días el usuario tiene que volver a entrar.

---

## 🌐 Puesta en producción

1. Publica el servidor con **HTTPS** detrás de un proxy inverso o un túnel. El puerto solo escucha en `127.0.0.1`; el proxy debe sobrescribir las cabeceras `X-Forwarded-*`.
2. Pon en `deploy/.env` la URL pública en `ISSUER_URL` y los orígenes reales en `CORS_ALLOWED_ORIGINS`, y vuelve a ejecutar `docker compose -f deploy/compose.yaml up -d --wait`.
3. Desde fuera solo necesita ser accesible el inicio de sesión. Las aplicaciones de la misma máquina pueden llamar al resto por una red interna de Docker.
4. Haz copias de seguridad de la base de datos y de la clave de firma, y guárdalas cifradas:

```bash
docker compose -f deploy/compose.yaml exec -T db pg_dump -U oauth2 oauth2 > oauth2.sql
docker compose -f deploy/compose.yaml cp app:/app/keys/signing-key.jwk .
```

`docker compose -f deploy/compose.yaml down` detiene el servicio y conserva los datos. Con `-v` los **borra**.

---

## ☸️ Kubernetes

Los manifiestos de `deploy/kubernetes` son un punto de partida; adáptalos a tu clúster.

1. Construye la imagen y súbela a tu registro:
   ```bash
   docker build -f deploy/Dockerfile -t registry.example.com/oauth2server:latest .
   docker push registry.example.com/oauth2server:latest
   ```
2. Cambia la imagen en `deploy/kubernetes/app.yaml` y las URL en `deploy/kubernetes/config.yaml`.
3. Crea el espacio de nombres y el secreto (no lo guardes en un fichero):
   ```bash
   kubectl apply -f deploy/kubernetes/namespace.yaml
   kubectl -n oauth2 create secret generic oauth2-db --from-literal=password="$(openssl rand -hex 24)"
   ```
4. Despliega:
   ```bash
   kubectl apply -k deploy/kubernetes
   kubectl -n oauth2 rollout status deployment/oauth2-server
   ```
5. Expón el servicio `oauth2-server` (puerto 80) con un Ingress con TLS.

Para los pasos 3 y 4 de la instalación, usa como función `db`:

```bash
db() { kubectl -n oauth2 exec -i deploy/postgres -- psql -v ON_ERROR_STOP=1 -U oauth2 -d oauth2 "$@"; }
```

---

## 💻 Desarrollo

Requiere Java 21 y Maven 3.9+.

```bash
docker run -d --name oauth2-dev-db -p 127.0.0.1:5432:5432 \
  -e POSTGRES_DB=oauth2_dev -e POSTGRES_USER=oauth2_user -e POSTGRES_PASSWORD=cambia-esto \
  postgres:15-alpine

SPRING_PROFILES_ACTIVE=dev \
SPRING_DATASOURCE_URL=jdbc:postgresql://localhost:5432/oauth2_dev \
SPRING_DATASOURCE_PASSWORD=cambia-esto \
mvn spring-boot:run
```

Los datos de cada instalación se cargan en la base de datos. **No añadas usuarios, aplicaciones ni secretos a las migraciones.**

---

## ⚙️ Configuración

### Variables de entorno principales

| Variable | Descripción | Ejemplo |
|----------|-------------|---------|
| `SPRING_PROFILES_ACTIVE` | Perfil de Spring | `dev` o `prod` |
| `PORT` | Puerto de la aplicación | 8080 |
| `SPRING_DATASOURCE_URL` | URL de PostgreSQL | jdbc:postgresql://postgres:5432/oauth2 |
| `SPRING_DATASOURCE_USERNAME` | Usuario de BD | oauth2_user |
| `SPRING_DATASOURCE_PASSWORD` | Contraseña de BD | (secreto) |
| `ISSUER_URL` | URL pública del servidor | https://auth.example.com |
| `CORS_ALLOWED_ORIGINS` | Orígenes permitidos para CORS | https://app.example.com |
| `CONTACT_EMAIL` | Correo de contacto de las páginas de error | soporte@example.com |
| `SIGNING_KEY_FILE` | Fichero con la clave que firma los tokens | /app/keys/signing-key.jwk |

Sin `SIGNING_KEY_FILE` se genera una clave en cada arranque y los tokens anteriores dejan de validar.

---

## 📡 Endpoints principales

| Endpoint | Método | Descripción |
|----------|--------|-------------|
| `/.well-known/openid-configuration` | GET | Metadatos del servidor |
| `/oauth2/authorize` | GET | Iniciar login OAuth2 |
| `/oauth2/token` | POST | Obtener y renovar tokens |
| `/oauth2/revoke` | POST | Revocar tokens |
| `/oauth2/jwks` | GET | Claves públicas |
| `/userinfo` | GET | Datos del usuario (OpenID Connect) |
| `/login` | GET/POST | Página de login |
| `/user/me` | GET | Usuario de la sesión |
| `/user` | POST | Crear usuario (solo administrador del servidor) |

---

## 🧪 Tests

```bash
mvn test
```

---

## ❓ Problemas frecuentes

**No puedo iniciar sesión**
- Verifica que el usuario existe, está habilitado y pertenece a la aplicación desde la que entras

**Error de redirect_uri**
- La URL de callback de la petición debe coincidir exactamente con la registrada en la tabla `applications`

**Error de conexión a PostgreSQL**
- Comprueba que PostgreSQL está en marcha y revisa las variables de entorno

---

## 📄 Licencia

[MIT](LICENSE)
