[![CI](https://github.com/felix-murcia/OAuth2Server/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/felix-murcia/OAuth2Server/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](#-licencia)
[![Java](https://img.shields.io/badge/java-21-ED8B00?logo=openjdk&logoColor=white)](https://openjdk.org/)
[![Spring Boot](https://img.shields.io/badge/spring%20boot-3.5-6DB33F?logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Spring Authorization Server](https://img.shields.io/badge/spring%20authorization%20server-6DB33F?logo=spring&logoColor=white)](https://docs.spring.io/spring-security/reference/servlet/oauth2/authorization-server/index.html)
[![PostgreSQL](https://img.shields.io/badge/postgresql-15-blue?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Flyway](https://img.shields.io/badge/flyway-migrations-CC0200?logo=flyway&logoColor=white)](https://flywaydb.org/)
[![Maven](https://img.shields.io/badge/maven-3.9%2B-C71A36?logo=apachemaven&logoColor=white)](https://maven.apache.org/)
[![OAuth2 / PKCE](https://img.shields.io/badge/auth-OAuth2%20%2B%20PKCE-orange?logo=openid&logoColor=white)](#flujo-authorization-code)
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

## 🚀 Inicio rápido

### Requisitos
- Java 21
- Maven 3.9+
- Docker y Docker Compose

### Ejecutar en local

```bash
# 1. Clonar el proyecto
git clone https://github.com/felix-murcia/OAuth2Server.git
cd OAuth2Server

# 2. Arrancar un PostgreSQL
docker run -d --name oauth2-db -p 5432:5432 \
  -e POSTGRES_DB=oauth2_dev -e POSTGRES_USER=oauth2_user -e POSTGRES_PASSWORD=cambia-esto \
  postgres:15-alpine

# 3. Arrancar el servidor en http://localhost:8080
SPRING_PROFILES_ACTIVE=dev \
SPRING_DATASOURCE_URL=jdbc:postgresql://localhost:5432/oauth2_dev \
SPRING_DATASOURCE_PASSWORD=cambia-esto \
mvn spring-boot:run
```

Flyway crea el esquema al arrancar. No carga usuarios, aplicaciones ni secretos.

---

## 🔐 Primeros pasos

No hay credenciales por defecto. Genera el hash BCrypt de una contraseña (pide la contraseña dos veces):

```bash
htpasswd -nBC 10 "" | tr -d ':\n'
```

Crea el administrador del servidor, que es un usuario sin aplicación (`application_id` a `NULL`):

```sql
INSERT INTO usuarios (username, email, password)
VALUES ('admin', 'admin@example.com', '{bcrypt}<hash>');

INSERT INTO usuario_rol (usuario_id, rol_id)
SELECT u.id, r.id FROM usuarios u, roles r
WHERE u.username = 'admin' AND u.application_id IS NULL AND r.name = 'ROLE_ADMIN';
```

---

## 🗄️ Base de datos

La aplicación usa **PostgreSQL** en todos los entornos. El esquema lo gestiona Flyway (`src/main/resources/db/migration`).

Los datos de cada instalación se cargan directamente en la base de datos. **No añadas usuarios, aplicaciones ni secretos a las migraciones.**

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

## 🏢 Añadir una nueva aplicación

Las aplicaciones cliente se registran en la tabla `applications`, sin reiniciar el servidor:

```sql
INSERT INTO applications (name, client_id, client_secret, redirect_uri, description)
VALUES
    ('application-1', 'application-1', '{bcrypt}<hash>', 'https://application-1.example.com/oauth/callback', 'Primera aplicación'),
    ('application-2', 'application-2', '{bcrypt}<hash>', 'https://application-2.example.com/oauth/callback', 'Segunda aplicación');
```

El secreto se guarda con BCrypt; sin cifrar no se acepta.

Cada usuario pertenece a una sola aplicación (`usuarios.application_id`) y solo puede iniciar sesión en ella.

### Flujo Authorization Code

PKCE con `S256` es obligatorio: sin `code_challenge`, `/oauth2/authorize` responde `invalid_request`. El cliente debe generar además un `state` aleatorio, ligarlo al navegador y validarlo en el retorno.

Aunque se renueve el `refresh_token`, a los 30 días del inicio de sesión hay que volver a entrar (`oauth2.max-session-days`).

**1. Genera un `code_verifier` y su `code_challenge`:**

```bash
CODE_VERIFIER=$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')
CODE_CHALLENGE=$(printf %s "$CODE_VERIFIER" | openssl dgst -sha256 -binary | basenc --base64url | tr -d '=\n')
```

**2. Redirige al usuario a:**

```
http://localhost:8080/oauth2/authorize?
  response_type=code&
  client_id=application-1&
  redirect_uri=https://application-1.example.com/oauth/callback&
  scope=openid%20profile%20email&
  state=texto-aleatorio&
  code_challenge=CODE_CHALLENGE&
  code_challenge_method=S256
```

**3. Tras el login, la aplicación recibe un código en el callback:**

```
https://application-1.example.com/oauth/callback?code=XYZ123&state=texto-aleatorio
```

**4. Canjea el código por tokens:**

```bash
curl -X POST http://localhost:8080/oauth2/token \
  -u "application-1:secreto-de-application-1" \
  -d "grant_type=authorization_code" \
  -d "code=CODIGO_RECIBIDO" \
  -d "redirect_uri=https://application-1.example.com/oauth/callback" \
  -d "code_verifier=$CODE_VERIFIER"
```

**5. Respuesta (tokens):**

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 86400,
  "refresh_token": "abc...",
  "scope": "openid profile email"
}
```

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

MIT
