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

### Ejecutar en 5 minutos

```bash
# 1. Clonar el proyecto
git clone https://github.com/FelixMarin/OAuth2Server.git
cd OAuth2Server

# 2. Ejecutar con Docker Compose (incluye PostgreSQL)
docker-compose up --build

# 3. Acceder a la aplicación
# http://localhost:8080 (desarrollo)
```

---

## 🔐 Primeros pasos

### Credenciales por defecto

Al iniciar por primera vez, se crea un usuario administrador:

| Campo | Valor |
|-------|-------|
| Usuario | admin |
| Contraseña | (definida en tu instalación) |

### Probar que funciona

1. Abre http://localhost:8080/login
2. Inicia sesión con **las credenciales del administrador**
3. Verás la página de consentimiento OAuth2

---

## 🗄️ Base de datos

La aplicación usa **PostgreSQL** en todos los entornos (desarrollo y producción).

### Desarrollo (docker-compose)

El archivo `docker-compose.yml` configura automáticamente:
- PostgreSQL en el puerto 5432
- Base de datos: `oauth2_dev`
- Usuario: `oauth2_user`
- Contraseña: `(definida en tu `.env`)`

### Producción

Consulta `docker-compose.prod.yml` para la configuración de producción.

---

## ⚙️ Configuración

### Variables de entorno principales

| Variable | Descripción | Ejemplo |
|----------|-------------|---------|
| `SERVER_PORT` | Puerto de la aplicación | 8080 |
| `SPRING_DATASOURCE_URL` | URL de PostgreSQL | jdbc:postgresql://postgres:5432/oauth2_dev |
| `SPRING_DATASOURCE_USERNAME` | Usuario de BD | oauth2_user |
| `SPRING_DATASOURCE_PASSWORD` | Contraseña de BD | (definida en tu `.env`) |
| `ISSUER_URL` | URL pública del servidor | https://auth.midominio.com |
| `CORS_ALLOWED_ORIGINS` | Orígenes permitidos para CORS | http://localhost:3000 |

### Perfiles Spring

- `dev`: Desarrollo (usa PostgreSQL en docker-compose)
- `prod`: Producción (configuración optimizada)

---

## 🏢 Añadir una nueva aplicación

Los clientes OAuth2 se gestionan directamente en la base de datos a través de migraciones Flyway. No se requieren variables de entorno por cliente.

Crea un nuevo fichero de migración (p. ej. `V7__add_mi_app.sql`):

```sql
INSERT INTO applications (name, client_id, client_secret, redirect_uri, description)
VALUES (
    'mi-app',
    'mi-app',
    '{bcrypt}$2a$10$...',   -- secreto hasheado con BCrypt; sin cifrar no se acepta
    'https://miapp.com/oauth/callback',
    'Mi nueva aplicación'
);
```

Al arrancar la aplicación, Flyway aplica la migración y el cliente queda registrado automáticamente. No es necesario reiniciar ni cambiar ningún fichero de código.

### Clientes registrados

| Aplicación | `client_id` | Callback (desarrollo) | Migración |
|------------|-------------|----------------------|-----------|
| cine-platform | `cine-platform` | `http://localhost:5000/oauth/callback` | V2 |
| transcriberapp | `transcriberapp` | `http://localhost:9000/oauth/callback` | V2 |
| empresa-web | `empresa-web` | `http://localhost:8001/oauth/callback` | V7 |

### Flujo Authorization Code

PKCE con `S256` es obligatorio: sin `code_challenge`, `/oauth2/authorize` responde `invalid_request`. El cliente debe generar además un `state` aleatorio, ligarlo al navegador y validarlo en el retorno.

Aunque se renueve el `refresh_token`, a los 30 días del inicio de sesión hay que volver a entrar (`oauth2.max-session-days`).

**1. Redirige al usuario a:**

```
http://localhost:8080/oauth2/authorize?
  response_type=code&
  client_id=mi-aplicacion&
  redirect_uri=http://localhost:3000/callback&
  scope=openid%20profile%20email&
  state=texto-aleatorio
```

**2. El usuario se loguea en OAuth2Server**

**3. La app recibe un código en el callback:**

```
http://localhost:3000/callback?code=XYZ123&state=texto-aleatorio
```

**4. Canjea el código por tokens:**

```bash
curl -X POST http://localhost:8080/oauth2/token \
  -u "mi-aplicacion:mi-secreto-seguro" \
  -d "grant_type=authorization_code" \
  -d "code=CODIGO_RECIBIDO" \
  -d "redirect_uri=http://localhost:3000/callback"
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

### Flujo Client Credentials (M2M)

Sin usuario, solo para comunicación entre servicios:

```bash
curl -X POST http://localhost:8080/oauth2/token \
  -u "mi-aplicacion:mi-secreto-seguro" \
  -d "grant_type=client_credentials"
```

---

## 🐳 Docker Compose

El archivo `docker-compose.yml` incluye:
- **OAuth2Server** - Puerto 8080
- **PostgreSQL** - Puerto 5432

### Comandos útiles

```bash
# Iniciar servicios
docker-compose up --build

# Ver logs
docker-compose logs -f

# Detener servicios
docker-compose down
```

---

## 📡 Endpoints principales

| Endpoint | Método | Descripción |
|----------|--------|-------------|
| `/oauth2/authorize` | GET | Iniciar login OAuth2 |
| `/oauth2/token` | POST | Obtener tokens |
| `/login` | GET/POST | Página de login |
| `/user/me` | GET | Info del usuario actual |
| `/user` | POST | Crear usuario |

---

## 🧪 Tests

```bash
# Ejecutar tests
mvn test

# Ver cobertura
mvn verify
```

---

## ❓ Problemas frecuentes

**No puedo iniciar sesión**
- Verifica que el usuario existe en la base de datos
- Prueba con las credenciales por defecto: las credenciales del administrador

**Error de redirect_uri**
- Asegúrate de que la URL de callback en la petición coincide exactamente con la registrada en la tabla `applications`

**Error de conexión a PostgreSQL**
- Verifica que el contenedor de PostgreSQL está corriendo
- Comprueba las credenciales en las variables de entorno

---

## ℹ️ Notas

- La base de datos es **PostgreSQL** (no H2)
- Los tokens JWT se firman con un par de claves RSA generado en cada arranque
- Los clientes OAuth2 se registran en la tabla `applications` de la BD; no se usan variables de entorno por cliente
- La configuración sensible se gestiona mediante variables de entorno (no hardcoded)

---

## 📄 Licencia

MIT
