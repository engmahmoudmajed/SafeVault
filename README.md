# SafeVault 🔒

A secure financial data management web API built with **ASP.NET Core 10.0**, demonstrating industry-standard security practices including input validation, SQL injection prevention, JWT authentication, role-based access control, and data encryption.

> Developed with assistance from Microsoft Copilot for secure code generation and vulnerability identification.

---

## Features

| Category             | Details                                                                |
| -------------------- | ---------------------------------------------------------------------- |
| **Input Validation** | Regex-based validation, SQL injection detection, XSS pattern detection |
| **Authentication**   | JWT bearer tokens, refresh tokens, 2-hour expiration                   |
| **Authorization**    | Role-based (Admin/User) + claims-based (Permission) policies           |
| **Data Encryption**  | AES-256 encryption for sensitive financial records                     |
| **Security Headers** | CSP, HSTS, X-Frame-Options, X-XSS-Protection, Permissions-Policy       |
| **Rate Limiting**    | Fixed window — 5 req/min login, 100 req/min API                        |
| **Health Checks**    | `/health` endpoint with database connectivity check                    |

---

## Project Structure

```
SafeVault/
├── SafeVault/                    # ASP.NET Core Web API
│   ├── Controllers/              #   AuthController, FinancialController
│   ├── Data/                     #   ApplicationDbContext, DbInitializer
│   ├── Middleware/               #   SecurityHeadersMiddleware
│   ├── Migrations/               #   EF Core database migrations
│   ├── Models/                   #   Entities, DTOs, request/response models
│   ├── Services/                 #   InputValidation, Security, Token services
│   ├── appsettings.json          #   App configuration
│   └── Program.cs                #   Service registration & pipeline setup
├── tests/
│   └── SafeVault.Tests/
│       ├── InputValidationTests.cs       # Activity 1: validation & injection tests
│       ├── AuthenticationTests.cs        # Activity 2: auth, RBAC, JWT tests
│       ├── SecurityIntegrationTests.cs   # Activity 3: end-to-end security tests
│       └── VulnerabilityAssessmentTests.cs # Attack simulations
├── docs/
│   └── SECURITY_SUMMARY.md       # Vulnerability findings & fixes
├── Dockerfile
├── docker-compose.yml
└── SafeVault.sln
```

---

## Quick Start

### Prerequisites

- [.NET 10.0 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- SQL Server LocalDB (included with Visual Studio) **or** SQL Server

### 1. Clone & configure

```bash
git clone https://github.com/yourusername/SafeVault.git
cd SafeVault
```

Update the connection string in `SafeVault/appsettings.json` if needed:

```json
"ConnectionStrings": {
  "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=SafeVaultDb;Trusted_Connection=True;"
}
```

Update JWT and encryption secrets before running:

```json
"JwtSettings": {
  "Secret": "your-secret-key-at-least-32-characters-long"
}
```

### 2. Run database migrations

```bash
cd SafeVault
dotnet ef database update
```

### 3. Run the API

```bash
dotnet run --project SafeVault
```

The API starts at `https://localhost:7001`. API docs available at:  
`https://localhost:7001/scalar/v1`

### Default Admin Account

| Field    | Value                 |
| -------- | --------------------- |
| Username | `admin`               |
| Email    | `admin@safevault.com` |
| Password | `Admin@123456!`       |

> ⚠️ Change the admin password immediately in any real deployment.

---

## API Reference

### Auth — `/api/auth`

| Method | Endpoint       | Auth  | Description                 |
| ------ | -------------- | ----- | --------------------------- |
| POST   | `/register`    | None  | Register a new user         |
| POST   | `/login`       | None  | Login and receive JWT token |
| GET    | `/profile`     | User  | Get current user profile    |
| POST   | `/logout`      | User  | Logout / invalidate session |
| POST   | `/assign-role` | Admin | Assign a role to a user     |

### Financial Records — `/api/financial`

| Method | Endpoint     | Auth       | Description                  |
| ------ | ------------ | ---------- | ---------------------------- |
| GET    | `/`          | User       | Get own financial records    |
| GET    | `/{id}`      | User       | Get a specific record        |
| POST   | `/`          | User       | Create a new record          |
| DELETE | `/{id}`      | User/Admin | Delete a record              |
| GET    | `/admin/all` | Admin      | Get all records (admin only) |

### Health

| Method | Endpoint  | Description                   |
| ------ | --------- | ----------------------------- |
| GET    | `/health` | Application & database health |

---

## Running Tests

```bash
# Run all 127 tests
dotnet test SafeVault.sln

# Run by category
dotnet test --filter "FullyQualifiedName~InputValidation"
dotnet test --filter "FullyQualifiedName~Authentication"
dotnet test --filter "FullyQualifiedName~SecurityIntegration"
dotnet test --filter "FullyQualifiedName~VulnerabilityAssessment"
```

**Test results: 127 tests — 127 passing ✅**

| Suite                          | Tests | Covers                                                          |
| ------------------------------ | ----- | --------------------------------------------------------------- |
| `InputValidationTests`         | 30+   | SQL injection detection, XSS, username/email/account validation |
| `AuthenticationTests`          | 20+   | Password hashing, JWT generation, RBAC, token refresh           |
| `SecurityIntegrationTests`     | 40+   | End-to-end HTTP tests with TestServer + InMemory DB             |
| `VulnerabilityAssessmentTests` | 30+   | Attack simulations, path traversal, encryption validity         |

---

## Docker

```bash
# Build and run with Docker Compose
docker-compose up --build

# Run API only
docker build -t safevault .
docker run -p 8080:8080 safevault
```

---

## Production Checklist

- [ ] Change default admin password
- [ ] Set strong JWT secret (min 32 chars) via environment variable
- [ ] Set strong encryption key via environment variable
- [ ] Configure allowed CORS origins in `appsettings.json`
- [ ] Use HTTPS-only and configure HSTS
- [ ] Point to a production SQL Server instance
- [ ] Set up structured logging (avoid logging sensitive data)
- [ ] Enable monitoring/alerting for failed auth events
- [ ] Run a security audit before going live

### Recommended environment variables

```bash
export JWT_SECRET="your-super-secret-key-min-32-chars"
export ENCRYPTION_KEY="your-encryption-key-min-32-chars"
export DB_CONNECTION="Server=prod-server;Database=SafeVaultDb;..."
```

---

## Security Practices Implemented

1. **Parameterized queries** via Entity Framework Core — no raw SQL
2. **Input sanitization** — HTML encoding, path traversal removal, dangerous char stripping
3. **Password hashing** — BCrypt with work factor 12 (via ASP.NET Identity)
4. **Account lockout** — 5 failed attempts → 15-minute lockout
5. **JWT hardening** — `ClockSkew = Zero`, HTTPS required, strict validation
6. **Server fingerprint removal** — `Server` and `X-Powered-By` headers stripped
7. **No sensitive data in logs** — passwords and tokens never logged

---

## License

MIT License — see [LICENSE](LICENSE) for details.
