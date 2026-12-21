# OneTimePasswordAuth

A minimal, beginner-friendly ASP.NET Core Web API (`net10.0`) demonstrating **Custom JWT Authentication**, **one-time temporary password onboarding**, **`PasswordHasher<TblUser>`**, **EF Core**, and **SQL Server**.

## Tech Stack

- .NET 10 / ASP.NET Core Web API (Controllers)
- EF Core 10 + SQL Server (Database-First scaffolded models)
- `PasswordHasher<TblUser>` (ASP.NET Core Identity)
- Custom JWT Authentication (`System.IdentityModel.Tokens.Jwt` + `JwtBearer`)
- Refresh Token rotation using SHA-256 hashes (`TblRefreshToken`)
- API Documentation: **Scalar** (`/scalar/v1`) and **Swagger UI** (`/swagger`)

## Project Structure

```mermaid
flowchart TD
    API[OneTimePasswordAuth.Api] --> Domain[OneTimePasswordAuth.Domain]
    Domain --> Database[OneTimePasswordAuth.Database]
    Domain --> Shared[OneTimePasswordAuth.Shared]
    API --> Shared
```

| Project | Responsibility |
|---|---|
| `OneTimePasswordAuth.Api` | Startup (`Program.cs`), JWT auth policies, OpenAPI/Scalar/Swagger, thin controllers |
| `OneTimePasswordAuth.Domain` | Feature services (`AuthService`, `UserService`), `TokenService`, DTOs, validation policies, DI (`FeatureManager`) |
| `OneTimePasswordAuth.Database` | Scaffolded `AppDbContext` and entity classes (`TblUser`, `TblRole`, `TblUserRole`, `TblRefreshToken`) |
| `OneTimePasswordAuth.Shared` | `Result`, `Result<T>`, and `ErrorType` enum |

## Authentication & Password State Flow

Users are authenticated with a Myanmar local mobile number (`^09\d{7,9}$`, 9–11 digits) and password. `TblUser.TemporaryPasswordExpiresAt` controls login behavior:

| `TemporaryPasswordExpiresAt` | Behavior |
|---|---|
| Future timestamp | Issue restricted JWT (`purpose = password_change`, 10 min) and require password change |
| Expired timestamp | Reject login (`401 Unauthorized`) |
| `NULL` | Issue normal access JWT (`purpose = access`, 15 min) and refresh token (7 days) |

```mermaid
flowchart TD
    Login["POST /api/auth/login"] --> Check{Password valid?}
    Check -->|No| R401[401 Unauthorized]
    Check -->|Yes| Exp{TemporaryPasswordExpiresAt}
    Exp -->|Expired| Reject[401 Temporary password expired]
    Exp -->|Future| Temp["Restricted JWT (purpose = password_change)"]
    Temp --> Change["POST /api/auth/change-password"]
    Change --> Save["Save new hash & set expiry = NULL"]
    Save --> Full["Access JWT (15m) + Refresh Token (7d)"]
    Exp -->|NULL| Full
```

## Authorization Policies

JWTs are separated by the `purpose` claim so restricted tokens cannot access normal endpoints:

- `AccessTokenOnly` *(default policy)*: requires `purpose = "access"`
- `PasswordChangeOnly`: requires `purpose = "password_change"` (used only on `POST /api/auth/change-password`)
- `AdminOnly`: requires `purpose = "access"` and role `"Admin"`

## Refresh Token Rotation (Option A)

Refresh tokens are generated with 32 cryptographically random bytes (Base64Url encoded). Only the **SHA-256 hash** (`byte[32]`) is stored in `TblRefreshToken`.

```mermaid
flowchart TD
    Req["POST /api/auth/refresh"] --> Hash["SHA-256(rawToken)"]
    Hash --> Tx["Begin Transaction"]
    Tx --> Upd["Atomic UPDATE: WHERE RevokedAt IS NULL AND ExpiresAt > now SET RevokedAt = now"]
    Upd -->|0 rows| Fail["Rollback -> 401 Unauthorized"]
    Upd -->|1 row| Issue["Save new refresh token hash + issue new access JWT -> Commit"]
```

Replaying a revoked or expired refresh token returns `401 Unauthorized` (Option A: rejects only that token).

## API Endpoints

### Health

| Method | Endpoint | Access | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Health check |

### Auth (`/api/auth`)

| Method | Endpoint | Access | Description |
|---|---|---|---|
| `POST` | `/api/auth/login` | Public | Login with `mobileNumber` and `password` |
| `POST` | `/api/auth/change-password` | `PasswordChangeOnly` | Verify temporary password, set permanent password, issue full session |
| `POST` | `/api/auth/refresh` | Public | Rotate refresh token and issue new access + refresh tokens |
| `POST` | `/api/auth/logout` | `AccessTokenOnly` | Revoke the provided refresh token |
| `GET` | `/api/auth/me` | `AccessTokenOnly` | Get current authenticated user info |

### User Management (`/api/user`)

| Method | Endpoint | Access | Description |
|---|---|---|---|
| `POST` | `/api/user` | `AdminOnly` | Create user with server-generated temporary password (expires in 3 days) |
| `POST` | `/api/user/batch` | `AdminOnly` | Batch create up to 100 users with per-item results |

## Getting Started

### 1. Configuration

Update `OneTimePasswordAuth.Api/appsettings.json` with your SQL Server connection string and JWT settings (`Jwt:Key` must be at least 32 UTF-8 bytes):

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Server=.;Database=OtpAuthTestDb;User Id=<user>;Password=<password>;TrustServerCertificate=true;"
  },
  "Jwt": {
    "Issuer": "OneTimePasswordAuth",
    "Audience": "OneTimePasswordAuth.Client",
    "Key": "REPLACE-WITH-A-STRONG-KEY-AT-LEAST-32-BYTES",
    "AccessTokenMinutes": 15,
    "PasswordChangeTokenMinutes": 10,
    "RefreshTokenDays": 7
  }
}
```

> Use User Secrets or environment variables for real credentials and signing keys outside local testing.

### 2. Seed Roles & Initial Admin

Run this SQL against `OtpAuthTestDb` after replacing `@AdminPasswordHash` with a hash generated by `PasswordHasher<TblUser>`:

```sql
DECLARE @AdminRoleId UNIQUEIDENTIFIER = NEWID();
DECLARE @AdminUserId UNIQUEIDENTIFIER = NEWID();

INSERT INTO dbo.TblRole (Id, Name)
VALUES (@AdminRoleId, N'Admin'), (NEWID(), N'User');

-- TemporaryPasswordExpiresAt = NULL skips first-login password change for Admin.
INSERT INTO dbo.TblUser (Id, Name, MobileNumber, PasswordHash, TemporaryPasswordExpiresAt)
VALUES (@AdminUserId, N'admin', N'09123456789', N'REPLACE_WITH_PASSWORD_HASHER_OUTPUT', NULL);

INSERT INTO dbo.TblUserRole (UserId, RoleId)
VALUES (@AdminUserId, @AdminRoleId);
```

### 3. Run the API

```powershell
dotnet build
dotnet run --project OneTimePasswordAuth.Api
```

Local URLs (Development):

- API base URL: `http://localhost:5143` (HTTPS profile: `https://localhost:7224`)
- Health check: `http://localhost:5143/health`
- OpenAPI JSON: `http://localhost:5143/openapi/v1.json`
- Scalar UI: `http://localhost:5143/scalar/v1`
- Swagger UI: `http://localhost:5143/swagger`

### 4. Manual Testing

Use **Scalar**, **Swagger UI**, **Postman** (import `http://localhost:5143/openapi/v1.json`), or `OneTimePasswordAuth.Api/OneTimePasswordAuth.Api.http`:

1. Call `POST /api/auth/login` as Admin → copy `data.accessToken`.
2. Authorize with the Bearer token (without the `Bearer ` prefix in Scalar/Swagger UI).
3. Call `POST /api/user` to create a user and copy the returned `temporaryPassword`.
4. Login as the new user → confirm `requiresPasswordChange: true`.
5. Call `GET /api/auth/me` with the restricted token → confirm `403 Forbidden`.
6. Call `POST /api/auth/change-password` with the restricted token → receive normal access + refresh tokens.
7. Test `POST /api/auth/refresh` (replaying an old token returns `401`) and `POST /api/auth/logout`.
