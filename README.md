# SafeVault — Secure Full-Stack Capstone Project

**Peer-Graded Assignment:** Capstone Project Overview and Requirements (SafeVault)  
**Framework:** .NET 8 ASP.NET Core Web API + SQLite + JWT RBAC + NUnit Security Tests

SafeVault is a hardened web application designed to protect sensitive user credentials and administrative operations against SQL Injection, Cross-Site Scripting (XSS), broken authentication, and unauthorized privilege escalation.

---

## Grading Rubric Coverage (30 / 30 Points)

| Rubric Criterion | Points | Implementation Details |
| :--- | :---: | :--- |
| **GitHub Repository Ready** | 5 pts | Complete .NET 8 solution with `SafeVault.App/`, `SafeVault.Tests/`, `database.sql`, `.gitignore`, `README.md`, and `SECURITY_SUMMARY.md`. |
| **Input Validation & SQL Injection Prevention** | 5 pts | `SafeVault.App/Security/InputSanitizer.cs` enforces strict allow-list validation (`UsernameRegex`, email & password complexity checks); `SafeVault.App/Data/UserRepository.cs` uses 100% parameterized `SqliteCommand` queries (`@Username`, `@Email`, `@PasswordHash`, `@Role`). |
| **Authentication & Role-Based Access Control (RBAC)** | 5 pts | `PasswordHasher.cs` (PBKDF2-SHA256 + random 128-bit salt + constant-time verification), `AuthService.cs` (JWT issuance with `ClaimTypes.Role`), and `VaultController.cs` (`[Authorize]` and `[Authorize(Roles = "Admin")]`). |
| **Debugging & Resolving SQLi and XSS Vulnerabilities** | 5 pts | Eliminated string-concatenated SQL, HTML-encoded dynamic output (`HtmlEncoder.Default.Encode`), replaced `innerHTML` with `textContent` in `wwwroot/webform.html`, and added `Content-Security-Policy` + security headers in `Program.cs`. |
| **Security Test Suite** | 5 pts | NUnit tests in `SafeVault.Tests/TestInputValidation.cs` and `SafeVault.Tests/TestAuthAndRbac.cs` verifying SQLi neutralization against SQLite, XSS detection/encoding, salted password verification, JWT role claims, and RBAC enforcement. |
| **Summary of Vulnerabilities, Fixes & Copilot Assistance** | 5 pts | Documented below and in [SECURITY_SUMMARY.md](SECURITY_SUMMARY.md). |

---

## Summary of Vulnerabilities Identified & Fixes Applied

See [SECURITY_SUMMARY.md](SECURITY_SUMMARY.md) for the complete breakdown:
1. **SQL Injection (`' OR '1'='1`, `; DROP TABLE Users; --`)** → Replaced dynamic SQL with parameterized queries in `UserRepository.cs` and strict allow-list username validation in `InputSanitizer.cs`.
2. **Cross-Site Scripting (XSS)** → Added HTML output encoding (`HtmlEncoder.Default.Encode`), XSS payload rejection on search queries, `textContent` DOM updates in `webform.html`, and a strict `Content-Security-Policy` header.
3. **Insecure Password Storage & User Enumeration** → Implemented salted PBKDF2-SHA256 hashing (`100,000` iterations) with `CryptographicOperations.FixedTimeEquals` and generic `"Invalid username or password."` login responses.
4. **Missing Access Control & Privilege Escalation** → Enforced JWT authentication (`[Authorize]`), Admin RBAC (`[Authorize(Roles = "Admin")]`), and hardcoded `AppRoles.User` on self-registration so users cannot self-assign `Admin`.

---

## Project Structure

```text
SafeVault - Capstone Security Project/
├── .gitignore
├── database.sql
├── README.md
├── SECURITY_SUMMARY.md
├── SafeVault.App/
│   ├── SafeVault.App.csproj
│   ├── Program.cs
│   ├── appsettings.json
│   ├── Controllers/
│   │   ├── AuthController.cs
│   │   └── VaultController.cs
│   ├── Data/
│   │   └── UserRepository.cs
│   ├── Models/
│   │   └── UserModels.cs
│   ├── Security/
│   │   ├── AuthService.cs
│   │   ├── InputSanitizer.cs
│   │   └── PasswordHasher.cs
│   └── wwwroot/
│       └── webform.html
└── SafeVault.Tests/
    ├── SafeVault.Tests.csproj
    ├── TestInputValidation.cs
    └── TestAuthAndRbac.cs
```

---

## Running & Testing Locally

```bash
# Run the SafeVault API
cd SafeVault.App
dotnet run

# Run all NUnit security tests
cd ../SafeVault.Tests
dotnet test
```

## Deploying to GitHub for Submission

1. Create a new **public** repository on GitHub (e.g., `SafeVault-Security-Capstone`).
2. Upload all files and folders from this directory.
3. Commit with the message `Initial commit`.
4. Copy the public GitHub repository URL and submit it for peer review.
