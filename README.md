# SafeVault (Secure Input Validation + Tests)

This small solution demonstrates input sanitization, parameterized queries, and unit tests that simulate SQL injection and XSS attempts.

To run tests locally you need the .NET SDK (7.0+). From the workspace root run:

```bash
dotnet restore
dotnet test tests/SafeVault.Tests
```

Files of interest:
- SafeVaultApi/Services/InputSanitizer.cs
- SafeVaultApi/Data/Database.cs
- tests/SafeVault.Tests/Tests/TestInputValidation.cs
