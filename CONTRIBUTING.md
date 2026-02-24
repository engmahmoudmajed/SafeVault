# Contributing to SafeVault

Thank you for your interest in contributing to SafeVault! This document provides guidelines and instructions for contributing to this secure web application project.

## Code of Conduct

This project and everyone participating in it is governed by our commitment to:
- **Security First**: All contributions must prioritize security
- **Respectful Communication**: Be constructive and professional
- **Inclusivity**: Welcome contributors of all backgrounds and skill levels

## How to Contribute

### Reporting Security Vulnerabilities

⚠️ **IMPORTANT**: If you discover a security vulnerability, please do NOT open a public issue. Instead:

1. Email security@safevault.example.com with details
2. Include steps to reproduce the vulnerability
3. Allow 48 hours for initial response
4. Coordinate disclosure timeline

### Reporting Bugs

1. Check if the issue already exists
2. Create a new issue with:
   - Clear title and description
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment details (OS, .NET version, etc.)
   - Relevant code snippets or logs

### Suggesting Features

1. Open an issue with the `enhancement` label
2. Describe the feature and its security implications
3. Explain the use case and benefits
4. Consider potential security risks

### Pull Request Process

1. **Fork the repository** and create your branch from `main`
2. **Install dependencies**: `dotnet restore`
3. **Build the project**: `dotnet build`
4. **Run all tests**: `dotnet test`
5. **Add tests** for any new functionality
6. **Ensure security tests pass**: `dotnet test --filter "FullyQualifiedName~Security"`
7. **Update documentation** if needed
8. **Submit PR** with clear description

#### PR Requirements

- [ ] All tests pass (including security tests)
- [ ] Code follows project style guidelines
- [ ] Security implications considered
- [ ] Documentation updated
- [ ] No secrets or credentials committed
- [ ] Commit messages are clear and descriptive

## Development Setup

### Prerequisites
- .NET 10.0 SDK
- SQL Server (LocalDB or full instance)
- Visual Studio 2022 or VS Code
- Git

### Setup Steps

```bash
# Clone your fork
git clone https://github.com/yourusername/SafeVault.git
cd SafeVault

# Restore packages
dotnet restore

# Run migrations
cd src/SafeVault
dotnet ef database update

# Run tests
dotnet test

# Start application
dotnet run
```

## Coding Standards

### Security Guidelines

1. **Input Validation**
   - Validate all inputs using `IInputValidationService`
   - Never trust client-side validation alone
   - Use parameterized queries (Entity Framework)
   - Sanitize outputs to prevent XSS

2. **Authentication & Authorization**
   - Use `[Authorize]` attributes on all sensitive endpoints
   - Implement proper RBAC with roles and policies
   - Validate JWT tokens properly
   - Log all authentication events

3. **Data Protection**
   - Encrypt sensitive data at rest
   - Use BCrypt for password hashing
   - Never log sensitive information
   - Use HTTPS only in production

4. **Error Handling**
   - Don't expose stack traces in production
   - Log errors securely
   - Return generic error messages to clients

### C# Style Guidelines

- Follow Microsoft C# Coding Conventions
- Use `var` when type is obvious
- Prefer async/await over Task.Result
- Use meaningful variable names
- Add XML documentation for public APIs

### Example Code Pattern

```csharp
/// <summary>
/// Creates a new financial record with validation and encryption
/// </summary>
[HttpPost]
[Authorize(Policy = "CanAccessFinancialData")]
[ProducesResponseType(typeof(FinancialRecord), StatusCodes.Status201Created)]
[ProducesResponseType(StatusCodes.Status400BadRequest)]
public async Task<ActionResult<FinancialRecord>> CreateRecord(
    [FromBody] FinancialRecordRequest request)
{
    // Validate input
    if (!_validationService.IsValidAccountNumber(request.AccountNumber))
    {
        return BadRequest("Invalid account number");
    }

    // Check for injection attempts
    if (_validationService.ContainsSqlInjection(request.AccountNumber))
    {
        _logger.LogWarning("SQL injection attempt detected");
        return BadRequest("Invalid input");
    }

    // Process request...
}
```

## Testing Guidelines

### Test Categories

1. **Unit Tests**: Test individual components in isolation
2. **Integration Tests**: Test API endpoints and database interactions
3. **Security Tests**: Test vulnerability protections

### Writing Security Tests

```csharp
[Theory]
[InlineData("' OR '1'='1")]
[InlineData("<script>alert(1)</script>")]
public void MaliciousInput_DetectedAndBlocked(string maliciousInput)
{
    // Arrange
    var validator = new InputValidationService();

    // Act
    var isMalicious = validator.ContainsSqlInjection(maliciousInput) ||
                     validator.ContainsXss(maliciousInput);

    // Assert
    isMalicious.Should().BeTrue();
}
```

### Running Tests

```bash
# All tests
dotnet test

# Security tests only
dotnet test --filter "FullyQualifiedName~Security"

# With coverage
dotnet test /p:CollectCoverage=true
```

## Documentation

- Update README.md if adding features
- Document security considerations
- Add inline comments for complex logic
- Update SECURITY_SUMMARY.md for vulnerability fixes

## Commit Message Guidelines

Use conventional commits format:

```
<type>(<scope>): <description>

[optional body]

[optional footer]
```

Types:
- `feat`: New feature
- `fix`: Bug fix
- `security`: Security fix or improvement
- `docs`: Documentation changes
- `test`: Test additions or updates
- `refactor`: Code refactoring
- `chore`: Maintenance tasks

Examples:
```
security(auth): add rate limiting to login endpoint

Implements fixed window rate limiting (5 attempts per minute)
to prevent brute force attacks on the authentication endpoint.

Fixes #123
```

## Review Process

1. Automated checks must pass (CI/CD)
2. At least one maintainer review required
3. Security-focused review for auth/data changes
4. All review comments must be resolved

## Questions?

- Open an issue with the `question` label
- Join our community discussions
- Email: contributors@safevault.example.com

Thank you for contributing to SafeVault security! 🔒
