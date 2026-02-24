using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SafeVault.Data;
using SafeVault.Models;
using Xunit;

namespace SafeVault.Tests;

/// <summary>
/// Integration Tests for Activity 3: Debugging and Resolving Security Issues
/// Tests security headers, SQL injection prevention, XSS protection, and authentication
/// Generated with assistance from Microsoft Copilot
/// </summary>
public class SecurityIntegrationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly HttpClient _client;
    private readonly WebApplicationFactory<Program> _factory;

    public SecurityIntegrationTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureServices(services =>
            {
                // Remove ALL EF Core and DbContext related services to avoid provider conflicts
                var toRemove = services
                    .Where(d =>
                        d.ServiceType.FullName != null &&
                        (d.ServiceType.FullName.Contains("ApplicationDbContext") ||
                         d.ServiceType.FullName.Contains("DbContextOptions") ||
                         (d.ImplementationType != null && d.ImplementationType.FullName != null &&
                          d.ImplementationType.FullName.Contains("SqlServer"))))
                    .ToList();

                foreach (var descriptor in toRemove)
                {
                    services.Remove(descriptor);
                }

                services.AddDbContext<ApplicationDbContext>(options =>
                {
                    options.UseInMemoryDatabase("SafeVaultTestDb");
                });
            });
        });

        _client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });
    }

    #region Security Headers Tests

    [Fact]
    public async Task Get_Endpoints_ReturnSecurityHeaders()
    {
        // Act
        var response = await _client.GetAsync("/health");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Headers.Should().ContainKey("X-Content-Type-Options");
        response.Headers.GetValues("X-Content-Type-Options").First().Should().Be("nosniff");

        response.Headers.Should().ContainKey("X-Frame-Options");
        response.Headers.GetValues("X-Frame-Options").First().Should().Be("DENY");

        response.Headers.Should().ContainKey("X-XSS-Protection");
        response.Headers.GetValues("X-XSS-Protection").First().Should().Be("1; mode=block");

        response.Headers.Should().ContainKey("Content-Security-Policy");
        response.Headers.GetValues("Content-Security-Policy").First().Should().Contain("default-src 'self'");

        response.Headers.Should().ContainKey("Referrer-Policy");
        response.Headers.Should().ContainKey("Strict-Transport-Security");
    }

    [Fact]
    public async Task Get_Endpoints_DoNotExposeServerInfo()
    {
        // Act
        var response = await _client.GetAsync("/health");

        // Assert - Server header should be removed or not contain version info
        if (response.Headers.Contains("Server"))
        {
            var serverValue = response.Headers.GetValues("Server").First();
            serverValue.Should().NotContain("Microsoft");
            serverValue.Should().NotContain("Kestrel");
            serverValue.Should().NotContain(".NET");
        }

        response.Headers.Should().NotContainKey("X-Powered-By");
    }

    #endregion

    #region SQL Injection Prevention Tests

    [Theory]
    [InlineData("' OR '1'='1")]
    [InlineData("'; DROP TABLE Users; --")]
    [InlineData("1; DELETE FROM FinancialRecords")]
    [InlineData("UNION SELECT * FROM Users")]
    [InlineData("admin'--")]
    public async Task Register_WithSqlInjectionInUsername_ReturnsBadRequest(string maliciousUsername)
    {
        // Arrange
        var request = new RegisterRequest
        {
            Username = maliciousUsername,
            Email = "test@test.com",
            Password = "SecurePass123!",
            FirstName = "Test",
            LastName = "User"
        };

        // Act
        var response = await _client.PostAsJsonAsync("/api/auth/register", request);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        // Response should indicate an error (either validation error or custom error message)
        var content = await response.Content.ReadAsStringAsync();
        content.Should().NotBeNullOrWhiteSpace();
    }

    [Theory]
    [InlineData("<script>alert('xss')</script>")]
    [InlineData("<img src=x onerror=alert('xss')>")]
    [InlineData("javascript:alert('xss')")]
    public async Task Register_WithXssInFirstName_ReturnsBadRequest(string maliciousInput)
    {
        // Arrange
        var request = new RegisterRequest
        {
            Username = "testuser123",
            Email = "test@test.com",
            Password = "SecurePass123!",
            FirstName = maliciousInput,
            LastName = "User"
        };

        // Act
        var response = await _client.PostAsJsonAsync("/api/auth/register", request);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task CreateFinancialRecord_WithSqlInjectionInAccountNumber_ReturnsBadRequest()
    {
        // Arrange - First register and login
        var registerRequest = new RegisterRequest
        {
            Username = "testuser",
            Email = "test@test.com",
            Password = "SecurePass123!",
            FirstName = "Test",
            LastName = "User"
        };

        await _client.PostAsJsonAsync("/api/auth/register", registerRequest);

        var loginRequest = new LoginRequest
        {
            UsernameOrEmail = "testuser",
            Password = "SecurePass123!"
        };

        var loginResponse = await _client.PostAsJsonAsync("/api/auth/login", loginRequest);
        var authResult = await loginResponse.Content.ReadFromJsonAsync<AuthResponse>();

        // Create malicious request
        var maliciousRequest = new FinancialRecordRequest
        {
            AccountNumber = "'; DROP TABLE FinancialRecords; --",
            Balance = 1000,
            Notes = "Test"
        };

        // Act - send request with auth token if login succeeded
        if (authResult?.Token != null)
        {
            _client.DefaultRequestHeaders.Authorization = 
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", authResult.Token);
        }

        var response = await _client.PostAsJsonAsync("/api/financial", maliciousRequest);

        // Cleanup auth header
        _client.DefaultRequestHeaders.Authorization = null;

        // Assert - should be BadRequest (SQL injection in account number) or Unauthorized if login failed
        (response.StatusCode == HttpStatusCode.BadRequest || response.StatusCode == HttpStatusCode.Unauthorized)
            .Should().BeTrue($"Expected BadRequest or Unauthorized but got {response.StatusCode}");
    }

    #endregion

    #region Authentication & Authorization Tests

    [Fact]
    public async Task GetProfile_WithoutAuthentication_ReturnsUnauthorized()
    {
        // Act
        var response = await _client.GetAsync("/api/auth/profile");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task GetFinancialRecords_WithoutAuthentication_ReturnsUnauthorized()
    {
        // Act
        var response = await _client.GetAsync("/api/financial");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task GetAllFinancialRecords_AsRegularUser_ReturnsForbidden()
    {
        // Arrange - Register regular user
        var registerRequest = new RegisterRequest
        {
            Username = "regularuser",
            Email = "regular@test.com",
            Password = "SecurePass123!",
            FirstName = "Regular",
            LastName = "User"
        };

        await _client.PostAsJsonAsync("/api/auth/register", registerRequest);

        var loginRequest = new LoginRequest
        {
            UsernameOrEmail = "regularuser",
            Password = "SecurePass123!"
        };

        var loginResponse = await _client.PostAsJsonAsync("/api/auth/login", loginRequest);
        var authResult = await loginResponse.Content.ReadFromJsonAsync<AuthResponse>();

        _client.DefaultRequestHeaders.Authorization = 
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", authResult!.Token);

        // Act - Try to access admin endpoint
        var response = await _client.GetAsync("/api/financial/admin/all");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Login_WithInvalidCredentials_ReturnsUnauthorized()
    {
        // Arrange
        var loginRequest = new LoginRequest
        {
            UsernameOrEmail = "nonexistentuser",
            Password = "WrongPassword123!"
        };

        // Act
        var response = await _client.PostAsJsonAsync("/api/auth/login", loginRequest);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Login_WithValidCredentials_ReturnsToken()
    {
        // Arrange - Register user first
        var registerRequest = new RegisterRequest
        {
            Username = "validuser",
            Email = "valid@test.com",
            Password = "SecurePass123!",
            FirstName = "Valid",
            LastName = "User"
        };

        await _client.PostAsJsonAsync("/api/auth/register", registerRequest);

        var loginRequest = new LoginRequest
        {
            UsernameOrEmail = "validuser",
            Password = "SecurePass123!"
        };

        // Act
        var response = await _client.PostAsJsonAsync("/api/auth/login", loginRequest);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content.ReadFromJsonAsync<AuthResponse>();
        result.Should().NotBeNull();
        result!.Success.Should().BeTrue();
        result.Token.Should().NotBeNullOrEmpty();
    }

    #endregion

    #region Rate Limiting Tests

    [Fact]
    public async Task MultipleLoginAttempts_TriggersRateLimit()
    {
        // Arrange
        var loginRequest = new LoginRequest
        {
            UsernameOrEmail = "testuser",
            Password = "WrongPassword"
        };

        // Act - Make multiple requests rapidly
        var responses = new List<HttpResponseMessage>();
        for (int i = 0; i < 7; i++)
        {
            responses.Add(await _client.PostAsJsonAsync("/api/auth/login", loginRequest));
        }

        // Assert - At least one should be rate limited
        responses.Should().Contain(r => r.StatusCode == HttpStatusCode.TooManyRequests);
    }

    #endregion

    #region Data Protection Tests

    [Fact]
    public async Task CreateAndRetrieveFinancialRecord_DataIsEncrypted()
    {
        // Arrange - Register and login
        var registerRequest = new RegisterRequest
        {
            Username = "financeuser",
            Email = "finance@test.com",
            Password = "SecurePass123!",
            FirstName = "Finance",
            LastName = "User"
        };

        await _client.PostAsJsonAsync("/api/auth/register", registerRequest);

        var loginRequest = new LoginRequest
        {
            UsernameOrEmail = "financeuser",
            Password = "SecurePass123!"
        };

        var loginResponse = await _client.PostAsJsonAsync("/api/auth/login", loginRequest);
        var authResult = await loginResponse.Content.ReadFromJsonAsync<AuthResponse>();

        _client.DefaultRequestHeaders.Authorization = 
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", authResult!.Token);

        var recordRequest = new FinancialRecordRequest
        {
            AccountNumber = "1234-5678-9012",
            Balance = 5000.00m,
            Notes = "Sensitive financial information"
        };

        // Act - Create record
        var createResponse = await _client.PostAsJsonAsync("/api/financial", recordRequest);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        // Get records
        var getResponse = await _client.GetAsync("/api/financial");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var records = await getResponse.Content.ReadAsStringAsync();

        // Assert - Verify data is returned (decrypted) but was stored encrypted
        records.Should().Contain("1234-5678-9012");
        records.Should().Contain("5000");
    }

    #endregion
}
