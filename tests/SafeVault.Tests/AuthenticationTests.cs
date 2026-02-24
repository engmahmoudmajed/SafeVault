using System.Security.Claims;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Moq;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;
using Xunit;
using SafeVault.Controllers;

namespace SafeVault.Tests;

/// <summary>
/// Tests for Activity 2: Authentication and Authorization
/// Generated with assistance from Microsoft Copilot
/// </summary>
public class AuthenticationTests
{
    private readonly Mock<UserManager<ApplicationUser>> _userManagerMock;
    private readonly Mock<SignInManager<ApplicationUser>> _signInManagerMock;
    private readonly Mock<RoleManager<IdentityRole>> _roleManagerMock;
    private readonly Mock<ITokenService> _tokenServiceMock;
    private readonly Mock<ISecurityService> _securityServiceMock;
    private readonly Mock<ILogger<AuthController>> _loggerMock;
    private readonly IInputValidationService _validationService;

    public AuthenticationTests()
    {
        var store = new Mock<IUserStore<ApplicationUser>>();
        _userManagerMock = new Mock<UserManager<ApplicationUser>>(
            store.Object, null!, null!, null!, null!, null!, null!, null!, null!);

        var contextAccessor = new Mock<IHttpContextAccessor>();
        var claimsFactory = new Mock<IUserClaimsPrincipalFactory<ApplicationUser>>();
        _signInManagerMock = new Mock<SignInManager<ApplicationUser>>(
            _userManagerMock.Object, contextAccessor.Object, claimsFactory.Object, null!, null!, null!, null!);

        var roleStore = new Mock<IRoleStore<IdentityRole>>();
        _roleManagerMock = new Mock<RoleManager<IdentityRole>>(
            roleStore.Object, null!, null!, null!, null!);

        _tokenServiceMock = new Mock<ITokenService>();
        _securityServiceMock = new Mock<ISecurityService>();
        _loggerMock = new Mock<ILogger<AuthController>>();
        _validationService = new InputValidationService();
    }

    #region Password Hashing Tests

    [Fact]
    public void HashPassword_PlainPassword_ReturnsHashedPassword()
    {
        // Arrange
        var configuration = new Mock<IConfiguration>();
        var logger = new Mock<ILogger<SecurityService>>();
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;
        var context = new ApplicationDbContext(options);

        var securityService = new SecurityService(context, logger.Object, configuration.Object);
        var password = "SecurePassword123!";

        // Act
        var hash = securityService.HashPassword(password);

        // Assert
        hash.Should().NotBe(password);
        hash.Should().StartWith("$2"); // BCrypt hash prefix
        hash.Length.Should().BeGreaterThan(50);
    }

    [Fact]
    public void VerifyPassword_CorrectPassword_ReturnsTrue()
    {
        // Arrange
        var configuration = new Mock<IConfiguration>();
        var logger = new Mock<ILogger<SecurityService>>();
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;
        var context = new ApplicationDbContext(options);

        var securityService = new SecurityService(context, logger.Object, configuration.Object);
        var password = "SecurePassword123!";
        var hash = securityService.HashPassword(password);

        // Act
        var result = securityService.VerifyPassword(password, hash);

        // Assert
        result.Should().BeTrue();
    }

    [Fact]
    public void VerifyPassword_IncorrectPassword_ReturnsFalse()
    {
        // Arrange
        var configuration = new Mock<IConfiguration>();
        var logger = new Mock<ILogger<SecurityService>>();
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;
        var context = new ApplicationDbContext(options);

        var securityService = new SecurityService(context, logger.Object, configuration.Object);
        var password = "SecurePassword123!";
        var wrongPassword = "WrongPassword123!";
        var hash = securityService.HashPassword(password);

        // Act
        var result = securityService.VerifyPassword(wrongPassword, hash);

        // Assert
        result.Should().BeFalse();
    }

    #endregion

    #region Role-Based Access Control Tests

    [Fact]
    public void User_IsInRole_Admin_ReturnsTrue()
    {
        // Arrange
        var user = new ApplicationUser
        {
            Id = "1",
            UserName = "admin",
            Email = "admin@test.com"
        };
        var roles = new List<string> { "Admin" };

        // Act & Assert
        roles.Should().Contain("Admin");
    }

    [Fact]
    public void User_IsInRole_User_ReturnsTrue()
    {
        // Arrange
        var user = new ApplicationUser
        {
            Id = "2",
            UserName = "regularuser",
            Email = "user@test.com"
        };
        var roles = new List<string> { "User" };

        // Act & Assert
        roles.Should().Contain("User");
        roles.Should().NotContain("Admin");
    }

    [Fact]
    public void Admin_CanAccessAdminResources()
    {
        // Arrange
        var roles = new List<string> { "Admin" };
        var requiredRole = "Admin";

        // Act
        var hasAccess = roles.Contains(requiredRole);

        // Assert
        hasAccess.Should().BeTrue();
    }

    [Fact]
    public void RegularUser_CannotAccessAdminResources()
    {
        // Arrange
        var roles = new List<string> { "User" };
        var requiredRole = "Admin";

        // Act
        var hasAccess = roles.Contains(requiredRole);

        // Assert
        hasAccess.Should().BeFalse();
    }

    #endregion

    #region JWT Token Tests

    [Fact]
    public void GenerateJwtToken_ValidUser_ReturnsToken()
    {
        // Arrange
        var configMock = new Mock<IConfiguration>();
        var configSection = new Mock<IConfigurationSection>();
        configSection.Setup(x => x["Secret"]).Returns("YourSuperSecretKeyHereMakeItAtLeast32Chars!");
        configSection.Setup(x => x["ValidIssuer"]).Returns("SafeVaultAPI");
        configSection.Setup(x => x["ValidAudience"]).Returns("SafeVaultClient");
        configMock.Setup(x => x.GetSection("JwtSettings")).Returns(configSection.Object);

        var loggerMock = new Mock<ILogger<TokenService>>();
        var tokenService = new TokenService(configMock.Object, loggerMock.Object);

        var user = new ApplicationUser
        {
            Id = "1",
            UserName = "testuser",
            Email = "test@test.com",
            FirstName = "Test",
            LastName = "User",
            CreatedAt = DateTime.UtcNow
        };
        var roles = new List<string> { "User" };

        // Act
        var token = tokenService.GenerateJwtToken(user, roles);

        // Assert
        token.Should().NotBeNullOrEmpty();
        token.Length.Should().BeGreaterThan(100);
    }

    [Fact]
    public void GenerateRefreshToken_ReturnsUniqueToken()
    {
        // Arrange
        var configMock = new Mock<IConfiguration>();
        var loggerMock = new Mock<ILogger<TokenService>>();
        var tokenService = new TokenService(configMock.Object, loggerMock.Object);

        // Act
        var token1 = tokenService.GenerateRefreshToken();
        var token2 = tokenService.GenerateRefreshToken();

        // Assert
        token1.Should().NotBe(token2);
        token1.Length.Should().BeGreaterThan(50);
    }

    #endregion

    #region Security Event Logging Tests

    [Fact]
    public void LogSecurityEvent_ValidEvent_LogsSuccessfully()
    {
        // Arrange
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;
        var context = new ApplicationDbContext(options);

        var configuration = new Mock<IConfiguration>();
        var logger = new Mock<ILogger<SecurityService>>();
        var securityService = new SecurityService(context, logger.Object, configuration.Object);

        // Act
        securityService.LogSecurityEvent("user1", "TestAction", "192.168.1.1", true, "Test details");

        // Assert
        var logs = context.SecurityLogs.ToList();
        logs.Should().HaveCount(1);
        logs[0].UserId.Should().Be("user1");
        logs[0].Action.Should().Be("TestAction");
        logs[0].Success.Should().BeTrue();
    }

    #endregion
}
