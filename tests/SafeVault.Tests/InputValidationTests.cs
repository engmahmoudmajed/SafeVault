using FluentAssertions;
using SafeVault.Services;
using Xunit;

namespace SafeVault.Tests;

/// <summary>
/// Tests for Activity 1: Input Validation and SQL Injection Prevention
/// Generated with assistance from Microsoft Copilot
/// </summary>
public class InputValidationTests
{
    private readonly IInputValidationService _validationService;

    public InputValidationTests()
    {
        _validationService = new InputValidationService();
    }

    #region Username Validation Tests

    [Theory]
    [InlineData("john_doe")]
    [InlineData("user123")]
    [InlineData("test-user")]
    [InlineData("abc")] // Minimum length
    [InlineData("thisIsAValidUsernameThatIsExactly50CharactersLong")] // Maximum length
    public void IsValidUsername_ValidUsernames_ReturnsTrue(string username)
    {
        // Act
        var result = _validationService.IsValidUsername(username);

        // Assert
        result.Should().BeTrue();
    }

    [Theory]
    [InlineData("")] // Empty
    [InlineData("ab")] // Too short
    [InlineData("thisIsAValidUsernameThatIsExactly51CharactersLong1X")] // Too long (51 chars)
    [InlineData("user@name")] // Invalid character
    [InlineData("user name")] // Space
    [InlineData("user<script>")] // XSS attempt
    [InlineData("user' OR '1'='1")] // SQL Injection attempt
    public void IsValidUsername_InvalidUsernames_ReturnsFalse(string username)
    {
        // Act
        var result = _validationService.IsValidUsername(username);

        // Assert
        result.Should().BeFalse();
    }

    #endregion

    #region Email Validation Tests

    [Theory]
    [InlineData("user@example.com")]
    [InlineData("test.user@domain.co.uk")]
    [InlineData("user+tag@example.com")]
    [InlineData("firstname.lastname@company.com")]
    public void IsValidEmail_ValidEmails_ReturnsTrue(string email)
    {
        // Act
        var result = _validationService.IsValidEmail(email);

        // Assert
        result.Should().BeTrue();
    }

    [Theory]
    [InlineData("")]
    [InlineData("invalid")]
    [InlineData("@example.com")]
    [InlineData("user@")]
    [InlineData("user@.com")]
    [InlineData("user' OR '1'='1'--@example.com")] // SQL Injection in email
    public void IsValidEmail_InvalidEmails_ReturnsFalse(string email)
    {
        // Act
        var result = _validationService.IsValidEmail(email);

        // Assert
        result.Should().BeFalse();
    }

    #endregion

    #region SQL Injection Detection Tests

    [Theory]
    [InlineData("' OR '1'='1")]
    [InlineData("'; DROP TABLE Users; --")]
    [InlineData("1; DELETE FROM Users")]
    [InlineData("UNION SELECT * FROM Passwords")]
    [InlineData("' OR 1=1 --")]
    [InlineData("admin'--")]
    [InlineData("' OR '1'='1' /*")]
    [InlineData("1 AND 1=1")]
    [InlineData("'; EXEC xp_cmdshell('dir'); --")]
    [InlineData("WAITFOR DELAY '0:0:10'")]
    public void ContainsSqlInjection_SqlInjectionPatterns_ReturnsTrue(string input)
    {
        // Act
        var result = _validationService.ContainsSqlInjection(input);

        // Assert
        result.Should().BeTrue($"Input '{input}' should be detected as SQL injection");
    }

    [Theory]
    [InlineData("Hello World")]
    [InlineData("john_doe")]
    [InlineData("user@example.com")]
    [InlineData("This is a normal sentence about topics")]
    [InlineData("Password123!")]
    public void ContainsSqlInjection_NormalInput_ReturnsFalse(string input)
    {
        // Act
        var result = _validationService.ContainsSqlInjection(input);

        // Assert
        result.Should().BeFalse($"Input '{input}' should not be detected as SQL injection");
    }

    #endregion

    #region XSS Detection Tests

    [Theory]
    [InlineData("<script>alert('xss')</script>")]
    [InlineData("javascript:alert('xss')")]
    [InlineData("<img src=x onerror=alert('xss')>")]
    [InlineData("<body onload=alert('xss')>")]
    [InlineData("<iframe src='evil.com'>")]
    [InlineData("<object data='evil.com'>")]
    [InlineData("<embed src='evil.com'>")]
    [InlineData("eval('alert(1)')")]
    [InlineData("expression(alert('xss'))")]
    public void ContainsXss_XssPatterns_ReturnsTrue(string input)
    {
        // Act
        var result = _validationService.ContainsXss(input);

        // Assert
        result.Should().BeTrue($"Input '{input}' should be detected as XSS attempt");
    }

    [Theory]
    [InlineData("Hello World")]
    [InlineData("This is <b>bold</b> text")]
    [InlineData("5 < 10")]
    [InlineData("alert('Hello')")] // Not in script context
    public void ContainsXss_NormalInput_ReturnsFalse(string input)
    {
        // Act
        var result = _validationService.ContainsXss(input);

        // Assert
        result.Should().BeFalse($"Input '{input}' should not be detected as XSS");
    }

    #endregion

    #region Input Sanitization Tests

    [Theory]
    [InlineData("<script>alert('xss')</script>")]
    [InlineData("' OR '1'='1")]
    [InlineData("user@example.com")]
    [InlineData("Hello World!")]
    public void SanitizeInput_MaliciousInput_ReturnsSanitized(string input)
    {
        // Act
        var result = _validationService.SanitizeInput(input);

        // Assert - dangerous characters should be removed or encoded
        result.Should().NotContain("<script>");
        result.Should().NotContain("'");
        result.Should().NotContain(";");
    }

    [Fact]
    public void SanitizeInput_NullInput_ReturnsEmptyString()
    {
        // Act
        var result = _validationService.SanitizeInput(null!);

        // Assert
        result.Should().BeEmpty();
    }

    [Fact]
    public void SanitizeInput_EmptyInput_ReturnsEmptyString()
    {
        // Act
        var result = _validationService.SanitizeInput("   ");

        // Assert
        result.Should().BeEmpty();
    }

    #endregion

    #region Account Number Validation Tests

    [Theory]
    [InlineData("1234567890")]
    [InlineData("1234-5678-9012")]
    [InlineData("00112233")]
    public void IsValidAccountNumber_ValidNumbers_ReturnsTrue(string accountNumber)
    {
        // Act
        var result = _validationService.IsValidAccountNumber(accountNumber);

        // Assert
        result.Should().BeTrue();
    }

    [Theory]
    [InlineData("")]
    [InlineData("ABC-123")]
    [InlineData("12 34")]
    [InlineData("123456789012345678901234567890123456789012345678901")] // Too long
    public void IsValidAccountNumber_InvalidNumbers_ReturnsFalse(string accountNumber)
    {
        // Act
        var result = _validationService.IsValidAccountNumber(accountNumber);

        // Assert
        result.Should().BeFalse();
    }

    #endregion
}
