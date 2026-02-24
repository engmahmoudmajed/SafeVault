using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Controllers;

[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public class AuthController : ControllerBase
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly RoleManager<IdentityRole> _roleManager;
    private readonly ITokenService _tokenService;
    private readonly IInputValidationService _validationService;
    private readonly ISecurityService _securityService;
    private readonly ILogger<AuthController> _logger;

    public AuthController(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        RoleManager<IdentityRole> roleManager,
        ITokenService tokenService,
        IInputValidationService validationService,
        ISecurityService securityService,
        ILogger<AuthController> logger)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _roleManager = roleManager;
        _tokenService = tokenService;
        _validationService = validationService;
        _securityService = securityService;
        _logger = logger;
    }

    /// <summary>
    /// Register a new user with input validation and secure password hashing
    /// </summary>
    [HttpPost("register")]
    [AllowAnonymous]
    [EnableRateLimiting("login")]
    public async Task<ActionResult<AuthResponse>> Register([FromBody] RegisterRequest request)
    {
        try
        {
            // Input validation - Activity 1: Prevent XSS and SQL Injection
            if (!_validationService.IsValidUsername(request.Username))
            {
                return BadRequest(new AuthResponse
                {
                    Success = false,
                    Message = "Invalid username format or potentially malicious content detected."
                });
            }

            if (!_validationService.IsValidEmail(request.Email))
            {
                return BadRequest(new AuthResponse
                {
                    Success = false,
                    Message = "Invalid email format."
                });
            }

            // Check for SQL injection attempts
            if (_validationService.ContainsSqlInjection(request.Username) ||
                _validationService.ContainsSqlInjection(request.Email) ||
                _validationService.ContainsSqlInjection(request.FirstName) ||
                _validationService.ContainsSqlInjection(request.LastName))
            {
                _logger.LogWarning("SQL Injection attempt detected during registration from IP {IP}",
                    HttpContext.Connection.RemoteIpAddress);

                return BadRequest(new AuthResponse
                {
                    Success = false,
                    Message = "Invalid input detected."
                });
            }

            // Check for XSS attempts
            if (_validationService.ContainsXss(request.Username) ||
                _validationService.ContainsXss(request.FirstName) ||
                _validationService.ContainsXss(request.LastName))
            {
                _logger.LogWarning("XSS attempt detected during registration from IP {IP}",
                    HttpContext.Connection.RemoteIpAddress);

                return BadRequest(new AuthResponse
                {
                    Success = false,
                    Message = "Invalid input detected."
                });
            }

            // Sanitize inputs
            var sanitizedFirstName = _validationService.SanitizeInput(request.FirstName);
            var sanitizedLastName = _validationService.SanitizeInput(request.LastName);

            var user = new ApplicationUser
            {
                UserName = request.Username,
                Email = request.Email,
                FirstName = sanitizedFirstName,
                LastName = sanitizedLastName,
                EmailConfirmed = true // In production, send confirmation email
            };

            var result = await _userManager.CreateAsync(user, request.Password);

            if (result.Succeeded)
            {
                // Assign default "User" role
                await _userManager.AddToRoleAsync(user, "User");

                _logger.LogInformation("User {Username} registered successfully", request.Username);

                // Generate JWT token
                var roles = await _userManager.GetRolesAsync(user);
                var token = _tokenService.GenerateJwtToken(user, roles);

                return Ok(new AuthResponse
                {
                    Success = true,
                    Message = "Registration successful",
                    Token = token,
                    ExpiresAt = DateTime.UtcNow.AddHours(2)
                });
            }

            return BadRequest(new AuthResponse
            {
                Success = false,
                Message = "Registration failed",
                Errors = result.Errors.Select(e => e.Description).ToList()
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during registration");
            return StatusCode(500, new AuthResponse
            {
                Success = false,
                Message = "An error occurred during registration."
            });
        }
    }

    /// <summary>
    /// Authenticate user and return JWT token
    /// </summary>
    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting("login")]
    public async Task<ActionResult<AuthResponse>> Login([FromBody] LoginRequest request)
    {
        try
        {
            var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            // Validate input
            if (string.IsNullOrWhiteSpace(request.UsernameOrEmail) ||
                string.IsNullOrWhiteSpace(request.Password))
            {
                return BadRequest(new AuthResponse
                {
                    Success = false,
                    Message = "Username and password are required."
                });
            }

            // Check for injection attempts
            if (_validationService.ContainsSqlInjection(request.UsernameOrEmail) ||
                _validationService.ContainsSqlInjection(request.Password))
            {
                _securityService.LogSecurityEvent(
                    string.Empty, 
                    "Login_SQLInjection_Attempt", 
                    ipAddress, 
                    false,
                    $"Attempted username: {request.UsernameOrEmail[..Math.Min(50, request.UsernameOrEmail.Length)]}");

                return BadRequest(new AuthResponse
                {
                    Success = false,
                    Message = "Invalid credentials."
                });
            }

            // Find user by username or email
            ApplicationUser? user = null;

            if (request.UsernameOrEmail.Contains('@'))
            {
                user = await _userManager.FindByEmailAsync(request.UsernameOrEmail);
            }
            else
            {
                user = await _userManager.FindByNameAsync(request.UsernameOrEmail);
            }

            if (user == null)
            {
                _securityService.LogSecurityEvent(
                    string.Empty, 
                    "Login_Failed_UserNotFound", 
                    ipAddress, 
                    false);

                return Unauthorized(new AuthResponse
                {
                    Success = false,
                    Message = "Invalid credentials."
                });
            }

            // Check if user is locked out
            if (await _userManager.IsLockedOutAsync(user))
            {
                _securityService.LogSecurityEvent(
                    user.Id, 
                    "Login_Failed_LockedOut", 
                    ipAddress, 
                    false);

                return Unauthorized(new AuthResponse
                {
                    Success = false,
                    Message = "Account is locked. Please try again later."
                });
            }

            // Verify password
            var result = await _signInManager.CheckPasswordSignInAsync(
                user, 
                request.Password, 
                lockoutOnFailure: true);

            if (result.Succeeded)
            {
                // Update last login
                user.LastLoginAt = DateTime.UtcNow;
                await _userManager.UpdateAsync(user);

                var roles = await _userManager.GetRolesAsync(user);
                var token = _tokenService.GenerateJwtToken(user, roles);

                _securityService.LogSecurityEvent(
                    user.Id, 
                    "Login_Success", 
                    ipAddress, 
                    true);

                _logger.LogInformation("User {Username} logged in successfully", user.UserName);

                return Ok(new AuthResponse
                {
                    Success = true,
                    Message = "Login successful",
                    Token = token,
                    ExpiresAt = DateTime.UtcNow.AddHours(2)
                });
            }

            if (result.IsLockedOut)
            {
                _securityService.LogSecurityEvent(
                    user.Id, 
                    "Login_Failed_LockoutTriggered", 
                    ipAddress, 
                    false);

                return Unauthorized(new AuthResponse
                {
                    Success = false,
                    Message = "Account locked due to multiple failed attempts."
                });
            }

            _securityService.LogSecurityEvent(
                user.Id, 
                "Login_Failed_InvalidPassword", 
                ipAddress, 
                false);

            return Unauthorized(new AuthResponse
            {
                Success = false,
                Message = "Invalid credentials."
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during login");
            return StatusCode(500, new AuthResponse
            {
                Success = false,
                Message = "An error occurred during login."
            });
        }
    }

    /// <summary>
    /// Get current user profile (requires authentication)
    /// </summary>
    [HttpGet("profile")]
    [Authorize]
    public async Task<ActionResult<UserProfileResponse>> GetProfile()
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
        {
            return NotFound();
        }

        var roles = await _userManager.GetRolesAsync(user);

        return Ok(new UserProfileResponse
        {
            Id = user.Id,
            Username = user.UserName!,
            Email = user.Email!,
            FirstName = user.FirstName,
            LastName = user.LastName,
            Roles = roles.ToList(),
            CreatedAt = user.CreatedAt,
            LastLoginAt = user.LastLoginAt
        });
    }

    /// <summary>
    /// Assign role to user (Admin only)
    /// </summary>
    [HttpPost("assign-role")]
    [Authorize(Policy = "RequireAdmin")]
    public async Task<IActionResult> AssignRole([FromBody] UpdateRoleRequest request)
    {
        // Validate inputs
        if (_validationService.ContainsSqlInjection(request.UserId) ||
            _validationService.ContainsSqlInjection(request.Role))
        {
            return BadRequest(new { message = "Invalid input detected." });
        }

        var user = await _userManager.FindByIdAsync(request.UserId);
        if (user == null)
        {
            return NotFound(new { message = "User not found." });
        }

        if (!await _roleManager.RoleExistsAsync(request.Role))
        {
            return BadRequest(new { message = "Role does not exist." });
        }

        var result = await _userManager.AddToRoleAsync(user, request.Role);
        if (result.Succeeded)
        {
            _logger.LogInformation("Role {Role} assigned to user {UserId} by {AdminId}",
                request.Role, request.UserId, User.FindFirst(ClaimTypes.NameIdentifier)?.Value);

            return Ok(new { message = "Role assigned successfully." });
        }

        return BadRequest(new { errors = result.Errors });
    }

    /// <summary>
    /// Logout (revoke token - client should discard token)
    /// </summary>
    [HttpPost("logout")]
    [Authorize]
    public async Task<IActionResult> Logout()
    {
        await _signInManager.SignOutAsync();

        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        _securityService.LogSecurityEvent(userId ?? string.Empty, "Logout", ipAddress, true);

        return Ok(new { message = "Logged out successfully." });
    }
}
