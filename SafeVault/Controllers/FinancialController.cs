using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
[Produces("application/json")]
public class FinancialController : ControllerBase
{
    private readonly ApplicationDbContext _context;
    private readonly IInputValidationService _validationService;
    private readonly ISecurityService _securityService;
    private readonly ILogger<FinancialController> _logger;

    public FinancialController(
        ApplicationDbContext context,
        IInputValidationService validationService,
        ISecurityService securityService,
        ILogger<FinancialController> logger)
    {
        _context = context;
        _validationService = validationService;
        _securityService = securityService;
        _logger = logger;
    }

    /// <summary>
    /// Get all financial records for current user (with encryption)
    /// </summary>
    [HttpGet]
    [Authorize(Policy = "CanAccessFinancialData")]
    public async Task<ActionResult<IEnumerable<object>>> GetFinancialRecords()
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            var records = await _context.FinancialRecords
                .Where(r => r.UserId == userId)
                .OrderByDescending(r => r.CreatedAt)
                .ToListAsync();

            // Decrypt sensitive data for display
            var result = records.Select(r => new
            {
                r.Id,
                r.AccountNumber,
                r.Balance,
                DecryptedNotes = DecryptIfPossible(r.EncryptedData, userId),
                r.CreatedAt,
                r.UpdatedAt
            });

            _securityService.LogSecurityEvent(
                userId, 
                "FinancialData_Accessed", 
                HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", 
                true,
                $"Retrieved {records.Count} records");

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving financial records for user {UserId}", userId);
            return StatusCode(500, new { message = "Error retrieving financial records." });
        }
    }

    /// <summary>
    /// Get specific financial record (with ownership verification)
    /// </summary>
    [HttpGet("{id}")]
    [Authorize(Policy = "CanAccessFinancialData")]
    public async Task<ActionResult<object>> GetFinancialRecord(int id)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            var record = await _context.FinancialRecords
                .FirstOrDefaultAsync(r => r.Id == id && r.UserId == userId);

            if (record == null)
            {
                _securityService.LogSecurityEvent(
                    userId, 
                    "FinancialData_AccessDenied", 
                    HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", 
                    false,
                    $"Attempted access to record {id}");

                return NotFound(new { message = "Record not found or access denied." });
            }

            return Ok(new
            {
                record.Id,
                record.AccountNumber,
                record.Balance,
                DecryptedNotes = DecryptIfPossible(record.EncryptedData, userId),
                record.CreatedAt,
                record.UpdatedAt
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving financial record {RecordId}", id);
            return StatusCode(500, new { message = "Error retrieving financial record." });
        }
    }

    /// <summary>
    /// Create new financial record (with input validation and encryption)
    /// </summary>
    [HttpPost]
    [Authorize(Policy = "CanAccessFinancialData")]
    public async Task<ActionResult<object>> CreateFinancialRecord([FromBody] FinancialRecordRequest request)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            // Validate account number format
            if (!_validationService.IsValidAccountNumber(request.AccountNumber))
            {
                return BadRequest(new { message = "Invalid account number format." });
            }

            // Check for SQL injection
            if (_validationService.ContainsSqlInjection(request.AccountNumber) ||
                (request.Notes != null && _validationService.ContainsSqlInjection(request.Notes)))
            {
                _securityService.LogSecurityEvent(
                    userId, 
                    "FinancialData_SQLInjectionAttempt", 
                    HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", 
                    false);

                return BadRequest(new { message = "Invalid input detected." });
            }

            // Check for XSS
            if (_validationService.ContainsXss(request.AccountNumber) ||
                (request.Notes != null && _validationService.ContainsXss(request.Notes)))
            {
                _securityService.LogSecurityEvent(
                    userId, 
                    "FinancialData_XSSAttempt", 
                    HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", 
                    false);

                return BadRequest(new { message = "Invalid input detected." });
            }

            // Encrypt sensitive notes
            string encryptedData = string.Empty;
            if (!string.IsNullOrEmpty(request.Notes))
            {
                encryptedData = _securityService.EncryptSensitiveData(request.Notes, userId);
            }

            var record = new FinancialRecord
            {
                UserId = userId,
                AccountNumber = request.AccountNumber,
                Balance = request.Balance,
                EncryptedData = encryptedData,
                CreatedAt = DateTime.UtcNow
            };

            _context.FinancialRecords.Add(record);
            await _context.SaveChangesAsync();

            _securityService.LogSecurityEvent(
                userId, 
                "FinancialData_Created", 
                HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", 
                true,
                $"Created record {record.Id}");

            return CreatedAtAction(
                nameof(GetFinancialRecord), 
                new { id = record.Id }, 
                new 
                { 
                    record.Id, 
                    record.AccountNumber, 
                    record.Balance, 
                    record.CreatedAt 
                });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating financial record for user {UserId}", userId);
            return StatusCode(500, new { message = "Error creating financial record." });
        }
    }

    /// <summary>
    /// Delete financial record (Admin or owner only)
    /// </summary>
    [HttpDelete("{id}")]
    [Authorize(Policy = "AdminOrFinancial")]
    public async Task<IActionResult> DeleteFinancialRecord(int id)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        var isAdmin = User.IsInRole("Admin");

        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            var record = await _context.FinancialRecords.FindAsync(id);
            if (record == null)
            {
                return NotFound(new { message = "Record not found." });
            }

            // Verify ownership unless admin
            if (!isAdmin && record.UserId != userId)
            {
                _securityService.LogSecurityEvent(
                    userId, 
                    "FinancialData_DeleteDenied", 
                    HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", 
                    false,
                    $"Attempted delete of record {id} owned by {record.UserId}");

                return Forbid();
            }

            _context.FinancialRecords.Remove(record);
            await _context.SaveChangesAsync();

            _securityService.LogSecurityEvent(
                userId, 
                "FinancialData_Deleted", 
                HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", 
                true,
                $"Deleted record {id}");

            return NoContent();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error deleting financial record {RecordId}", id);
            return StatusCode(500, new { message = "Error deleting financial record." });
        }
    }

    /// <summary>
    /// Admin: Get all financial records (Admin only)
    /// </summary>
    [HttpGet("admin/all")]
    [Authorize(Policy = "RequireAdmin")]
    public async Task<ActionResult<IEnumerable<object>>> GetAllFinancialRecords()
    {
        try
        {
            var records = await _context.FinancialRecords
                .Include(r => r.User)
                .OrderByDescending(r => r.CreatedAt)
                .Take(100) // Limit for performance
                .Select(r => new
                {
                    r.Id,
                    r.AccountNumber,
                    r.Balance,
                    r.UserId,
                    UserName = r.User.UserName,
                    r.CreatedAt
                })
                .ToListAsync();

            var adminId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            _securityService.LogSecurityEvent(
                adminId ?? string.Empty, 
                "Admin_FinancialData_Accessed", 
                HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", 
                true,
                $"Retrieved {records.Count} records");

            return Ok(records);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving all financial records");
            return StatusCode(500, new { message = "Error retrieving financial records." });
        }
    }

    private string DecryptIfPossible(string encryptedData, string userId)
    {
        if (string.IsNullOrEmpty(encryptedData))
            return string.Empty;

        try
        {
            return _securityService.DecryptSensitiveData(encryptedData, userId);
        }
        catch
        {
            return "[Unable to decrypt]";
        }
    }
}
