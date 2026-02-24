using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Services;

public class SecurityService : ISecurityService
{
    private readonly ApplicationDbContext _context;
    private readonly ILogger<SecurityService> _logger;
    private readonly IConfiguration _configuration;

    public SecurityService(
        ApplicationDbContext context, 
        ILogger<SecurityService> logger,
        IConfiguration configuration)
    {
        _context = context;
        _logger = logger;
        _configuration = configuration;
    }

    public string HashPassword(string password)
    {
        // Use BCrypt for password hashing (industry standard)
        return BCrypt.Net.BCrypt.HashPassword(password, workFactor: 12);
    }

    public bool VerifyPassword(string password, string hash)
    {
        return BCrypt.Net.BCrypt.Verify(password, hash);
    }

    public string EncryptSensitiveData(string plainText, string userId)
    {
        try
        {
            // Generate a unique key based on userId and application secret
            var key = DeriveKey(userId);

            using var aes = Aes.Create();
            aes.Key = key;
            aes.GenerateIV();

            using var encryptor = aes.CreateEncryptor();
            var plainBytes = Encoding.UTF8.GetBytes(plainText);
            var encryptedBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);

            // Combine IV + encrypted data
            var result = new byte[aes.IV.Length + encryptedBytes.Length];
            Buffer.BlockCopy(aes.IV, 0, result, 0, aes.IV.Length);
            Buffer.BlockCopy(encryptedBytes, 0, result, aes.IV.Length, encryptedBytes.Length);

            return Convert.ToBase64String(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Encryption failed for user {UserId}", userId);
            throw new InvalidOperationException("Failed to encrypt sensitive data", ex);
        }
    }

    public string DecryptSensitiveData(string cipherText, string userId)
    {
        try
        {
            var key = DeriveKey(userId);
            var fullCipher = Convert.FromBase64String(cipherText);

            using var aes = Aes.Create();
            aes.Key = key;

            // Extract IV (first 16 bytes)
            var iv = new byte[16];
            Buffer.BlockCopy(fullCipher, 0, iv, 0, 16);
            aes.IV = iv;

            // Extract encrypted data
            var encryptedBytes = new byte[fullCipher.Length - 16];
            Buffer.BlockCopy(fullCipher, 16, encryptedBytes, 0, encryptedBytes.Length);

            using var decryptor = aes.CreateDecryptor();
            var decryptedBytes = decryptor.TransformFinalBlock(encryptedBytes, 0, encryptedBytes.Length);

            return Encoding.UTF8.GetString(decryptedBytes);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Decryption failed for user {UserId}", userId);
            throw new InvalidOperationException("Failed to decrypt sensitive data", ex);
        }
    }

    public string GenerateSecureToken(int length = 32)
    {
        var tokenBytes = RandomNumberGenerator.GetBytes(length);
        return Convert.ToBase64String(tokenBytes)
            .Replace("+", "-")
            .Replace("/", "_")
            .Replace("=", "");
    }

    public void LogSecurityEvent(string userId, string action, string ipAddress, bool success, string? details = null)
    {
        try
        {
            var log = new SecurityLog
            {
                UserId = userId,
                Action = action,
                IpAddress = ipAddress.Length > 45 ? ipAddress[..45] : ipAddress,
                Success = success,
                Details = details?.Length > 4000 ? details[..4000] : details,
                Timestamp = DateTime.UtcNow
            };

            _context.SecurityLogs.Add(log);
            _context.SaveChanges();

            if (!success)
            {
                _logger.LogWarning("Security event failed: {Action} for user {UserId} from IP {IpAddress}",
                    action, userId, ipAddress);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log security event");
        }
    }

    private byte[] DeriveKey(string userId)
    {
        var secret = _configuration["Encryption:SecretKey"] 
            ?? throw new InvalidOperationException("Encryption secret key not configured");

        // Use PBKDF2 for key derivation
        using var deriveBytes = new Rfc2898DeriveBytes(
            secret + userId,
            Encoding.UTF8.GetBytes("SafeVaultSalt"),
            iterations: 100000,
            HashAlgorithmName.SHA256);

        return deriveBytes.GetBytes(32); // 256-bit key
    }
}
