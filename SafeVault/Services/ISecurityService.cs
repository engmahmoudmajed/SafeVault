namespace SafeVault.Services;

public interface ISecurityService
{
    string HashPassword(string password);
    bool VerifyPassword(string password, string hash);
    string EncryptSensitiveData(string plainText, string userId);
    string DecryptSensitiveData(string cipherText, string userId);
    string GenerateSecureToken(int length = 32);
    void LogSecurityEvent(string userId, string action, string ipAddress, bool success, string? details = null);
}
