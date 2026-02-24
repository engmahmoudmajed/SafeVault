namespace SafeVault.Services;

public interface IInputValidationService
{
    bool IsValidUsername(string username);
    bool IsValidEmail(string email);
    bool IsValidAccountNumber(string accountNumber);
    string SanitizeInput(string input);
    string SanitizeForSql(string input);
    string EncodeForHtml(string input);
    bool ContainsSqlInjection(string input);
    bool ContainsXss(string input);
}
