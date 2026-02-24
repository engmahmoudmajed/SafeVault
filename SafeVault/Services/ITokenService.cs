using SafeVault.Models;

namespace SafeVault.Services;

public interface ITokenService
{
    string GenerateJwtToken(ApplicationUser user, IList<string> roles);
    string GenerateRefreshToken();
    bool ValidateToken(string token);
}
