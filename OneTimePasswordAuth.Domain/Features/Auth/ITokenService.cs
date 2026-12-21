using OneTimePasswordAuth.Database.AppDbContextModels;

namespace OneTimePasswordAuth.Domain.Features.Auth;

public interface ITokenService
{
    (string Token, DateTimeOffset ExpiresAt) CreateAccessToken(TblUser user, string roleName);
    (string Token, DateTimeOffset ExpiresAt) CreatePasswordChangeToken(TblUser user);
    (string RawToken, byte[] TokenHash, DateTimeOffset ExpiresAt) GenerateRefreshToken();
    byte[]? HashRefreshToken(string rawToken);
}
