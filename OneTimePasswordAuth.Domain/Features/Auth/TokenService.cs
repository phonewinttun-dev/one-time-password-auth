using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OneTimePasswordAuth.Database.AppDbContextModels;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace OneTimePasswordAuth.Domain.Features.Auth;

public sealed class TokenService : ITokenService
{
    public const string PurposeClaim = "purpose";
    public const string AccessPurpose = "access";
    public const string PasswordChangePurpose = "password_change";

    private const int RefreshTokenByteLength = 32;

    private readonly TokenOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly JwtSecurityTokenHandler _tokenHandler = new();

    public TokenService(IOptions<TokenOptions> options, TimeProvider timeProvider)
    {
        _options = options.Value;
        _timeProvider = timeProvider;
    }

    public (string Token, DateTimeOffset ExpiresAt) CreateAccessToken(TblUser user, string roleName)
    {
        var now = _timeProvider.GetUtcNow();
        var expiresAt = now.AddMinutes(_options.AccessTokenMinutes);

        Claim[] claims =
        [
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(JwtRegisteredClaimNames.Name, user.Name),
            new(ClaimTypes.Role, roleName),
            new(PurposeClaim, AccessPurpose)
        ];

        return (WriteToken(claims, now.UtcDateTime, expiresAt.UtcDateTime), expiresAt);
    }

    public (string Token, DateTimeOffset ExpiresAt) CreatePasswordChangeToken(TblUser user)
    {
        var now = _timeProvider.GetUtcNow();
        var expiresAt = now.AddMinutes(_options.PasswordChangeTokenMinutes);

        Claim[] claims =
        [
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(PurposeClaim, PasswordChangePurpose)
        ];

        return (WriteToken(claims, now.UtcDateTime, expiresAt.UtcDateTime), expiresAt);
    }

    public (string RawToken, byte[] TokenHash, DateTimeOffset ExpiresAt) GenerateRefreshToken()
    {
        var randomBytes = RandomNumberGenerator.GetBytes(RefreshTokenByteLength);
        var rawToken = WebEncoders.Base64UrlEncode(randomBytes);
        var tokenHash = SHA256.HashData(randomBytes);
        var expiresAt = _timeProvider.GetUtcNow().AddDays(_options.RefreshTokenDays);

        return (rawToken, tokenHash, expiresAt);
    }

    public byte[]? HashRefreshToken(string rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
        {
            return null;
        }

        try
        {
            var tokenBytes = WebEncoders.Base64UrlDecode(rawToken);
            if (tokenBytes.Length != RefreshTokenByteLength)
            {
                return null;
            }

            return SHA256.HashData(tokenBytes);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private string WriteToken(Claim[] claims, DateTime notBefore, DateTime expires)
    {
        var securityKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_options.Key));
        var credentials = new SigningCredentials(securityKey, SecurityAlgorithms.HmacSha256);

        var jwt = new JwtSecurityToken(
            issuer: _options.Issuer,
            audience: _options.Audience,
            claims: claims,
            notBefore: notBefore,
            expires: expires,
            signingCredentials: credentials);

        return _tokenHandler.WriteToken(jwt);
    }
}
