namespace OneTimePasswordAuth.Domain.Features.Auth;

public sealed record LoginRequestModel(string MobileNumber, string Password);

public sealed record LoginResponseModel
{
    public Guid UserId { get; init; }
    public string Name { get; init; } = string.Empty;
    public string MobileNumber { get; init; } = string.Empty;
    public string? RoleName { get; init; }
    public bool RequiresPasswordChange { get; init; }
    public string AccessToken { get; init; } = string.Empty;
    public string? RefreshToken { get; init; }
    public DateTimeOffset AccessTokenExpiresAt { get; init; }
    public DateTimeOffset? RefreshTokenExpiresAt { get; init; }
}

public sealed record ChangePasswordRequestModel(string CurrentPassword, string NewPassword);

public sealed record RefreshTokenRequestModel(string RefreshToken);

public sealed record RefreshTokenResponseModel(
    string AccessToken,
    string RefreshToken,
    DateTimeOffset AccessTokenExpiresAt,
    DateTimeOffset RefreshTokenExpiresAt);

public sealed record LogoutRequestModel(string RefreshToken);

public sealed record CurrentUserResponseModel(
    Guid UserId,
    string Name,
    string MobileNumber,
    string RoleName);
