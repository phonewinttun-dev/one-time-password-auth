namespace OneTimePasswordAuth.Domain.Features.Auth;

public sealed class TokenOptions
{
    public const string SectionName = "Jwt";

    public string Issuer { get; set; } = string.Empty;
    public string Audience { get; set; } = string.Empty;
    public string Key { get; set; } = string.Empty;
    public int AccessTokenMinutes { get; set; } = 15;
    public int PasswordChangeTokenMinutes { get; set; } = 10;
    public int RefreshTokenDays { get; set; } = 7;
}
