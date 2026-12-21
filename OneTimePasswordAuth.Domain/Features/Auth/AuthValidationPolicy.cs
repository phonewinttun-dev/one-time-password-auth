using System.Text.RegularExpressions;

namespace OneTimePasswordAuth.Domain.Features.Auth;

public static partial class AuthValidationPolicy
{
    public const int MinPasswordLength = 8;

    [GeneratedRegex(@"^09\d{7,9}$")]
    private static partial Regex MyanmarMobileRegex();

    public static bool IsValidMobileNumber(string? mobileNumber)
    {
        return !string.IsNullOrWhiteSpace(mobileNumber)
            && MyanmarMobileRegex().IsMatch(mobileNumber.Trim());
    }

    public static string? ValidatePassword(string? password, string fieldName = "Password")
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            return $"{fieldName} is required.";
        }

        if (password.Length < MinPasswordLength)
        {
            return $"{fieldName} must be at least {MinPasswordLength} characters.";
        }

        return null;
    }

    public static string NormalizeName(string name)
    {
        return name.Trim().ToLowerInvariant();
    }
}
