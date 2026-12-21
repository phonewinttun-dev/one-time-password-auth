using OneTimePasswordAuth.Domain.Features.Auth;
using System.Security.Cryptography;

namespace OneTimePasswordAuth.Domain.Features.User;

public static class UserValidationPolicy
{
    public const int MaxBatchSize = 100;
    public const int TemporaryPasswordExpiryDays = 3;

    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Lower = "abcdefghijkmnopqrstuvwxyz";
    private const string Digits = "23456789";
    private const string Symbols = "!@#$%&*";
    private const string AllChars = Upper + Lower + Digits + Symbols;

    public static string? ValidateCreateRequest(CreateUserRequestModel request)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
        {
            return "Name is required.";
        }

        if (AuthValidationPolicy.NormalizeName(request.Name).Length > 50)
        {
            return "Name must not exceed 50 characters.";
        }

        if (!AuthValidationPolicy.IsValidMobileNumber(request.MobileNumber))
        {
            return "Mobile number must start with 09 and contain 9 to 11 digits.";
        }

        if (string.IsNullOrWhiteSpace(request.RoleName))
        {
            return "Role name is required.";
        }

        var normalizedRole = request.RoleName.Trim();
        if (!normalizedRole.Equals("Admin", StringComparison.OrdinalIgnoreCase)
            && !normalizedRole.Equals("User", StringComparison.OrdinalIgnoreCase))
        {
            return "Role must be either Admin or User.";
        }

        return null;
    }

    public static string GenerateTemporaryPassword(int length = 12)
    {
        var chars = new char[length];
        chars[0] = PickChar(Upper);
        chars[1] = PickChar(Lower);
        chars[2] = PickChar(Digits);
        chars[3] = PickChar(Symbols);

        for (var i = 4; i < length; i++)
        {
            chars[i] = PickChar(AllChars);
        }

        RandomNumberGenerator.Shuffle(chars);
        return new string(chars);
    }

    private static char PickChar(string source)
    {
        return source[RandomNumberGenerator.GetInt32(source.Length)];
    }
}
