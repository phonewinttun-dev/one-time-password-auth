using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OneTimePasswordAuth.Database.AppDbContextModels;
using OneTimePasswordAuth.Domain.Features.Auth;
using OneTimePasswordAuth.Domain.Features.User;
using System.Text;

namespace OneTimePasswordAuth.Domain;

public static class FeatureManager
{
    public static IServiceCollection AddDomain(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("DefaultConnection")
            ?? throw new InvalidOperationException("Connection string 'DefaultConnection' is missing in appsettings.json.");

        services.AddOptions<Features.Auth.TokenOptions>()
            .Bind(configuration.GetSection(Features.Auth.TokenOptions.SectionName))
            .Validate(o => !string.IsNullOrWhiteSpace(o.Issuer), "Jwt:Issuer is required.")
            .Validate(o => !string.IsNullOrWhiteSpace(o.Audience), "Jwt:Audience is required.")
            .Validate(o => Encoding.UTF8.GetByteCount(o.Key) >= 32, "Jwt:Key must be at least 32 bytes.")
            .Validate(o => o.AccessTokenMinutes > 0, "Jwt:AccessTokenMinutes must be greater than 0.")
            .Validate(o => o.PasswordChangeTokenMinutes > 0, "Jwt:PasswordChangeTokenMinutes must be greater than 0.")
            .Validate(o => o.RefreshTokenDays > 0, "Jwt:RefreshTokenDays must be greater than 0.")
            .ValidateOnStart();

        services.AddDbContext<AppDbContext>(options =>
            options.UseSqlServer(connectionString));

        services.AddSingleton(TimeProvider.System);
        services.AddScoped<IPasswordHasher<TblUser>, PasswordHasher<TblUser>>();
        services.AddScoped<ITokenService, TokenService>();
        services.AddScoped<IAuthService, AuthService>();
        services.AddScoped<IUserService, UserService>();

        return services;
    }
}
