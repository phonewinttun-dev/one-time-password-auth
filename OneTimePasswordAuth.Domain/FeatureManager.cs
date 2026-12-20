using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using OneTimePasswordAuth.Domain.Features.Auth;
using OneTimePasswordAuth.Domain.Features.User;

namespace OneTimePasswordAuth.Domain
{
    public static class FeatureManager
    {
        public static void AddDomain(this WebApplicationBuilder builder)
        {
            //var connectionString = builder.Configuration.GetConnectionString("DbConnection")
            //    ?? throw new InvalidOperationException("Connection string 'DbConnection' is missing in appsettings.json.");

            //builder.Services.AddDbContext<AppDbContext>(options =>
            //    options.UseSqlite(connectionString));

            builder.Services.AddScoped<IAuthService, AuthService>();
            builder.Services.AddScoped<IUserService, UserService>();

            //var dbOptions = new DbContextOptionsBuilder<AppDbContext>()
            //    .UseSqlite(connectionString)
            //    .Options;

            //using var db = new AppDbContext(dbOptions);
            //DbInitializer.Initialize(db);
        }
    }
}
