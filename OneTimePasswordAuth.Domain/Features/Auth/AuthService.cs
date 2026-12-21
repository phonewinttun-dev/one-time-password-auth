using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OneTimePasswordAuth.Database.AppDbContextModels;
using OneTimePasswordAuth.Shared;

namespace OneTimePasswordAuth.Domain.Features.Auth;

public sealed class AuthService : IAuthService
{
    private readonly AppDbContext _db;
    private readonly IPasswordHasher<TblUser> _passwordHasher;
    private readonly ITokenService _tokenService;
    private readonly TimeProvider _timeProvider;

    public AuthService(
        AppDbContext db,
        IPasswordHasher<TblUser> passwordHasher,
        ITokenService tokenService,
        TimeProvider timeProvider)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _tokenService = tokenService;
        _timeProvider = timeProvider;
    }
    public async Task<Result<LoginResponseModel>> LoginAsync(
        LoginRequestModel request,
        CancellationToken cancellationToken = default)
    {
        if (!AuthValidationPolicy.IsValidMobileNumber(request.MobileNumber))
        {
            return Result<LoginResponseModel>.Failure("Invalid mobile number format.", ErrorType.Validation);
        }

        if (string.IsNullOrWhiteSpace(request.Password))
        {
            return Result<LoginResponseModel>.Failure("Password is required.", ErrorType.Validation);
        }

        var mobileNumber = request.MobileNumber.Trim();
        var user = await _db.TblUsers
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.MobileNumber == mobileNumber, cancellationToken);

        if (user is null)
        {
            return Result<LoginResponseModel>.Failure("Invalid mobile number or password.", ErrorType.Unauthorized);
        }

        var verificationResult = _passwordHasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
        if (verificationResult == PasswordVerificationResult.Failed)
        {
            return Result<LoginResponseModel>.Failure("Invalid mobile number or password.", ErrorType.Unauthorized);
        }

        var now = _timeProvider.GetUtcNow();
        if (user.TemporaryPasswordExpiresAt is { } tempExpiry)
        {
            if (tempExpiry <= now)
            {
                return Result<LoginResponseModel>.Failure(
                    "Temporary password has expired. Please contact an administrator.",
                    ErrorType.Unauthorized);
            }

            var (tempToken, tempTokenExpiresAt) = _tokenService.CreatePasswordChangeToken(user);
            return Result<LoginResponseModel>.Success(new LoginResponseModel
            {
                UserId = user.Id,
                Name = user.Name,
                MobileNumber = user.MobileNumber,
                RequiresPasswordChange = true,
                AccessToken = tempToken,
                AccessTokenExpiresAt = tempTokenExpiresAt
            }, "Password change required.");
        }

        return await IssueFullSessionAsync(user, cancellationToken);
    }

    public async Task<Result<LoginResponseModel>> ChangePasswordAsync(
        Guid userId,
        ChangePasswordRequestModel request,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(request.CurrentPassword))
        {
            return Result<LoginResponseModel>.Failure("Current password is required.", ErrorType.Validation);
        }

        var newPasswordError = AuthValidationPolicy.ValidatePassword(request.NewPassword, "New password");
        if (newPasswordError is not null)
        {
            return Result<LoginResponseModel>.Failure(newPasswordError, ErrorType.Validation);
        }

        if (string.Equals(request.CurrentPassword, request.NewPassword, StringComparison.Ordinal))
        {
            return Result<LoginResponseModel>.Failure(
                "New password must be different from current password.",
                ErrorType.Validation);
        }

        var user = await _db.TblUsers
            .FirstOrDefaultAsync(x => x.Id == userId, cancellationToken);

        if (user is null)
        {
            return Result<LoginResponseModel>.Failure("User not found.", ErrorType.NotFound);
        }

        var now = _timeProvider.GetUtcNow();
        if (user.TemporaryPasswordExpiresAt is { } tempExpiry && tempExpiry <= now)
        {
            return Result<LoginResponseModel>.Failure(
                "Temporary password has expired. Please contact an administrator.",
                ErrorType.Unauthorized);
        }

        var verificationResult = _passwordHasher.VerifyHashedPassword(user, user.PasswordHash, request.CurrentPassword);
        if (verificationResult == PasswordVerificationResult.Failed)
        {
            return Result<LoginResponseModel>.Failure("Current password is incorrect.", ErrorType.Unauthorized);
        }

        var roleName = await GetUserRoleNameAsync(user.Id, cancellationToken);
        if (roleName is null)
        {
            return Result<LoginResponseModel>.Failure("User role is not configured.", ErrorType.Forbidden);
        }

        await using var transaction = await _db.Database.BeginTransactionAsync(cancellationToken);

        user.PasswordHash = _passwordHasher.HashPassword(user, request.NewPassword);
        user.TemporaryPasswordExpiresAt = null;
        await _db.SaveChangesAsync(cancellationToken);

        await _db.TblRefreshTokens
            .Where(x => x.UserId == user.Id && x.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), cancellationToken);

        var (accessToken, accessExpiresAt) = _tokenService.CreateAccessToken(user, roleName);
        var (rawRefreshToken, refreshHash, refreshExpiresAt) = _tokenService.GenerateRefreshToken();

        _db.TblRefreshTokens.Add(new TblRefreshToken
        {
            UserId = user.Id,
            TokenHash = refreshHash,
            ExpiresAt = refreshExpiresAt
        });

        await _db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);

        return Result<LoginResponseModel>.Success(new LoginResponseModel
        {
            UserId = user.Id,
            Name = user.Name,
            MobileNumber = user.MobileNumber,
            RoleName = roleName,
            RequiresPasswordChange = false,
            AccessToken = accessToken,
            RefreshToken = rawRefreshToken,
            AccessTokenExpiresAt = accessExpiresAt,
            RefreshTokenExpiresAt = refreshExpiresAt
        }, "Password changed successfully.");
    }

    public async Task<Result<RefreshTokenResponseModel>> RefreshAsync(
        RefreshTokenRequestModel request,
        CancellationToken cancellationToken = default)
    {
        var tokenHash = _tokenService.HashRefreshToken(request.RefreshToken);
        if (tokenHash is null)
        {
            return Result<RefreshTokenResponseModel>.Failure("Invalid refresh token.", ErrorType.Unauthorized);
        }

        var now = _timeProvider.GetUtcNow();
        await using var transaction = await _db.Database.BeginTransactionAsync(cancellationToken);

        var existingToken = await _db.TblRefreshTokens
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.TokenHash == tokenHash, cancellationToken);

        if (existingToken is null)
        {
            return Result<RefreshTokenResponseModel>.Failure("Invalid refresh token.", ErrorType.Unauthorized);
        }

        // Option A: atomically revoke only this token; reject if already revoked or expired.
        var updatedRows = await _db.TblRefreshTokens
            .Where(x => x.Id == existingToken.Id && x.RevokedAt == null && x.ExpiresAt > now)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), cancellationToken);

        if (updatedRows != 1)
        {
            await transaction.RollbackAsync(cancellationToken);
            return Result<RefreshTokenResponseModel>.Failure("Refresh token is expired or revoked.", ErrorType.Unauthorized);
        }

        var user = await _db.TblUsers
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == existingToken.UserId, cancellationToken);

        if (user is null)
        {
            await transaction.RollbackAsync(cancellationToken);
            return Result<RefreshTokenResponseModel>.Failure("Invalid refresh token.", ErrorType.Unauthorized);
        }

        var roleName = await GetUserRoleNameAsync(user.Id, cancellationToken);
        if (roleName is null)
        {
            await transaction.RollbackAsync(cancellationToken);
            return Result<RefreshTokenResponseModel>.Failure("User role is not configured.", ErrorType.Forbidden);
        }

        var (accessToken, accessExpiresAt) = _tokenService.CreateAccessToken(user, roleName);
        var (rawRefreshToken, newRefreshHash, refreshExpiresAt) = _tokenService.GenerateRefreshToken();

        _db.TblRefreshTokens.Add(new TblRefreshToken
        {
            UserId = user.Id,
            TokenHash = newRefreshHash,
            ExpiresAt = refreshExpiresAt
        });

        await _db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);

        return Result<RefreshTokenResponseModel>.Success(new RefreshTokenResponseModel(
            accessToken,
            rawRefreshToken,
            accessExpiresAt,
            refreshExpiresAt));
    }

    public async Task<Result> LogoutAsync(
        Guid userId,
        LogoutRequestModel request,
        CancellationToken cancellationToken = default)
    {
        var tokenHash = _tokenService.HashRefreshToken(request.RefreshToken);
        if (tokenHash is null)
        {
            return Result.Failure("Invalid refresh token.", ErrorType.Validation);
        }

        var now = _timeProvider.GetUtcNow();
        await _db.TblRefreshTokens
            .Where(x => x.UserId == userId && x.TokenHash == tokenHash && x.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), cancellationToken);

        return Result.Success("Logged out successfully.");
    }

    public async Task<Result<CurrentUserResponseModel>> GetCurrentUserAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        var user = await _db.TblUsers
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == userId, cancellationToken);

        if (user is null)
        {
            return Result<CurrentUserResponseModel>.Failure("User not found.", ErrorType.NotFound);
        }

        var roleName = await GetUserRoleNameAsync(user.Id, cancellationToken);
        if (roleName is null)
        {
            return Result<CurrentUserResponseModel>.Failure("User role is not configured.", ErrorType.Forbidden);
        }

        return Result<CurrentUserResponseModel>.Success(new CurrentUserResponseModel(
            user.Id,
            user.Name,
            user.MobileNumber,
            roleName));
    }

    private async Task<Result<LoginResponseModel>> IssueFullSessionAsync(
        TblUser user,
        CancellationToken cancellationToken)
    {
        var roleName = await GetUserRoleNameAsync(user.Id, cancellationToken);
        if (roleName is null)
        {
            return Result<LoginResponseModel>.Failure("User role is not configured.", ErrorType.Forbidden);
        }

        var (accessToken, accessExpiresAt) = _tokenService.CreateAccessToken(user, roleName);
        var (rawRefreshToken, refreshHash, refreshExpiresAt) = _tokenService.GenerateRefreshToken();

        _db.TblRefreshTokens.Add(new TblRefreshToken
        {
            UserId = user.Id,
            TokenHash = refreshHash,
            ExpiresAt = refreshExpiresAt
        });

        await _db.SaveChangesAsync(cancellationToken);

        return Result<LoginResponseModel>.Success(new LoginResponseModel
        {
            UserId = user.Id,
            Name = user.Name,
            MobileNumber = user.MobileNumber,
            RoleName = roleName,
            RequiresPasswordChange = false,
            AccessToken = accessToken,
            RefreshToken = rawRefreshToken,
            AccessTokenExpiresAt = accessExpiresAt,
            RefreshTokenExpiresAt = refreshExpiresAt
        });
    }

    private async Task<string?> GetUserRoleNameAsync(Guid userId, CancellationToken cancellationToken)
    {
        var userRole = await _db.TblUserRoles
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.UserId == userId, cancellationToken);

        if (userRole is null)
        {
            return null;
        }

        var role = await _db.TblRoles
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == userRole.RoleId, cancellationToken);

        return role?.Name;
    }
}
