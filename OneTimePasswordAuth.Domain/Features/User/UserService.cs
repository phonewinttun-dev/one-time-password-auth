using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OneTimePasswordAuth.Database.AppDbContextModels;
using OneTimePasswordAuth.Domain.Features.Auth;
using OneTimePasswordAuth.Shared;

namespace OneTimePasswordAuth.Domain.Features.User;

public sealed class UserService : IUserService
{
    private readonly AppDbContext _db;
    private readonly IPasswordHasher<TblUser> _passwordHasher;
    private readonly TimeProvider _timeProvider;

    public UserService(
        AppDbContext db,
        IPasswordHasher<TblUser> passwordHasher,
        TimeProvider timeProvider)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _timeProvider = timeProvider;
    }
    public async Task<Result<CreateUserResponseModel>> CreateAsync(
        CreateUserRequestModel request,
        CancellationToken cancellationToken = default)
    {
        var validationError = UserValidationPolicy.ValidateCreateRequest(request);
        if (validationError is not null)
        {
            return Result<CreateUserResponseModel>.Failure(validationError, ErrorType.Validation);
        }

        var normalizedName = AuthValidationPolicy.NormalizeName(request.Name);
        var mobileNumber = request.MobileNumber.Trim();
        var requestedRole = request.RoleName.Trim();

        var role = await _db.TblRoles
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.Name.ToLower() == requestedRole.ToLower(), cancellationToken);

        if (role is null)
        {
            return Result<CreateUserResponseModel>.Failure($"Role '{requestedRole}' does not exist.", ErrorType.NotFound);
        }

        var exists = await _db.TblUsers
            .AsNoTracking()
            .AnyAsync(x => x.MobileNumber == mobileNumber, cancellationToken);

        if (exists)
        {
            return Result<CreateUserResponseModel>.Failure("Mobile number is already registered.", ErrorType.Conflict);
        }

        var temporaryPassword = UserValidationPolicy.GenerateTemporaryPassword();
        var expiresAt = _timeProvider.GetUtcNow().AddDays(UserValidationPolicy.TemporaryPasswordExpiryDays);

        var user = new TblUser
        {
            Id = Guid.NewGuid(),
            Name = normalizedName,
            MobileNumber = mobileNumber,
            TemporaryPasswordExpiresAt = expiresAt
        };
        user.PasswordHash = _passwordHasher.HashPassword(user, temporaryPassword);

        await using var transaction = await _db.Database.BeginTransactionAsync(cancellationToken);

        _db.TblUsers.Add(user);
        _db.TblUserRoles.Add(new TblUserRole
        {
            UserId = user.Id,
            RoleId = role.Id
        });

        await _db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);

        return Result<CreateUserResponseModel>.Success(new CreateUserResponseModel(
            user.Id,
            user.Name,
            user.MobileNumber,
            role.Id,
            role.Name,
            temporaryPassword,
            expiresAt), "User created successfully.");
    }

    public async Task<Result<BatchCreateUsersResponseModel>> BatchCreateAsync(
        BatchCreateUsersRequestModel request,
        CancellationToken cancellationToken = default)
    {
        if (request.Users is null || request.Users.Count == 0)
        {
            return Result<BatchCreateUsersResponseModel>.Failure("At least one user is required.", ErrorType.Validation);
        }

        if (request.Users.Count > UserValidationPolicy.MaxBatchSize)
        {
            return Result<BatchCreateUsersResponseModel>.Failure(
                $"Batch size must not exceed {UserValidationPolicy.MaxBatchSize}.",
                ErrorType.Validation);
        }

        var roles = await _db.TblRoles
            .AsNoTracking()
            .ToListAsync(cancellationToken);

        var roleMap = roles.ToDictionary(x => x.Name, StringComparer.OrdinalIgnoreCase);

        var normalizedMobiles = request.Users
            .Select(x => x.MobileNumber?.Trim() ?? string.Empty)
            .Where(x => x.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var existingMobiles = (await _db.TblUsers
            .AsNoTracking()
            .Where(x => normalizedMobiles.Contains(x.MobileNumber))
            .Select(x => x.MobileNumber)
            .ToListAsync(cancellationToken))
            .ToHashSet(StringComparer.Ordinal);

        var seenInBatch = new HashSet<string>(StringComparer.Ordinal);
        var results = new List<BatchCreateUserItemResult>(request.Users.Count);
        var expiresAt = _timeProvider.GetUtcNow().AddDays(UserValidationPolicy.TemporaryPasswordExpiryDays);
        var newUsers = new List<TblUser>();
        var newUserRoles = new List<TblUserRole>();

        foreach (var item in request.Users)
        {
            var mobileNumber = item.MobileNumber?.Trim() ?? string.Empty;
            var validationError = UserValidationPolicy.ValidateCreateRequest(item);
            if (validationError is not null)
            {
                results.Add(new BatchCreateUserItemResult(mobileNumber, false, validationError, null));
                continue;
            }

            if (!seenInBatch.Add(mobileNumber))
            {
                results.Add(new BatchCreateUserItemResult(mobileNumber, false, "Duplicate mobile number in batch.", null));
                continue;
            }

            if (existingMobiles.Contains(mobileNumber))
            {
                results.Add(new BatchCreateUserItemResult(mobileNumber, false, "Mobile number is already registered.", null));
                continue;
            }

            var requestedRole = item.RoleName.Trim();
            if (!roleMap.TryGetValue(requestedRole, out var role))
            {
                results.Add(new BatchCreateUserItemResult(mobileNumber, false, $"Role '{requestedRole}' does not exist.", null));
                continue;
            }

            var normalizedName = AuthValidationPolicy.NormalizeName(item.Name);
            var temporaryPassword = UserValidationPolicy.GenerateTemporaryPassword();

            var user = new TblUser
            {
                Id = Guid.NewGuid(),
                Name = normalizedName,
                MobileNumber = mobileNumber,
                TemporaryPasswordExpiresAt = expiresAt
            };
            user.PasswordHash = _passwordHasher.HashPassword(user, temporaryPassword);

            newUsers.Add(user);
            newUserRoles.Add(new TblUserRole
            {
                UserId = user.Id,
                RoleId = role.Id
            });

            var response = new CreateUserResponseModel(
                user.Id,
                user.Name,
                user.MobileNumber,
                role.Id,
                role.Name,
                temporaryPassword,
                expiresAt);

            results.Add(new BatchCreateUserItemResult(mobileNumber, true, "User created successfully.", response));
        }

        if (newUsers.Count > 0)
        {
            await using var transaction = await _db.Database.BeginTransactionAsync(cancellationToken);
            _db.TblUsers.AddRange(newUsers);
            _db.TblUserRoles.AddRange(newUserRoles);
            await _db.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }

        var succeededCount = newUsers.Count;
        var failedCount = request.Users.Count - succeededCount;

        return Result<BatchCreateUsersResponseModel>.Success(new BatchCreateUsersResponseModel(
            request.Users.Count,
            succeededCount,
            failedCount,
            results));
    }
}
