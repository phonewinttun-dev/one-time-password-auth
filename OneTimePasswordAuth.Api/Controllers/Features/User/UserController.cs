using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OneTimePasswordAuth.Domain.Features.User;
using OneTimePasswordAuth.Shared;

namespace OneTimePasswordAuth.Api.Controllers.Features.User;

[Route("api/[controller]")]
[ApiController]
[Authorize(Policy = "AdminOnly")]
public class UserController(IUserService userService) : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateUserRequestModel request,
        CancellationToken cancellationToken)
    {
        var result = await userService.CreateAsync(request, cancellationToken);
        return ToActionResult(result);
    }

    [HttpPost("batch")]
    public async Task<IActionResult> BatchCreate(
        [FromBody] BatchCreateUsersRequestModel request,
        CancellationToken cancellationToken)
    {
        var result = await userService.BatchCreateAsync(request, cancellationToken);
        return ToActionResult(result);
    }

    private IActionResult ToActionResult(Result result)
    {
        if (result.IsSuccess)
        {
            return Ok(result);
        }

        return result.ErrorType switch
        {
            ErrorType.Validation => BadRequest(result),
            ErrorType.Unauthorized => Unauthorized(result),
            ErrorType.Forbidden => StatusCode(StatusCodes.Status403Forbidden, result),
            ErrorType.NotFound => NotFound(result),
            ErrorType.Conflict => Conflict(result),
            _ => StatusCode(StatusCodes.Status500InternalServerError, result)
        };
    }
}
