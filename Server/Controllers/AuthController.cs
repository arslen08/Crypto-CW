using System.Net.Http.Headers;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Server.Authentication;
using Shared.Authentication;
using Shared.Common;

namespace Server.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController : ControllerBase
{
    private readonly IAuthService _authService;

    public AuthController(IAuthService authService)
    {
        _authService = authService;
    }

    [AllowAnonymous]
    [HttpPost("register")]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> Register(
        [FromBody] CredentialsRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _authService.RegisterAsync(
            request.Login,
            request.Password,
            cancellationToken);

        return result switch
        {
            RegistrationResult.Success =>
                StatusCode(StatusCodes.Status201Created),

            RegistrationResult.InvalidInput =>
                BadRequest(new ErrorResponse(
                    "Invalid login or password format.")),

            RegistrationResult.LoginAlreadyExists =>
                Conflict(new ErrorResponse(
                    "Login already exists.")),

            _ => throw new InvalidOperationException(
                "Unknown registration result.")
        };
    }

    [AllowAnonymous]
    [HttpPost("login")]
    [EnableRateLimiting("auth")]
    public async Task<ActionResult<LoginResponse>> Login(
        [FromBody] CredentialsRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _authService.LoginAsync(
            request.Login,
            request.Password,
            cancellationToken);

        if (result is null)
        {
            return Unauthorized(new ErrorResponse(
                "Invalid login or password."));
        }

        Response.Headers.CacheControl = "no-store";

        return Ok(new LoginResponse
        {
            Token = result.Token,
            ExpiresAt = result.ExpiresAt
        });
    }

    [Authorize]
    [HttpPost("logout")]
    public async Task<IActionResult> Logout(
        CancellationToken cancellationToken)
    {
        if (!AuthenticationHeaderValue.TryParse(
                Request.Headers.Authorization.ToString(),
                out var authorization) ||
            !string.Equals(
                authorization.Scheme,
                "Bearer",
                StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(authorization.Parameter))
        {
            return Unauthorized(new ErrorResponse(
                "Authorization token is missing or invalid."));
        }

        bool success = await _authService.LogoutAsync(
            authorization.Parameter,
            cancellationToken);

        if (!success)
        {
            return Unauthorized(new ErrorResponse(
                "Invalid session token."));
        }

        return NoContent();
    }
}