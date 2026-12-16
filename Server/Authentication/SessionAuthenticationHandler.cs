using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Server.Data;

namespace Server.Authentication;

public sealed class SessionAuthenticationHandler
    : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public const string SchemeName = "SessionToken";

    private readonly AppDbContext _context;
    private readonly ISessionTokenService _tokenService;

    public SessionAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        AppDbContext context,
        ISessionTokenService tokenService)
        : base(options, logger, encoder)
    {
        _context = context;
        _tokenService = tokenService;
    }

    protected override async Task<AuthenticateResult>
        HandleAuthenticateAsync()
    {
        string header = Request.Headers.Authorization.ToString();

        if (string.IsNullOrEmpty(header))
            return AuthenticateResult.NoResult();

        if (!AuthenticationHeaderValue.TryParse(
                header, out var authorization) ||
            !string.Equals(
                authorization.Scheme,
                "Bearer",
                StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.Fail(
                "Invalid authorization header.");
        }

        if (!_tokenService.TryHash(
                authorization.Parameter, out byte[] hash))
        {
            return AuthenticateResult.Fail("Invalid token.");
        }

        DateTime now = DateTime.UtcNow;

        var session = await _context.UserSessions
            .AsNoTracking()
            .Include(session => session.User)
            .SingleOrDefaultAsync(
                session => session.TokenHash.SequenceEqual(hash) &&
                           session.ExpiresAt > now,
                Context.RequestAborted);

        if (session is null)
        {
            return AuthenticateResult.Fail(
                "Session is invalid or expired.");
        }

        Claim[] claims =
        [
            new Claim(
                ClaimTypes.NameIdentifier,
                session.UserId.ToString()),

            new Claim(
                ClaimTypes.Name,
                session.User.Login)
        ];

        var identity = new ClaimsIdentity(claims, Scheme.Name);

        var principal = new ClaimsPrincipal(identity);

        var ticket = new AuthenticationTicket(
            principal, Scheme.Name);

        return AuthenticateResult.Success(ticket);
    }

    protected override Task HandleChallengeAsync(
        AuthenticationProperties properties)
    {
        Response.Headers["WWW-Authenticate"] = "Bearer";

        return base.HandleChallengeAsync(properties);
    }
}