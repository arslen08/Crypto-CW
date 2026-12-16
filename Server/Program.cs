using Microsoft.EntityFrameworkCore;
using Server.Authentication;
using Server.Data;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();

builder.Services.AddDbContext<AppDbContext>(options =>
{
    options.UseSqlite(
        builder.Configuration.GetConnectionString("DefaultConnection")
        ?? throw new InvalidOperationException(
            "Database connection string is missing."));
});

builder.Services.AddSingleton<IPasswordHasher, Pbkdf2PasswordHasher>();
builder.Services.AddSingleton<ISessionTokenService, SessionTokenService>();

builder.Services.AddScoped<IAuthService, AuthService>();

var app = builder.Build();

app.MapControllers();

app.Run();