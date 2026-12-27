using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using SafeVault.App.Data;
using SafeVault.App.Models;
using SafeVault.App.Security;

var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("SafeVaultDb") ?? "Data Source=safevault.db";
var jwtIssuer = builder.Configuration["Jwt:Issuer"] ?? "SafeVaultApp";
var jwtAudience = builder.Configuration["Jwt:Audience"] ?? "SafeVaultUsers";
var jwtSecret = builder.Configuration["Jwt:SecretKey"] ?? "CHANGE-THIS-IN-PRODUCTION-SafeVault-Super-Secret-Key-2026!";

builder.Services.AddSingleton(_ => new UserRepository(connectionString));
builder.Services.AddSingleton(sp => new AuthService(
    sp.GetRequiredService<UserRepository>(),
    jwtIssuer,
    jwtAudience,
    jwtSecret));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = jwtIssuer,
            ValidAudience = jwtAudience,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret))
        };
    });

builder.Services.AddAuthorization();
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

// Seed an initial Administrator account if none exists (for RBAC testing)
using (var scope = app.Services.CreateScope())
{
    var repo = scope.ServiceProvider.GetRequiredService<UserRepository>();
    if (repo.GetByUsername("vault_admin") is null)
    {
        repo.CreateUser(
            "vault_admin",
            "admin@safevault.local",
            PasswordHasher.HashPassword("Admin@SafeVault2026!"),
            AppRoles.Admin);
    }
}

// Security Headers Middleware (defense-in-depth against XSS and clickjacking)
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; object-src 'none';";
    await next();
});

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();
