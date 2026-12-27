using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.App.Data;
using SafeVault.App.Models;
using SafeVault.App.Security;

namespace SafeVault.App.Controllers;

/// <summary>
/// Protected SafeVault endpoints enforcing Authentication and Role-Based Access Control (RBAC).
/// </summary>
[ApiController]
[Route("api/[controller]")]
[Authorize]
public class VaultController : ControllerBase
{
    private readonly UserRepository _repository;

    public VaultController(UserRepository repository)
    {
        _repository = repository;
    }

    /// <summary>
    /// Accessible to any authenticated user (User or Admin).
    /// </summary>
    [HttpGet("profile")]
    public IActionResult GetProfile()
    {
        var username = User.FindFirstValue(ClaimTypes.Name) ?? "Unknown";
        var email = User.FindFirstValue(ClaimTypes.Email) ?? string.Empty;
        var role = User.FindFirstValue(ClaimTypes.Role) ?? AppRoles.User;

        return Ok(new
        {
            username = InputSanitizer.SanitizeForHtmlOutput(username),
            email = InputSanitizer.SanitizeForHtmlOutput(email),
            role
        });
    }

    /// <summary>
    /// Admin-only dashboard protected by RBAC. Standard users receive 403 Forbidden.
    /// </summary>
    [HttpGet("admin/dashboard")]
    [Authorize(Roles = AppRoles.Admin)]
    public IActionResult GetAdminDashboard()
    {
        return Ok(new
        {
            message = "Welcome to the SafeVault Admin Dashboard.",
            accessLevel = "Administrator",
            timestampUtc = DateTime.UtcNow
        });
    }

    /// <summary>
    /// Admin-only parameterized user search with sanitized output to prevent SQLi and XSS.
    /// </summary>
    [HttpGet("admin/users/search")]
    [Authorize(Roles = AppRoles.Admin)]
    public IActionResult SearchUsers([FromQuery] string query = "")
    {
        if (InputSanitizer.ContainsXssPayload(query))
        {
            return BadRequest(new { error = "Invalid characters detected in search query." });
        }

        var matches = _repository.SearchByUsername(query.Trim())
            .Select(u => new
            {
                u.UserId,
                Username = InputSanitizer.SanitizeForHtmlOutput(u.Username),
                Email = InputSanitizer.SanitizeForHtmlOutput(u.Email),
                u.Role
            });

        return Ok(matches);
    }
}
