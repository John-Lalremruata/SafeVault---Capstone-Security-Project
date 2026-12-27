using Microsoft.AspNetCore.Mvc;
using SafeVault.App.Models;
using SafeVault.App.Security;

namespace SafeVault.App.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly AuthService _authService;

    public AuthController(AuthService authService)
    {
        _authService = authService;
    }

    [HttpPost("register")]
    public IActionResult Register([FromBody] RegisterRequest request)
    {
        if (!ModelState.IsValid)
        {
            return ValidationProblem(ModelState);
        }

        var result = _authService.Register(request);
        if (!result.Success)
        {
            return BadRequest(new { error = result.Message });
        }

        return Created(string.Empty, new
        {
            message = result.Message,
            username = InputSanitizer.SanitizeForHtmlOutput(request.Username),
            role = result.Role
        });
    }

    [HttpPost("login")]
    public IActionResult Login([FromBody] LoginRequest request)
    {
        if (!ModelState.IsValid)
        {
            return ValidationProblem(ModelState);
        }

        var result = _authService.Login(request);
        if (!result.Success)
        {
            return Unauthorized(new { error = result.Message });
        }

        return Ok(new
        {
            message = result.Message,
            token = result.Token,
            role = result.Role
        });
    }
}
