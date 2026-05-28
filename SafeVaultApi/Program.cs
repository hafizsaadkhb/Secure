using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SafeVaultApi.Data;
using SafeVaultApi.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<Database>(sp =>
{
    var connString = "Data Source=SafeVault.db";
    return new Database(connString);
});

var app = builder.Build();

app.UseStaticFiles();

app.MapPost("/submit", async (HttpRequest request, Database db) =>
{
    var form = await request.ReadFormAsync();
    var username = form["username"].ToString();
    var email = form["email"].ToString();

    var cleanUsername = InputSanitizer.SanitizeUsername(username);
    var cleanEmail = InputSanitizer.SanitizeEmail(email);

    db.InsertUser(cleanUsername, cleanEmail);

    return Results.Ok(new { username = InputSanitizer.EncodeForHtml(cleanUsername), email = InputSanitizer.EncodeForHtml(cleanEmail) });
});

app.MapPost("/register", async (HttpRequest request, Database db) =>
{
    var form = await request.ReadFormAsync();
    var username = form["username"].ToString();
    var email = form["email"].ToString();
    var password = form["password"].ToString();

    var assignedRole = RegistrationService.RegisterUser(db, username, email, password);
    if (assignedRole == null) return Results.BadRequest("Invalid registration data or username already exists.");

    var cleanUsername = InputSanitizer.SanitizeUsername(username);
    return Results.Ok(new { username = InputSanitizer.EncodeForHtml(cleanUsername), role = InputSanitizer.EncodeForHtml(assignedRole) });
});

app.MapPost("/login", async (HttpRequest request, Database db) =>
{
    var form = await request.ReadFormAsync();
    var username = form["username"].ToString();
    var password = form["password"].ToString();
    var role = AuthenticationService.Authenticate(db, username, password);
    if (role == null) return Results.Unauthorized();
    return Results.Ok(new { username = InputSanitizer.EncodeForHtml(username), role = InputSanitizer.EncodeForHtml(role) });
});

app.MapPost("/admin", async (HttpRequest request, Database db) =>
{
    var form = await request.ReadFormAsync();
    var username = form["username"].ToString();
    var password = form["password"].ToString();
    var role = AuthenticationService.Authenticate(db, username, password);
    if (role == null) return Results.Unauthorized();
    if (role != "admin") return Results.StatusCode(403);
    return Results.Ok("Welcome, admin");
});

app.Run();
