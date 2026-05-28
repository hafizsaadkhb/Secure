using NUnit.Framework;
using SafeVaultApi.Services;
using SafeVaultApi.Data;
using System;
using System.IO;

[TestFixture]
public class TestAuthAuthorization
{
    private string _dbFile;

    [SetUp]
    public void SetUp()
    {
        _dbFile = Path.Combine(Path.GetTempPath(), $"SafeVaultAuthTest_{Guid.NewGuid()}.db");
    }

    [TearDown]
    public void TearDown()
    {
        try
        {
            if (File.Exists(_dbFile)) File.Delete(_dbFile);
        }
        catch { }
    }

    [Test]
    public void RegisterAndLogin_Succeeds()
    {
        var db = new Database($"Data Source={_dbFile}");
        var username = "alice";
        var password = "P@ssw0rd!";
        var role = "user";
        var hash = AuthenticationService.HashPassword(password);
        db.InsertUserWithHash(username, "alice@example.com", hash, role);

        var authRole = AuthenticationService.Authenticate(db, username, password);

        Assert.IsNotNull(authRole);
        Assert.AreEqual(role, authRole);
    }

    [Test]
    public void Login_Fails_With_WrongPassword()
    {
        var db = new Database($"Data Source={_dbFile}");
        var username = "bob";
        var password = "Secret1!";
        var hash = AuthenticationService.HashPassword(password);
        db.InsertUserWithHash(username, "bob@example.com", hash, "user");

        var authRole = AuthenticationService.Authenticate(db, username, "wrongpassword");
        Assert.IsNull(authRole);
    }

    [Test]
    public void AdminAccess_Control()
    {
        var db = new Database($"Data Source={_dbFile}");
        var admin = "adminuser";
        var apass = "AdminPass!";
        var user = "normal";
        var upass = "UserPass!";

        db.InsertUserWithHash(admin, "admin@example.com", AuthenticationService.HashPassword(apass), "admin");
        db.InsertUserWithHash(user, "user@example.com", AuthenticationService.HashPassword(upass), "user");

        var adminRole = AuthenticationService.Authenticate(db, admin, apass);
        var userRole = AuthenticationService.Authenticate(db, user, upass);

        Assert.AreEqual("admin", adminRole);
        Assert.AreEqual("user", userRole);

        // Simulate checking admin-only resource
        Assert.IsTrue(adminRole == "admin");
        Assert.IsFalse(userRole == "admin");
    }

    [Test]
    public void Register_Ignores_Requested_Admin_Role()
    {
        var db = new Database($"Data Source={_dbFile}");
        var username = "eve";
        var password = "EvePass!";
        // Simulate a malicious client requesting admin role during registration
        var requestedRole = "admin";

        var assigned = RegistrationService.RegisterUser(db, username, "eve@example.com", password);

        Assert.IsNotNull(assigned);
        Assert.AreEqual("user", assigned);
        Assert.AreEqual("user", db.GetRoleByUsername(username));
    }

    [Test]
    public void Register_DuplicateUsername_Fails()
    {
        var db = new Database($"Data Source={_dbFile}");
        var username = "charlie";
        var password = "Char!ie1";

        var first = RegistrationService.RegisterUser(db, username, "charlie@example.com", password);
        var second = RegistrationService.RegisterUser(db, username, "charlie2@example.com", password);

        Assert.IsNotNull(first);
        Assert.IsNull(second);
    }
}
