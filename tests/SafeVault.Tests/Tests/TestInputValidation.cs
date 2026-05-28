using NUnit.Framework;
using SafeVaultApi.Services;
using SafeVaultApi.Data;
using System;
using System.IO;

[TestFixture]
public class TestInputValidation
{
    private string _dbFile;

    [SetUp]
    public void SetUp()
    {
        _dbFile = Path.Combine(Path.GetTempPath(), $"SafeVaultTest_{Guid.NewGuid()}.db");
    }

    [TearDown]
    public void TearDown()
    {
        try
        {
            if (File.Exists(_dbFile)) File.Delete(_dbFile);
        }
        catch (IOException)
        {
            // File may be briefly locked by the test process/SQLite; ignore cleanup failure.
        }
        catch (UnauthorizedAccessException)
        {
            // Ignore permission issues during cleanup in CI/local runs.
        }
    }

    [Test]
    public void TestForSQLInjection()
    {
        var connectionString = $"Data Source={_dbFile}";
        var db = new Database(connectionString);

        var malicious = "Robert'); DROP TABLE Users;--";
        db.InsertUser(malicious, "attacker@example.com");

        // Parameterized queries should treat the malicious string as data
        Assert.AreEqual(1, db.CountUsersByUsername(malicious));
        Assert.IsTrue(db.UsersTableExists());
    }

    [Test]
    public void TestForXSS()
    {
        var raw = "<script>alert('xss')</script>";
        var encoded = InputSanitizer.EncodeForHtml(raw);

        // Ensure script tags are encoded (no raw <script> left) and quotes are encoded
        Assert.IsFalse(encoded.Contains("<script>"));
        Assert.AreEqual("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;", encoded);
    }

    [Test]
    public void UsernameSanitizer_RemovesDangerousChars()
    {
        var raw = "<b>bob</b>";
        var safe = InputSanitizer.SanitizeUsername(raw);
        Assert.IsFalse(safe.Contains('<'));
        Assert.IsFalse(safe.Contains('>'));
    }
}
