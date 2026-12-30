using System;
using System.IO;
using System.Security.Cryptography;
using System.Xml;
using Microsoft.Data.SqlClient;

public class SafeController {
    public void GetUserSafe(SqlConnection conn, int id) {
        var cmd = new SqlCommand("SELECT Id, Name FROM Users WHERE Id = @id", conn);
        cmd.Parameters.AddWithValue("@id", id);
        cmd.ExecuteReader();
    }

    public byte[] HashSafe(byte[] data) {
        using var sha = SHA256.Create();
        return sha.ComputeHash(data);
    }

    public void ParseXmlSafe() {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Prohibit;
    }

    public string ReadDocSafe(string baseDir, string name) {
        var clean = Path.GetFileName(name);
        var full = Path.GetFullPath(Path.Combine(baseDir, clean));
        if (!full.StartsWith(Path.GetFullPath(baseDir))) {
            throw new UnauthorizedAccessException();
        }
        return File.ReadAllText(full);
    }
}
