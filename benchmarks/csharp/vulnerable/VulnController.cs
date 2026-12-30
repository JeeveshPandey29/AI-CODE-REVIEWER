using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Xml;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

public class VulnController : Controller {
    private const string API_KEY = "Zp9qR4mN8kL2xW7vB5tY3cH6";

    public void GetUser(SqlConnection conn) {
        var id = Request.Query["id"];
        var cmd = new SqlCommand($"SELECT * FROM Users WHERE Id = '{id}'", conn);
        cmd.ExecuteReader();
    }

    public void Ping() {
        var host = Request.Query["host"];
        Process.Start("cmd.exe", "/c ping " + host);
    }

    public object Load(Stream s) {
        var bf = new BinaryFormatter();
        return bf.Deserialize(s);
    }

    public byte[] WeakHash(byte[] data) {
        using var md5 = MD5.Create();
        return md5.ComputeHash(data);
    }

    public string ReadDoc() {
        var file = Request.Query["file"];
        return File.ReadAllText("/var/docs/" + file);
    }

    public void ParseXml(Stream s) {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
    }

    public async System.Threading.Tasks.Task<string> Fetch(HttpClient client) {
        var url = Request.Query["url"];
        var resp = await client.GetAsync(url);
        return await resp.Content.ReadAsStringAsync();
    }

    public void Render() {
        var msg = Request.Query["msg"];
        Response.Write("<h1>" + msg + "</h1>");
    }
}
