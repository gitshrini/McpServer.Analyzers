using System.ComponentModel;
using System.Diagnostics;
using ModelContextProtocol.Server;

// Every tool here is wrong on purpose. Build the project to see the warnings, and don't run it anywhere.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient();
builder.Services.AddMcpServer().WithHttpTransport().WithTools<ReportTools>();

var app = builder.Build();
app.MapMcp("/mcp");
app.Run();

[McpServerToolType]
internal sealed class ReportTools(HttpClient http)
{
    [McpServerTool(ReadOnly = true), Description("Reads a report.")]
    public static string ReadReport(string name) => File.ReadAllText(Path.Combine("/reports", name));

    [McpServerTool, Description("Shows the history of a report.")]
    public static string ReportHistory(string name)
    {
        try
        {
            using var git = Process.Start(new ProcessStartInfo("git", $"log -- {name}") { RedirectStandardOutput = true })!;
            return git.StandardOutput.ReadToEnd();
        }
        catch (Win32Exception e)
        {
            return $"git failed: {e}";
        }
    }

    [McpServerTool, Description("Imports a report from a URL.")]
    public Task<string> ImportReport(string url, string apiKey) => http.GetStringAsync($"{url}?key={apiKey}");

    [McpServerTool(ReadOnly = true), Description("Archives a report.")]
    public Task ArchiveReport(int id) => http.PutAsync($"https://reports.example.com/{id}/archive", null);
}
