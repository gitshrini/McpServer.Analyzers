using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CodeActions;
using Microsoft.CodeAnalysis.CodeFixes;
using Xunit;

namespace McpServer.Analyzers.Tests;

public sealed class CodeFixTests
{
    [Fact]
    public async Task Adds_the_missing_calls()
    {
        const string Source = """
            var builder = WebApplication.CreateBuilder(args);
            builder.Services.AddMcpServer()
                .WithHttpTransport() // sessions are off
                .WithTools<Tools>();
            var app = builder.Build();
            app.MapMcp("/mcp"); // public URL
            app.Run();

            public class Tools
            {
                [McpServerTool, Authorize] public static string Ping() => "pong";
            }
            """;

        var fixedSource = await FixAsync(Source, "MCPS1003");
        Assert.Contains(".WithHttpTransport().AddAuthorizationFilters() // sessions are off", fixedSource, StringComparison.Ordinal);

        fixedSource = await FixAsync(Source, "MCPS1001");
        Assert.Contains("app.MapMcp(\"/mcp\").RequireAuthorization(); // public URL", fixedSource, StringComparison.Ordinal);
    }

    private static async Task<string> FixAsync(string source, string id)
    {
        var cancellation = TestContext.Current.CancellationToken;
        var diagnostic = Assert.Single(await Verify.AnalyzeAsync(source), d => d.Id == id);
        using var workspace = new AdhocWorkspace();
        var document = workspace.AddProject("Snippet", LanguageNames.CSharp).AddDocument("Snippet.cs", source);

        var actions = new List<CodeAction>();
        await new AppendCallCodeFix().RegisterCodeFixesAsync(new CodeFixContext(
            document, diagnostic.Location.SourceSpan, [diagnostic], (action, _) => actions.Add(action), cancellation));
        var operations = await Assert.Single(actions).GetOperationsAsync(cancellation);
        var changed = Assert.IsType<ApplyChangesOperation>(Assert.Single(operations)).ChangedSolution;
        return (await changed.GetDocument(document.Id)!.GetTextAsync(cancellation)).ToString();
    }
}
