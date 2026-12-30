using System.Collections.Immutable;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Xunit;

namespace McpServer.Analyzers.Tests;

/// <summary>
/// Compiles a snippet against the real SDK and compares the diagnostics with the ones the snippet expects.
/// A line that should be reported ends in a comment such as <c>// MCPS2001</c>.
/// </summary>
internal static partial class Verify
{
    private const string Usings = """
        global using System;
        global using System.Collections.Generic;
        global using System.Diagnostics;
        global using System.IO;
        global using System.Linq;
        global using System.Net.Http;
        global using System.Threading;
        global using System.Threading.Tasks;
        global using Microsoft.AspNetCore.Authorization;
        global using Microsoft.AspNetCore.Builder;
        global using Microsoft.AspNetCore.Http;
        global using Microsoft.AspNetCore.Hosting;
        global using Microsoft.Extensions.DependencyInjection;
        global using Microsoft.Extensions.Hosting;
        global using ModelContextProtocol.Server;
        """;

    private static readonly ImmutableArray<MetadataReference> s_references =
    [
        .. ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
            .Split(Path.PathSeparator)
            .Where(p => !Path.GetFileName(p).StartsWith("McpServer.Analyzers", StringComparison.Ordinal))
            .Select(p => MetadataReference.CreateFromFile(p)),
    ];

    /// <summary>Checks the members of a tool class.</summary>
    public static Task ToolAsync(string members) => ProgramAsync($$"""
        [McpServerToolType]
        public class Tools
        {
        {{members}}
        }
        """, OutputKind.DynamicallyLinkedLibrary);

    public static async Task ProgramAsync(string source, OutputKind kind = OutputKind.ConsoleApplication)
    {
        var expected = source.Split('\n')
            .SelectMany((line, index) => ExpectedIds().Matches(line).Select(m => $"{index + 1}: {m.Value}"))
            .Order(StringComparer.Ordinal);
        var actual = (await AnalyzeAsync(source, kind))
            .Select(d => $"{d.Location.GetLineSpan().StartLinePosition.Line + 1}: {d.Id}")
            .Order(StringComparer.Ordinal);

        Assert.Equal(expected, actual);
    }

    public static async Task<ImmutableArray<Diagnostic>> AnalyzeAsync(
        string source, OutputKind kind = OutputKind.ConsoleApplication)
    {
        var parse = new CSharpParseOptions(LanguageVersion.Latest);
        var cancellation = TestContext.Current.CancellationToken;
        var compilation = CSharpCompilation.Create(
            "Snippet",
            [
                CSharpSyntaxTree.ParseText(source, parse, "Snippet.cs", cancellationToken: cancellation),
                CSharpSyntaxTree.ParseText(Usings, parse, "Usings.cs", cancellationToken: cancellation),
            ],
            s_references,
            new CSharpCompilationOptions(kind, nullableContextOptions: NullableContextOptions.Enable));

        Assert.Empty(compilation.GetDiagnostics(cancellation).Where(d => d.Severity == DiagnosticSeverity.Error));

        // Analyzer exceptions surface as AD0001 diagnostics, which no snippet expects.
        return await compilation
            .WithAnalyzers([new AuthorizationAnalyzer(), new InputFlowAnalyzer()])
            .GetAnalyzerDiagnosticsAsync(cancellation);
    }

    [GeneratedRegex(@"MCPS\d{4}")]
    private static partial Regex ExpectedIds();
}
