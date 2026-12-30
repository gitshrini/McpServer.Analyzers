using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using McpServer.Analyzers;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;

// Runs the analyzers over checked-out repositories and writes one CSV row per finding. Projects are parsed and
// compiled in memory without MSBuild or a restore, so nothing in a scanned repository ever executes.
if (args.Length != 2)
{
    Console.Error.WriteLine("usage: Corpus <folder of repositories> <findings.csv>");
    return 1;
}

var root = Path.GetFullPath(args[0]);
var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
    .Split(Path.PathSeparator)
    .Where(p => !Path.GetFileName(p).StartsWith("McpServer.Analyzers", StringComparison.Ordinal))
    .Select(p => (MetadataReference)MetadataReference.CreateFromFile(p))
    .ToList();

var rows = new ConcurrentBag<string>();
int servers = 0, tools = 0;

foreach (var repository in Directory.GetDirectories(root).Order(StringComparer.Ordinal))
{
    var seen = new HashSet<string>();
    var hasTools = false;
    foreach (var project in Directory.GetFiles(repository, "*.csproj", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
    {
        if (IsTest(project))
            continue;

        var sources = Sources(project, []).Distinct().ToList();
        var toolCount = sources.Sum(s => ToolAttribute().Count(File.ReadAllText(s)));
        if (toolCount == 0)
            continue;

        var compilation = Compile(project, sources);
        if (compilation.GetTypeByMetadataName("ModelContextProtocol.Server.McpServerToolAttribute") is null)
            continue;
        hasTools = true;

        var started = Stopwatch.GetTimestamp();
        var diagnostics = await compilation
            .WithAnalyzers([new AuthorizationAnalyzer(), new InputFlowAnalyzer()])
            .GetAnalyzerDiagnosticsAsync();
        if (Stopwatch.GetElapsedTime(started) is { TotalSeconds: > 5 } elapsed)
            Console.Error.WriteLine($"{elapsed.TotalSeconds:F0} s for {compilation.SyntaxTrees.Length} files: {project}");

        foreach (var diagnostic in diagnostics)
        {
            // AD0001 has no location: an analyzer threw.
            if (diagnostic.Location == Location.None)
            {
                Console.Error.WriteLine($"{project}: {diagnostic.GetMessage(CultureInfo.InvariantCulture)}");
                continue;
            }

            var span = diagnostic.Location.GetLineSpan();
            var file = Path.GetRelativePath(root, span.Path);
            var row = $"{Path.GetFileName(repository)},{diagnostic.Id},{file}:{span.StartLinePosition.Line + 1},\"{diagnostic.GetMessage(CultureInfo.InvariantCulture).Replace("\"", "\"\"", StringComparison.Ordinal)}\"";
            if (seen.Add(row))
                rows.Add(row);
        }

        tools += sources.Where(s => s.StartsWith(Path.GetDirectoryName(project)!, StringComparison.Ordinal))
            .Sum(s => ToolAttribute().Count(File.ReadAllText(s)));
    }

    if (hasTools)
        servers++;
}

await File.WriteAllLinesAsync(args[1], rows.Order(StringComparer.Ordinal).Prepend("repository,rule,location,message"));
Console.WriteLine($"{servers} repositories with tools, about {tools} tools, {rows.Count} findings");
foreach (var rule in rows.GroupBy(r => r.Split(',')[1]).OrderBy(g => g.Key, StringComparer.Ordinal))
    Console.WriteLine($"{rule.Key}: {rule.Count()} in {rule.Select(r => r.Split(',')[0]).Distinct().Count()} repositories");
return 0;

CSharpCompilation Compile(string project, List<string> sources)
{
    var parse = new CSharpParseOptions(LanguageVersion.Preview, preprocessorSymbols: ["NET", "NET8_0_OR_GREATER", "NET9_0_OR_GREATER", "NET10_0_OR_GREATER"]);
    var trees = sources.Select(s => CSharpSyntaxTree.ParseText(File.ReadAllText(s), parse, s)).ToList();
    var isWeb = File.ReadAllText(project).Contains("Microsoft.NET.Sdk.Web", StringComparison.Ordinal);
    var usings = new List<string> { "System", "System.Collections.Generic", "System.IO", "System.Linq", "System.Net.Http", "System.Threading", "System.Threading.Tasks" };
    if (isWeb)
    {
        usings.AddRange(["Microsoft.AspNetCore.Builder", "Microsoft.AspNetCore.Http", "Microsoft.AspNetCore.Hosting", "Microsoft.AspNetCore.Routing",
            "Microsoft.Extensions.Configuration", "Microsoft.Extensions.DependencyInjection", "Microsoft.Extensions.Hosting", "Microsoft.Extensions.Logging"]);
    }

    trees.Add(CSharpSyntaxTree.ParseText(string.Concat(usings.Select(u => $"global using {u};\n")), parse, "Usings.g.cs"));
    return CSharpCompilation.Create(Path.GetFileNameWithoutExtension(project), trees, references,
        new CSharpCompilationOptions(OutputKind.ConsoleApplication, allowUnsafe: true, nullableContextOptions: NullableContextOptions.Enable));
}

// The project's own files plus those of the projects it references, so calls between projects can be followed.
IEnumerable<string> Sources(string project, HashSet<string> visited)
{
    if (!visited.Add(project) || !File.Exists(project))
        yield break;

    var folder = Path.GetDirectoryName(project)!;
    foreach (var file in Directory.EnumerateFiles(folder, "*.cs", SearchOption.AllDirectories))
    {
        var relative = Path.GetRelativePath(folder, file).Replace('\\', '/');
        if (!relative.StartsWith("obj/", StringComparison.Ordinal) && !relative.StartsWith("bin/", StringComparison.Ordinal) && !IsTest(file))
            yield return file;
    }

    XDocument xml;
    try
    {
        xml = XDocument.Load(project);
    }
    catch (System.Xml.XmlException)
    {
        yield break;
    }

    foreach (var reference in xml.Descendants().Where(e => e.Name.LocalName == "ProjectReference"))
    {
        if ((string?)reference.Attribute("Include") is not { } include || include.Contains('$', StringComparison.Ordinal))
            continue;
        var path = Path.GetFullPath(Path.Combine(folder, include.Replace('\\', '/')));
        if (path.StartsWith(root, StringComparison.Ordinal))
        {
            foreach (var file in Sources(path, visited))
                yield return file;
        }
    }
}

static bool IsTest(string path) => TestFolder().IsMatch(path);

internal static partial class Program
{
    [GeneratedRegex(@"[\[,]\s*(?:ModelContextProtocol\.Server\.)?McpServerTool(?:Attribute)?\s*[\](,]")]
    private static partial Regex ToolAttribute();

    [GeneratedRegex(@"(?i)[/\\.](unit|integration)?tests?[/\\.]")]
    private static partial Regex TestFolder();
}
