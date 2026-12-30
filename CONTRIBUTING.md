# Contributing

## Reporting a false alarm or a miss

Open an issue with the smallest tool method that shows it. If you can, write it as a test: each snippet in `tests/McpServer.Analyzers.Tests` is ordinary C# where a comment such as `// MCPS2001` marks a line that should be reported.

## Building

```bash
dotnet build
dotnet test
```

You need the .NET 10 SDK.

## How it fits together

- `AuthorizationAnalyzer` covers the server setup and the attributes on tools.
- `InputFlowAnalyzer` covers everything that depends on where a value goes. `FlowWalker` walks each method once and writes a `MethodSummary`. `Solver` joins the summaries at the end of the compilation, so a project's size matters more than how deep its calls go.
- `KnownCalls` lists the library members that matter. Most additions belong there.
- `InputCheck` decides what counts as validation. A new check needs a test for the safe form and one for the closest unsafe form.
- `tests/SdkBehavior.Tests` pins down how the MCP SDK behaves. When one fails after an update, a rule has to change.

## Adding a rule

1. Add the descriptor to `Rules.cs` and a row to `AnalyzerReleases.Unshipped.md`.
2. Add tests for what is reported and for the nearest code that shouldn't be.
3. Add `docs/rules/<ID>.md` and a row in the README.
4. Run it on real servers: `dotnet run --project eng/Corpus -c Release -- <folder of cloned repositories> findings.csv`. It only parses the code and never builds or runs it. Mention in the pull request what you found and how many of the findings were wrong.

If you find a real vulnerability in someone's server this way, report it to them privately. Don't put it in an issue or a pull request here.
