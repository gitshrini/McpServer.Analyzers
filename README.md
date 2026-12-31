# McpSecurity.Analyzers

Build-time security checks for MCP servers written in C#. Add the package and missing authorization, injection through tool input, forwarded access tokens and misleading tool hints show up as compiler warnings.

[![Build](https://github.com/gitshrini/McpServer.Analyzers/actions/workflows/ci.yml/badge.svg)](https://github.com/gitshrini/McpServer.Analyzers/actions/workflows/ci.yml)
[![NuGet](https://img.shields.io/nuget/v/McpSecurity.Analyzers.svg)](https://www.nuget.org/packages/McpSecurity.Analyzers)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/gitshrini/McpServer.Analyzers/blob/main/LICENSE)

```bash
dotnet add package McpSecurity.Analyzers
```

There is nothing to configure or call. The package adds no runtime dependency, makes no network requests and works in Visual Studio, Rider, VS Code and `dotnet build`. It covers servers built on the official [ModelContextProtocol](https://www.nuget.org/packages/ModelContextProtocol) SDK.

This is an independent project. It is not affiliated with the MCP C# SDK or its maintainers.

## An example

This tool looks harmless, and its name says it only reads:

```csharp
[McpServerTool(ReadOnly = true)]
public static async Task<string> FindOrders(SqlConnection db, string customer)
{
    var command = new SqlCommand($"SELECT * FROM Orders WHERE Customer = '{customer}'", db);
    ...
}
```

The value of `customer` comes from a model, which may be repeating text from a web page or an email. With this package the build says so:

```
warning MCPS2002: 'customer' becomes part of the SQL text passed to new SqlCommand (Orders.cs:4); use a parameter
```

The [SDK behavior tests](https://github.com/gitshrini/McpServer.Analyzers/tree/main/tests/SdkBehavior.Tests) check the authorization rules against a running server.

## Rules

| ID | Finds |
| --- | --- |
| [MCPS1001](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS1001.md) | An MCP endpoint without authorization |
| [MCPS1002](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS1002.md) | `[Authorize]` on a stdio server, where it has no effect |
| [MCPS1003](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS1003.md) | `[Authorize]` without `AddAuthorizationFilters` |
| [MCPS1101](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS1101.md) | The caller's access token sent on to another service |
| [MCPS1102](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS1102.md) | Tools that ask for passwords or keys |
| [MCPS2001](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS2001.md) | Tool input in a command or script |
| [MCPS2002](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS2002.md) | Tool input in SQL text |
| [MCPS2003](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS2003.md) | Tool input in a file path |
| [MCPS2004](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS2004.md) | Tool input that picks the host of a request |
| [MCPS2005](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS2005.md) | Stack traces returned to the caller |
| [MCPS3001](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS3001.md) | A `ReadOnly` tool that changes data |
| [MCPS3002](https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/MCPS3002.md) | A `Destructive = false` tool that deletes data |

MCPS1001 and MCPS1003 come with a code fix.

## What counts as a check

Input is followed through your own methods, services, interfaces and lambdas until it reaches something dangerous or passes a check. Only checks that hold up count:

| Accepted | Not accepted |
| --- | --- |
| `allowed.Contains(value)`, comparison with a constant | `!value.Contains("rm")` or any other deny-list |
| `Path.GetFullPath`, then `StartsWith(root)` | `StartsWith(root)` on an unresolved path, or a search for `..` |
| `uri.Host` compared with a list | `uri.Scheme == "https"` |
| `Regex.IsMatch(value, "^[a-z]+$")` | the same pattern without `^` and `$` |
| Your own `IsAllowed(value)` or `EnsureValid(value)` | `string.IsNullOrEmpty(value)` |

The last accepted row is a matter of trust: a method in your project whose name says it checks its argument is believed.

## Adjusting it

Severities are set in `.editorconfig` like those of any analyzer:

```ini
[*.cs]
# Stop the build on the serious ones
dotnet_diagnostic.MCPS1001.severity = error
dotnet_diagnostic.MCPS2002.severity = error

# This server reads any file on purpose
dotnet_diagnostic.MCPS2003.severity = none
```

Input rules are reported on the tool's parameter, so one `#pragma warning disable` with a reason covers a tool that does something risky by design.

To see results in GitHub code scanning, write a SARIF file and upload it with `github/codeql-action/upload-sarif`:

```bash
dotnet build -p:ErrorLog=mcp.sarif%2Cversion=2.1
```

## Limits

- Values stored in fields and read back by another method are not followed.
- An object that carries input is treated as a whole. If one property of a request reaches a command line, tools that only set another property of it are reported too.
- Tools registered through a custom `McpServerTool` subclass or a list handler are not seen.
- A clean build means these patterns were not found. It is not a security review.

[CA5404](https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5404), which ships with .NET, covers switched-off audience and issuer validation. It is disabled by default and worth turning on for any server that accepts tokens.

## Requirements

.NET SDK 8.0.100 or Visual Studio 2022 17.8, or later. The target framework of your project doesn't matter.

## Contributing

Reports of false alarms are the most useful thing you can send. See [CONTRIBUTING.md](https://github.com/gitshrini/McpServer.Analyzers/blob/main/CONTRIBUTING.md).
