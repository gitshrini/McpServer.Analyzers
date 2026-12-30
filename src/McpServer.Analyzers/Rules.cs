using Microsoft.CodeAnalysis;

namespace McpServer.Analyzers;

internal static class Rules
{
    private const string Authorization = "Authorization";
    private const string Credentials = "Credentials";
    public const string Input = "Input";
    private const string Contract = "Contract";

    public static readonly DiagnosticDescriptor UnprotectedEndpoint = Create(
        "MCPS1001",
        Authorization,
        "MCP endpoint accepts unauthenticated requests",
        "This MCP endpoint does not require authorization, so anyone who can reach it can call its tools",
        "MapMcp adds a plain endpoint. Without RequireAuthorization, a fallback policy or [Authorize] on the tools, every tool is open to anyone with network access.");

    public static readonly DiagnosticDescriptor AuthorizeOverStdio = Create(
        "MCPS1002",
        Authorization,
        "[Authorize] is not enforced over stdio",
        "[Authorize] on '{0}' is not enforced: this server only uses the stdio transport, which never evaluates it",
        "Authorization attributes are evaluated by filters in ModelContextProtocol.AspNetCore. A stdio server lists and runs the tool as if the attribute were not there.");

    public static readonly DiagnosticDescriptor MissingAuthorizationFilters = Create(
        "MCPS1003",
        Authorization,
        "[Authorize] is used without AddAuthorizationFilters",
        "'{0}' uses [Authorize], but AddAuthorizationFilters is never called, so listing tools fails at run time",
        "The SDK refuses to list or run tools carrying authorization metadata until AddAuthorizationFilters is registered. Clients only see a generic error.");

    public static readonly DiagnosticDescriptor TokenPassthrough = Create(
        "MCPS1101",
        Credentials,
        "Caller's access token is forwarded to another service",
        "The access token sent to this server is forwarded in an outgoing request; get a token for the downstream service instead",
        "The MCP authorization specification forbids token passthrough. A forwarded token skips audience checks and hides the real caller from the downstream service.");

    public static readonly DiagnosticDescriptor CredentialParameter = Create(
        "MCPS1102",
        Credentials,
        "Tool asks the caller for a credential",
        "Parameter '{0}' of '{1}' looks like a credential; values passed to tools end up in client transcripts and logs",
        "Tool arguments pass through the client's conversation history. Read credentials from configuration, a vault or a delegated token flow.");

    public static readonly DiagnosticDescriptor CommandInjection = CreateFlow(
        "MCPS2001",
        "Tool input reaches a process or script",
        "'{0}' reaches {1} without validation, so a caller can influence which command runs",
        "Compare the value with a fixed list, or pass it through ProcessStartInfo.ArgumentList to an executable you choose.");

    public static readonly DiagnosticDescriptor SqlInjection = CreateFlow(
        "MCPS2002",
        "Tool input reaches SQL text",
        "'{0}' becomes part of the SQL text passed to {1}; use a parameter",
        "Values belong in SQL parameters. If a tool is meant to run caller-written SQL, use a read-only login and suppress this rule there.");

    public static readonly DiagnosticDescriptor PathTraversal = CreateFlow(
        "MCPS2003",
        "Tool input reaches a file path",
        "'{0}' reaches {1} without a containment check, so a caller can leave the intended directory",
        "Resolve the path with Path.GetFullPath, then check that the result starts with the allowed root. Path.Combine drops the root when the second part is absolute.");

    public static readonly DiagnosticDescriptor RequestForgery = CreateFlow(
        "MCPS2004",
        "Tool input chooses the host of an outgoing request",
        "'{0}' can choose the host contacted by {1}",
        "Keep the scheme and host fixed, or compare Uri.Host with a fixed list. An absolute URL replaces HttpClient.BaseAddress.");

    public static readonly DiagnosticDescriptor ExceptionDetail = CreateFlow(
        "MCPS2005",
        "Exception detail is returned to the caller",
        "'{0}' returns a full exception, including its stack trace, to the caller",
        "Log the exception and return a short message. Stack traces expose paths, type names and sometimes connection details.");

    public static readonly DiagnosticDescriptor ReadOnlyToolWrites = CreateContract(
        "MCPS3001",
        "Tool marked ReadOnly changes data",
        "'{0}' is marked ReadOnly but calls {1}; clients may run read-only tools without asking the user",
        "Clients use the read-only hint to decide whether to ask for confirmation. A wrong hint removes that step.");

    public static readonly DiagnosticDescriptor NonDestructiveToolDeletes = CreateContract(
        "MCPS3002",
        "Tool marked non-destructive deletes data",
        "'{0}' is marked Destructive = false but calls {1}",
        "Destructive = false tells clients that the tool only adds data.");

    private static DiagnosticDescriptor CreateFlow(string id, string title, string message, string description) =>
        Create(id, Input, title, message, description, WellKnownDiagnosticTags.CompilationEnd);

    private static DiagnosticDescriptor CreateContract(string id, string title, string message, string description) =>
        Create(id, Contract, title, message, description, WellKnownDiagnosticTags.CompilationEnd);

    private static DiagnosticDescriptor Create(
        string id, string category, string title, string message, string description, params string[] tags) =>
        new(id, title, message, category, DiagnosticSeverity.Warning, isEnabledByDefault: true, description,
            $"https://github.com/gitshrini/McpServer.Analyzers/blob/main/docs/rules/{id}.md", tags);
}
