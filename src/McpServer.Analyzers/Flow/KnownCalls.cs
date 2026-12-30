using System.Collections.Immutable;
using Microsoft.CodeAnalysis;

namespace McpServer.Analyzers.Flow;

/// <summary>The library members that do something with untrusted input or change data.</summary>
internal static class KnownCalls
{
    private static readonly ImmutableHashSet<string> s_pathReads = ImmutableHashSet.Create(
        "path", "sourceFileName", "destFileName", "destinationFileName", "destinationBackupFileName",
        "sourceDirName", "destDirName", "archiveFileName", "sourceArchiveFileName", "destinationArchiveFileName",
        "sourceDirectoryName", "destinationDirectoryName", "fileName");

    private static readonly ImmutableHashSet<string> s_efRawSql = ImmutableHashSet.Create(
        "FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync", "SqlQueryRaw");

    /// <summary>Returns the rule a parameter belongs to when a caller-controlled argument there is dangerous.</summary>
    public static (DiagnosticDescriptor Rule, FlowKind Kind)? Sink(IMethodSymbol method, IParameterSymbol parameter, McpSymbols symbols)
    {
        var type = method.ContainingType;
        var typeNamespace = type.ContainingNamespace?.ToDisplayString() ?? "";

        switch (typeNamespace)
        {
            case "System.Diagnostics" when type.Name is "Process" or "ProcessStartInfo"
                && parameter.Name is "fileName" or "arguments" && parameter.Type.SpecialType == SpecialType.System_String:
            case "System.Management.Automation" when type.Name == "PowerShell" && parameter.Name is "script" or "cmdlet" or "command":
            case "Microsoft.CodeAnalysis.CSharp.Scripting" when type.Name == "CSharpScript" && parameter.Name == "code":
                return (Rules.CommandInjection, FlowKind.Text);

            case "Dapper" when type.Name == "SqlMapper" && parameter.Name == "sql":
            case "Dapper" when type.Name == "CommandDefinition" && parameter.Name == "commandText":
            case "Microsoft.EntityFrameworkCore" when s_efRawSql.Contains(method.Name) && parameter.Name == "sql":
                return (Rules.SqlInjection, FlowKind.Text);

            case "System.IO" when IsPathParameter(method, type, parameter):
            case "System.IO.Compression" when type.Name == "ZipFile" && s_pathReads.Contains(parameter.Name):
                return (Rules.PathTraversal, FlowKind.Path);

            case "System.Net.Http" when type.Name is "HttpClient" or "HttpRequestMessage" && parameter.Name == "requestUri":
            case "System.Net.Http.Json" when parameter.Name == "requestUri":
            case "System.Net" when type.Name is "WebRequest" or "WebClient" && parameter.Name is "requestUriString" or "requestUri" or "address":
                return (Rules.RequestForgery, FlowKind.Url);
        }

        if (method.MethodKind == MethodKind.Constructor
            && parameter is { Ordinal: 0, Type.SpecialType: SpecialType.System_String }
            && McpSymbols.Implements(type, symbols.DbCommand))
        {
            return (Rules.SqlInjection, FlowKind.Text);
        }

        return type.Name == "McpException" && parameter.Name == "message" ? (Rules.ExceptionDetail, FlowKind.Detail) : null;
    }

    public static (DiagnosticDescriptor Rule, FlowKind Kind)? Sink(IPropertySymbol property, McpSymbols symbols)
    {
        var type = property.ContainingType;
        return property.Name switch
        {
            "FileName" or "Arguments" when type.Name == "ProcessStartInfo" => (Rules.CommandInjection, FlowKind.Text),
            "CommandText" when McpSymbols.Implements(type, symbols.DbCommand) => (Rules.SqlInjection, FlowKind.Text),
            "RequestUri" when type.Name == "HttpRequestMessage" => (Rules.RequestForgery, FlowKind.Url),
            "BaseAddress" when type.Name == "HttpClient" => (Rules.RequestForgery, FlowKind.Url),
            "Authorization" when type.Name == "HttpRequestHeaders" => (Rules.TokenPassthrough, FlowKind.Token),
            _ => null,
        };
    }

    public static bool ChangesData(IMethodSymbol method, McpSymbols symbols, out bool deletes)
    {
        var type = method.ContainingType;
        var typeNamespace = type.ContainingNamespace?.ToDisplayString() ?? "";
        deletes = method.Name.StartsWith("Delete", StringComparison.Ordinal)
            || method.Name.StartsWith("ExecuteDelete", StringComparison.Ordinal);

        return typeNamespace switch
        {
            "System.IO" => type.Name is "File" or "Directory" or "FileInfo" or "DirectoryInfo" && (deletes || method.Name is "Move" or "MoveTo" or "Replace"),
            "System.Net.Http" => type.Name == "HttpClient" && (deletes || method.Name is "PutAsync" or "PatchAsync"),
            "System.Net.Http.Json" => deletes || method.Name is "PutAsJsonAsync" or "PatchAsJsonAsync",
            "Microsoft.EntityFrameworkCore" => deletes || method.Name is "ExecuteUpdate" or "ExecuteUpdateAsync"
                || (method.Name is "SaveChanges" or "SaveChangesAsync" && McpSymbols.Implements(type, symbols.DbContext)),
            _ => method.Name is "ExecuteNonQuery" or "ExecuteNonQueryAsync" && McpSymbols.Implements(type, symbols.DbCommand),
        };
    }

    /// <summary>Library calls whose result still contains the text they were given.</summary>
    public static bool KeepsText(IMethodSymbol method)
    {
        var type = method.ContainingType;
        var typeNamespace = type.ContainingNamespace?.ToDisplayString() ?? "";
        return type.SpecialType == SpecialType.System_String
            || type.Name is "Path" or "Uri" or "UriBuilder" or "StringBuilder" or "Regex" or "Encoding" or "Convert" or "Environment"
                or "FileInfo" or "DirectoryInfo" or "FileSystemInfo" or "Enumerable" or "MemoryExtensions" or "Task" or "StringValues"
                or "AuthenticationHeaderValue"
            || (typeNamespace is "System.Text.Json" or "System.Text.Json.Nodes")
            || typeNamespace.StartsWith("System.Collections", StringComparison.Ordinal)
            || (method.Name is "ToString" or "ConfigureAwait" && type.SpecialType == SpecialType.System_Object);
    }

    public static bool HoldsText(ITypeSymbol type) =>
        type.Name is "StringBuilder" or "UriBuilder" or "FileInfo" or "DirectoryInfo" or "StringValues" or "AuthenticationHeaderValue"
            or "TextContentBlock" or "CallToolResult" or "String"
        || type.ContainingNamespace?.ToDisplayString().StartsWith("System.Collections", StringComparison.Ordinal) == true;

    public static bool FileSystemInfoMember(IMethodSymbol method) =>
        method.ContainingType.Name is "FileInfo" or "DirectoryInfo"
        && (method.Name.StartsWith("Open", StringComparison.Ordinal) || method.Name.StartsWith("Create", StringComparison.Ordinal)
            || method.Name is "Delete" or "MoveTo" or "CopyTo" or "AppendText");

    /// <summary>Whether a file exists or when it changed isn't worth a warning.</summary>
    private static bool IsMetadataRead(string name) =>
        name is "Exists" or "GetParent" or "GetAttributes" or "GetDirectoryRoot"
        || name.StartsWith("GetLast", StringComparison.Ordinal) || name.StartsWith("GetCreation", StringComparison.Ordinal);

    private static bool IsPathParameter(IMethodSymbol method, INamedTypeSymbol type, IParameterSymbol parameter) =>
        parameter.Type.SpecialType == SpecialType.System_String
        && s_pathReads.Contains(parameter.Name)
        && (type.Name is "File" or "Directory"
            ? !IsMetadataRead(method.Name)
            : type.Name is "FileStream" or "StreamReader" or "StreamWriter" && method.MethodKind == MethodKind.Constructor);
}
