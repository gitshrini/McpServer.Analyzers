using System.Collections.Concurrent;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace McpServer.Analyzers;

/// <summary>Checks how tools and the MCP endpoint are protected: MCPS1001 to MCPS1003 and MCPS1102.</summary>
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class AuthorizationAnalyzer : DiagnosticAnalyzer
{
    private static readonly ImmutableHashSet<string> s_credentialNames = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "password", "passwd", "pwd", "passphrase", "secret", "clientSecret", "apiKey", "apiSecret", "secretKey",
        "privateKey", "accessKey", "accessToken", "authToken", "bearerToken", "refreshToken", "userToken", "apiToken",
        "connectionString", "credential", "credentials");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = ImmutableArray.Create(
        Rules.UnprotectedEndpoint,
        Rules.AuthorizeOverStdio,
        Rules.MissingAuthorizationFilters,
        Rules.CredentialParameter);

    public override void Initialize(AnalysisContext context)
    {
        context.EnableConcurrentExecution();
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.RegisterCompilationStartAction(start =>
        {
            if (McpSymbols.Find(start.Compilation) is not { } symbols)
                return;

            var server = new ServerSetup();
            start.RegisterSymbolAction(c => VisitMethod(c, symbols, server), SymbolKind.Method);
            start.RegisterOperationAction(c => server.Visit((IInvocationOperation)c.Operation), OperationKind.Invocation);
            start.RegisterOperationAction(
                c => server.Visit((ISimpleAssignmentOperation)c.Operation), OperationKind.SimpleAssignment);
            start.RegisterCompilationEndAction(server.Report);
        });
    }

    private static void VisitMethod(SymbolAnalysisContext context, McpSymbols symbols, ServerSetup server)
    {
        var method = (IMethodSymbol)context.Symbol;
        if (!symbols.IsEntryPoint(method))
            return;

        foreach (var parameter in method.Parameters)
        {
            if (parameter.Type.SpecialType == SpecialType.System_String && s_credentialNames.Contains(parameter.Name))
            {
                context.ReportDiagnostic(Diagnostic.Create(
                    Rules.CredentialParameter, parameter.Locations[0], parameter.Name, method.Name));
            }
        }

        foreach (var attribute in symbols.GetAuthorization(method))
        {
            var location = attribute.ApplicationSyntaxReference is { } reference
                ? Location.Create(reference.SyntaxTree, reference.Span)
                : method.Locations[0];

            server.AuthorizedMembers.Add((method, location));
        }
    }

    private sealed class ServerSetup
    {
        private static readonly string[] s_credentialMiddleware = ["Auth", "ApiKey", "Token"];

        private readonly ConcurrentBag<Location> _openEndpoints = [];
        private readonly ConcurrentBag<Location> _httpTransports = [];
        private volatile bool _stdio;
        private volatile bool _filters;
        private volatile bool _protectedElsewhere;

        public ConcurrentBag<(IMethodSymbol Method, Location Attribute)> AuthorizedMembers { get; } = [];

        public void Visit(IInvocationOperation call)
        {
            switch (call.TargetMethod.Name)
            {
                case "MapMcp" when IsFrom(call, "ModelContextProtocol"):
                    if (!EndpointProtection.IsDecided(call))
                        _openEndpoints.Add(NameLocation(call));
                    break;
                case "WithHttpTransport" when IsFrom(call, "ModelContextProtocol"):
                    _httpTransports.Add(NameLocation(call));
                    break;
                case "WithStdioServerTransport" when IsFrom(call, "ModelContextProtocol"):
                    _stdio = true;
                    break;
                case "AddAuthorizationFilters" when IsFrom(call, "ModelContextProtocol"):
                    _filters = true;
                    break;
                case "SetFallbackPolicy":
                case "ListenLocalhost":
                case "UseUrls" when AreLoopback(call):
                case "UseMiddleware" when call.TargetMethod.TypeArguments.Any(ChecksCredentials):
                    _protectedElsewhere = true;
                    break;
            }
        }

        public void Visit(ISimpleAssignmentOperation assignment)
        {
            if (assignment.Target is IPropertyReferenceOperation { Property: { Name: "FallbackPolicy", ContainingType.Name: "AuthorizationOptions" } }
                && assignment.Value.ConstantValue is not { HasValue: true, Value: null })
            {
                _protectedElsewhere = true;
            }
        }

        public void Report(CompilationAnalysisContext context)
        {
            var members = AuthorizedMembers.OrderBy(m => m.Method.Name, StringComparer.Ordinal).ToList();

            if (!_protectedElsewhere && !(members.Count > 0 && _filters))
            {
                foreach (var endpoint in _openEndpoints)
                    context.ReportDiagnostic(Diagnostic.Create(Rules.UnprotectedEndpoint, endpoint));
            }

            if (members.Count == 0)
                return;

            if (_stdio && _httpTransports.IsEmpty)
            {
                foreach (var (method, attribute) in members)
                    context.ReportDiagnostic(Diagnostic.Create(Rules.AuthorizeOverStdio, attribute, method.Name));
            }

            if (!_filters)
            {
                foreach (var transport in _httpTransports)
                {
                    context.ReportDiagnostic(Diagnostic.Create(
                        Rules.MissingAuthorizationFilters, transport, members[0].Method.Name));
                }
            }
        }

        private static bool AreLoopback(IInvocationOperation call)
        {
            var urls = call.Descendants().Where(o => o.ConstantValue is { HasValue: true, Value: string }).Select(o => (string)o.ConstantValue.Value!).ToList();
            return urls.Count > 0 && urls.All(u => u.Contains("://localhost") || u.Contains("://127.0.0.1") || u.Contains("://[::1]"));
        }

        /// <summary>A guess from the name, because API key middleware is common and we can't prove what it does.</summary>
        private static bool ChecksCredentials(ITypeSymbol middleware) =>
            s_credentialMiddleware.Any(w => middleware.Name.IndexOf(w, StringComparison.OrdinalIgnoreCase) >= 0);

        private static bool IsFrom(IInvocationOperation call, string assemblyPrefix) =>
            call.TargetMethod.ContainingAssembly?.Name.StartsWith(assemblyPrefix, StringComparison.Ordinal) == true;

        private static Location NameLocation(IInvocationOperation call) =>
            call.Syntax is Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax
            {
                Expression: Microsoft.CodeAnalysis.CSharp.Syntax.MemberAccessExpressionSyntax access,
            }
                ? access.Name.GetLocation()
                : call.Syntax.GetLocation();
    }
}
