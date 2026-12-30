using System.Collections.Immutable;
using System.Composition;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CodeActions;
using Microsoft.CodeAnalysis.CodeFixes;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace McpServer.Analyzers;

/// <summary>Adds the missing call to the end of a MapMcp or WithHttpTransport call.</summary>
[ExportCodeFixProvider(LanguageNames.CSharp, Name = nameof(AppendCallCodeFix))]
[Shared]
public sealed class AppendCallCodeFix : CodeFixProvider
{
    private static readonly ImmutableDictionary<string, string> s_missingCalls = ImmutableDictionary<string, string>.Empty
        .Add("MCPS1001", "RequireAuthorization")
        .Add("MCPS1003", "AddAuthorizationFilters");

    public override ImmutableArray<string> FixableDiagnosticIds { get; } = ImmutableArray.CreateRange(s_missingCalls.Keys);

    public override FixAllProvider GetFixAllProvider() => WellKnownFixAllProviders.BatchFixer;

    public override async Task RegisterCodeFixesAsync(CodeFixContext context)
    {
        var root = await context.Document.GetSyntaxRootAsync(context.CancellationToken).ConfigureAwait(false);
        var call = root?.FindNode(context.Span).FirstAncestorOrSelf<InvocationExpressionSyntax>();
        if (root is null || call is null)
            return;

        foreach (var diagnostic in context.Diagnostics)
        {
            var name = s_missingCalls[diagnostic.Id];
            var title = $"Add {name}()";
            context.RegisterCodeFix(
                CodeAction.Create(title, _ => Task.FromResult(Append(context.Document, root, call, name)), equivalenceKey: title),
                diagnostic);
        }
    }

    private static Document Append(Document document, SyntaxNode root, InvocationExpressionSyntax call, string name)
    {
        var appended = SyntaxFactory.InvocationExpression(
            SyntaxFactory.MemberAccessExpression(
                SyntaxKind.SimpleMemberAccessExpression, call.WithoutTrailingTrivia(), SyntaxFactory.IdentifierName(name)));
        return document.WithSyntaxRoot(root.ReplaceNode(call, appended.WithTrailingTrivia(call.GetTrailingTrivia())));
    }
}
