using System.Collections.Concurrent;
using System.Collections.Immutable;
using McpServer.Analyzers.Flow;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace McpServer.Analyzers;

/// <summary>
/// Follows tool input, access tokens and exceptions across method calls: MCPS1101, MCPS2001 to MCPS2005,
/// MCPS3001 and MCPS3002.
/// </summary>
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class InputFlowAnalyzer : DiagnosticAnalyzer
{
    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = ImmutableArray.Create(
        Rules.TokenPassthrough,
        Rules.CommandInjection,
        Rules.SqlInjection,
        Rules.PathTraversal,
        Rules.RequestForgery,
        Rules.ExceptionDetail,
        Rules.ReadOnlyToolWrites,
        Rules.NonDestructiveToolDeletes);

    public override void Initialize(AnalysisContext context)
    {
        context.EnableConcurrentExecution();
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.RegisterCompilationStartAction(start =>
        {
            if (McpSymbols.Find(start.Compilation) is not { } symbols)
                return;

            var servesHttp = false;
            var servesStdio = false;
            start.RegisterOperationAction(
                operation =>
                {
                    var name = ((IInvocationOperation)operation.Operation).TargetMethod.Name;
                    if (name == "WithHttpTransport")
                        Volatile.Write(ref servesHttp, true);
                    else if (name == "WithStdioServerTransport")
                        Volatile.Write(ref servesStdio, true);
                },
                OperationKind.Invocation);

            var summaries = new ConcurrentBag<MethodSummary>();
            start.RegisterOperationBlockAction(block =>
            {
                if (block.OwningSymbol is not IMethodSymbol method)
                    return;
                foreach (var body in block.OperationBlocks.Where(b => b.Kind is OperationKind.Block or OperationKind.MethodBody))
                {
                    summaries.Add(FlowWalker.Summarize(
                        method, block.GetControlFlowGraph(body), symbols, block.CancellationToken));
                }
            });
            start.RegisterCompilationEndAction(end => new Solver(symbols, summaries).Report(end, localOnly: servesStdio && !servesHttp));
        });
    }
}
