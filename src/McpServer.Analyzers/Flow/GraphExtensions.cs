using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.FlowAnalysis;

namespace McpServer.Analyzers.Flow;

internal static class GraphExtensions
{
    public static IEnumerable<ILocalSymbol> AllLocals(this ControlFlowGraph graph)
    {
        var pending = new Stack<ControlFlowRegion>([graph.Root]);
        while (pending.Count > 0)
        {
            var region = pending.Pop();
            foreach (var local in region.Locals)
                yield return local;
            foreach (var nested in region.NestedRegions)
                pending.Push(nested);
        }
    }
}
