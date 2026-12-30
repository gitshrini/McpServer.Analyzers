using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace McpServer.Analyzers.Flow;

/// <summary>Joins the method summaries of a project and reports what is reachable from its tools.</summary>
internal sealed class Solver
{
    private readonly McpSymbols _symbols;
    private readonly Dictionary<IMethodSymbol, MethodSummary> _summaries;
    private readonly Dictionary<IMethodSymbol, List<MethodSummary>> _implementations = new(SymbolEqualityComparer.Default);
    private readonly Dictionary<MethodSummary, Taint> _returns = [];
    private readonly Dictionary<MethodSummary, ILookup<int, Call>> _callsByBit = [];

    public Solver(McpSymbols symbols, IEnumerable<MethodSummary> summaries)
    {
        _symbols = symbols;
        _summaries = new(SymbolEqualityComparer.Default);
        foreach (var summary in summaries)
        {
            _summaries[summary.Method.OriginalDefinition] = summary;
            _callsByBit[summary] = summary.Calls.ToLookup(c => c.ResultBit);
        }

        IndexImplementations();
        SolveReturns();
    }

    /// <param name="context">Where to report.</param>
    /// <param name="localOnly">True for a stdio server, which runs with the rights of the user who started it.</param>
    public void Report(CompilationAnalysisContext context, bool localOnly)
    {
        // Sorted so that the sink named in a message doesn't change from build to build.
        var summaries = _summaries.Values.OrderBy(s => s.Method.ToDisplayString(), StringComparer.Ordinal).ToList();
        foreach (var kind in Taint.Kinds)
        {
            var graph = new FlowGraph(this, kind);
            foreach (var tool in summaries.Where(s => _symbols.IsEntryPoint(s.Method)))
            {
                context.CancellationToken.ThrowIfCancellationRequested();
                foreach (var parameter in tool.Method.Parameters.Where(Carriers.IsCallerInput))
                    ReportInput(context, graph.SinksReachedFrom(tool, Origins.ParameterBit(parameter.Ordinal)), parameter, localOnly);
            }

            // Values that are untrusted wherever they appear: tool lambdas, access tokens and stack traces.
            var reported = new HashSet<Location>();
            foreach (var (method, sink) in graph.SinksReachedFromSources(summaries))
            {
                if (sink.Name == FlowWalker.ReturnSink && !_symbols.IsEntryPoint(method.Method))
                    continue;
                if (reported.Add(sink.Location))
                    context.ReportDiagnostic(Diagnostic.Create(sink.Rule, sink.Location, sink.Rule == Rules.ExceptionDetail ? method.Method.Name : "Tool input", sink.Name));
            }

            if (kind == FlowKind.Url)
            {
                foreach (var tool in summaries)
                    ReportContract(context, tool, graph);
            }
        }
    }

    /// <summary>
    /// Reports each rule once, on the tool's parameter. That is where a check or a suppression belongs, however many
    /// calls the value ends up in.
    /// </summary>
    private static void ReportInput(
        CompilationAnalysisContext context, IEnumerable<(MethodSummary Method, Sink Sink)> reached, IParameterSymbol parameter, bool localOnly)
    {
        foreach (var rule in reached.Select(r => r.Sink).GroupBy(s => s.Rule))
        {
            if (rule.Key.Category != Rules.Input || rule.Key == Rules.ExceptionDetail)
                continue;

            var sink = rule.First();
            var line = sink.Location.GetLineSpan();
            var place = $"{sink.Name} ({Path.GetFileName(line.Path)}:{line.StartLinePosition.Line + 1})";
            var severity = localOnly && rule.Key == Rules.PathTraversal ? DiagnosticSeverity.Info : rule.Key.DefaultSeverity;
            context.ReportDiagnostic(Diagnostic.Create(
                rule.Key, parameter.Locations[0], severity, [sink.Location], properties: null, parameter.Name, place));
        }
    }

    /// <summary>Replaces call results in a set of origins with the parameters and sources they return.</summary>
    private ulong Resolve(MethodSummary method, ulong origins, FlowKind kind)
    {
        // In a loop two calls can feed each other, so each call result is expanded once.
        var expanded = 0UL;
        var resolved = origins;
        for (var bit = NextCall(resolved & ~expanded); bit >= 0; bit = NextCall(resolved & ~expanded))
        {
            expanded |= Origins.Mask(bit);
            foreach (var call in _callsByBit[method][bit])
            {
                foreach (var target in Targets(call.Target))
                {
                    var returned = _returns[target][kind];
                    resolved |= returned & Origins.Source;
                    for (var i = 0; i < call.Arguments.Length; i++)
                    {
                        if ((returned & Origins.Mask(Origins.ParameterBit(i))) != 0)
                            resolved |= call.Arguments[i][kind];
                    }
                }
            }
        }

        return resolved & ~expanded;
    }

    private static int NextCall(ulong origins)
    {
        for (var bit = Origins.FirstCallBit; bit <= Origins.LastCallBit; bit++)
        {
            if ((origins & Origins.Mask(bit)) != 0)
                return bit;
        }

        return -1;
    }

    private void SolveReturns()
    {
        var callers = new Dictionary<MethodSummary, List<MethodSummary>>();
        foreach (var summary in _summaries.Values)
        {
            _returns[summary] = default;
            foreach (var target in summary.Calls.SelectMany(c => Targets(c.Target)))
            {
                if (!callers.TryGetValue(target, out var list))
                    callers.Add(target, list = []);
                list.Add(summary);
            }
        }

        var pending = new Queue<MethodSummary>(_summaries.Values);
        while (pending.Count > 0)
        {
            var summary = pending.Dequeue();
            var resolved = Taint.Combine(kind => Resolve(summary, summary.Returns[kind], kind));
            if (resolved.Equals(_returns[summary]))
                continue;
            _returns[summary] = resolved;
            if (callers.TryGetValue(summary, out var affected))
                affected.ForEach(pending.Enqueue);
        }
    }

    private void IndexImplementations()
    {
        foreach (var summary in _summaries.Values)
        {
            for (var overridden = summary.Method.OverriddenMethod; overridden is not null; overridden = overridden.OverriddenMethod)
                AddImplementation(overridden, summary);

            var type = summary.Method.ContainingType;
            foreach (var member in type.AllInterfaces.SelectMany(i => i.GetMembers(summary.Method.Name)).OfType<IMethodSymbol>())
            {
                if (SymbolEqualityComparer.Default.Equals(type.FindImplementationForInterfaceMember(member), summary.Method))
                    AddImplementation(member, summary);
            }
        }
    }

    private void AddImplementation(IMethodSymbol declared, MethodSummary summary)
    {
        if (!_implementations.TryGetValue(declared.OriginalDefinition, out var list))
            _implementations.Add(declared.OriginalDefinition, list = []);
        list.Add(summary);
    }

    private IEnumerable<MethodSummary> Targets(IMethodSymbol method)
    {
        if (_summaries.TryGetValue(method, out var body))
            yield return body;
        if (_implementations.TryGetValue(method, out var implementations))
        {
            foreach (var implementation in implementations)
                yield return implementation;
        }
    }

    private void ReportContract(CompilationAnalysisContext context, MethodSummary tool, FlowGraph graph)
    {
        if (_symbols.GetToolAttribute(tool.Method) is not { } attribute)
            return;

        var hints = attribute.NamedArguments.ToDictionary(a => a.Key, a => a.Value.Value);
        var isReadOnly = hints.TryGetValue("ReadOnly", out var readOnly) && readOnly is true;
        var isAdditive = hints.TryGetValue("Destructive", out var destructive) && destructive is false;
        if (!isReadOnly && !isAdditive)
            return;

        if (FindChange(tool, graph, deletesOnly: !isReadOnly) is { } change)
        {
            // A deleted file is often one the tool wrote itself, so that is only a suggestion.
            var rule = isReadOnly ? Rules.ReadOnlyToolWrites : Rules.NonDestructiveToolDeletes;
            var severity = change.Target is null ? rule.DefaultSeverity : DiagnosticSeverity.Info;
            context.ReportDiagnostic(Diagnostic.Create(
                rule, tool.Method.Locations[0], severity, [change.Location], properties: null, tool.Method.Name, change.Name));
        }
    }

    private DataChange? FindChange(MethodSummary tool, FlowGraph graph, bool deletesOnly)
    {
        var inputs = tool.Method.Parameters.Where(Carriers.IsCallerInput)
            .Aggregate(0UL, (mask, p) => mask | Origins.Mask(Origins.ParameterBit(p.Ordinal)));
        var visited = new Dictionary<MethodSummary, ulong> { [tool] = inputs };
        var pending = new Queue<MethodSummary>([tool]);
        while (pending.Count > 0)
        {
            var method = pending.Dequeue();
            var tainted = visited[method] | Origins.Source;
            foreach (var change in method.Changes)
            {
                // Tools clean up temporary files all the time, often named after their input. It matters when the caller
                // picks the location, and the start of the path is tracked the same way as the start of a URL.
                var isCallersChoice = change.Target is not { } target || (Resolve(method, target[FlowKind.Url], FlowKind.Url) & tainted) != 0;
                if (isCallersChoice && (change.Deletes || !deletesOnly))
                    return change;
            }

            // With several implementations we can't tell which one runs, so don't guess.
            foreach (var edges in graph.EdgesOf(method).GroupBy(e => e.Call).Where(g => g.Select(e => e.Target).Distinct().Count() == 1))
            {
                var target = edges.First().Target;
                var passed = edges.Where(e => (e.Origins & tainted) != 0).Aggregate(0UL, (mask, e) => mask | Origins.Mask(e.ParameterBit));
                var isKnown = visited.TryGetValue(target, out var known);
                if (isKnown && (known | passed) == known)
                    continue;
                visited[target] = known | passed;
                pending.Enqueue(target);
            }
        }

        return null;
    }

    /// <summary>An argument of one call: which origins it holds and which parameter receives it.</summary>
    private readonly record struct Edge(int Call, MethodSummary Target, int ParameterBit, ulong Origins);

    /// <summary>The project's calls for one kind of flow, with call results already resolved.</summary>
    private sealed class FlowGraph(Solver solver, FlowKind kind)
    {
        private readonly Dictionary<MethodSummary, List<Edge>> _edges = [];
        private readonly Dictionary<MethodSummary, List<Sink>> _sinks = [];

        public List<Edge> EdgesOf(MethodSummary method)
        {
            if (_edges.TryGetValue(method, out var edges))
                return edges;

            edges = [];
            for (var index = 0; index < method.Calls.Count; index++)
            {
                var call = method.Calls[index];
                foreach (var target in solver.Targets(call.Target))
                {
                    // A call without parameters still counts when looking for changes to data.
                    if (call.Arguments.IsEmpty)
                        edges.Add(new Edge(index, target, 0, 0));
                    for (var i = 0; i < call.Arguments.Length; i++)
                        edges.Add(new Edge(index, target, Origins.ParameterBit(i), solver.Resolve(method, call.Arguments[i][kind], kind)));
                }
            }

            _edges.Add(method, edges);
            return edges;
        }

        public IEnumerable<(MethodSummary Method, Sink Sink)> SinksReachedFrom(MethodSummary start, int parameterBit) =>
            Reach([(start, parameterBit)]);

        public IEnumerable<(MethodSummary Method, Sink Sink)> SinksReachedFromSources(List<MethodSummary> methods)
        {
            var direct = methods.SelectMany(m => SinksOf(m).Where(s => (s.Origins & Origins.Source) != 0).Select(s => (m, s))).ToList();
            var passed = methods.SelectMany(EdgesOf).Where(e => (e.Origins & Origins.Source) != 0).Select(e => (e.Target, e.ParameterBit));
            return direct.Concat(Reach(passed));
        }

        private IEnumerable<(MethodSummary Method, Sink Sink)> Reach(IEnumerable<(MethodSummary Method, int Bit)> starts)
        {
            var visited = new HashSet<(MethodSummary, int)>();
            var pending = new Queue<(MethodSummary Method, int Bit)>(starts.Where(visited.Add));
            while (pending.Count > 0)
            {
                var (method, bit) = pending.Dequeue();
                foreach (var sink in SinksOf(method))
                {
                    if ((sink.Origins & Origins.Mask(bit)) != 0)
                        yield return (method, sink);
                }

                foreach (var edge in EdgesOf(method))
                {
                    if ((edge.Origins & Origins.Mask(bit)) != 0 && visited.Add((edge.Target, edge.ParameterBit)))
                        pending.Enqueue((edge.Target, edge.ParameterBit));
                }
            }
        }

        private List<Sink> SinksOf(MethodSummary method)
        {
            if (!_sinks.TryGetValue(method, out var sinks))
            {
                sinks = [.. method.Sinks.Where(s => s.Kind == kind).Select(s => s with { Origins = solver.Resolve(method, s.Origins, kind) })];
                _sinks.Add(method, sinks);
            }

            return sinks;
        }
    }
}
