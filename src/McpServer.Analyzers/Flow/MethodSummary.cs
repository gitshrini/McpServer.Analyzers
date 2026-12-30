using System.Collections.Immutable;
using Microsoft.CodeAnalysis;

namespace McpServer.Analyzers.Flow;

/// <summary>Everything the solver needs to know about one method body, so that bodies are only walked once.</summary>
internal sealed class MethodSummary(IMethodSymbol method)
{
    public IMethodSymbol Method { get; } = method;

    public List<Sink> Sinks { get; } = [];

    public List<Call> Calls { get; } = [];

    public List<DataChange> Changes { get; } = [];

    public Taint Returns { get; set; }
}

/// <summary>A place where a caller-controlled value would do harm.</summary>
internal readonly record struct Sink(DiagnosticDescriptor Rule, FlowKind Kind, ulong Origins, Location Location, string Name);

/// <summary>A call to another method in the project. The result is tracked under <see cref="ResultBit"/>.</summary>
internal readonly record struct Call(IMethodSymbol Target, ImmutableArray<Taint> Arguments, int ResultBit);

/// <summary>A call that changes data. <see cref="Target"/> is set for files: it says who chose the path.</summary>
internal readonly record struct DataChange(string Name, bool Deletes, Location Location, Taint? Target);
