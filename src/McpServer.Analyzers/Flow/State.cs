using System.Collections.Immutable;
using Microsoft.CodeAnalysis;

namespace McpServer.Analyzers.Flow;

/// <summary>The taint of each variable at one point in a method. Keys are symbols or flow captures.</summary>
internal readonly struct State : IEquatable<State>
{
    private readonly ImmutableDictionary<object, Taint>? _values;

    private State(ImmutableDictionary<object, Taint> values) => _values = values;

    public static State Empty { get; } = new(ImmutableDictionary.Create<object, Taint>(KeyComparer.Instance));

    private ImmutableDictionary<object, Taint> Values => _values ?? Empty._values!;

    public Taint this[object key] => Values.TryGetValue(key, out var taint) ? taint : default;

    public State Set(object key, Taint taint) =>
        new(taint.IsEmpty ? Values.Remove(key) : Values.SetItem(key, taint));

    public State Join(State other)
    {
        var builder = Values.ToBuilder();
        foreach (var pair in other.Values)
            builder[pair.Key] = builder.TryGetValue(pair.Key, out var existing) ? existing | pair.Value : pair.Value;
        return new(builder.ToImmutable());
    }

    /// <summary>Marks one variable as checked. If it is an unmodified input, values already built from it are checked too.</summary>
    public State Trust(object key)
    {
        var origin = this[key].SingleOrigin;
        if (origin is 0 or Origins.Source)
            return Set(key, this[key].WithoutInput());

        var builder = Values.ToBuilder();
        foreach (var pair in Values)
        {
            var remaining = pair.Value.WithoutInput(origin);
            if (remaining.IsEmpty)
                builder.Remove(pair.Key);
            else
                builder[pair.Key] = remaining;
        }

        return new(builder.ToImmutable());
    }

    public bool Equals(State other)
    {
        if (ReferenceEquals(Values, other.Values))
            return true;
        if (Values.Count != other.Values.Count)
            return false;
        foreach (var pair in Values)
        {
            if (!other.Values.TryGetValue(pair.Key, out var taint) || !taint.Equals(pair.Value))
                return false;
        }

        return true;
    }

    public override bool Equals(object? obj) => obj is State other && Equals(other);

    public override int GetHashCode() => Values.Count;

    private sealed class KeyComparer : IEqualityComparer<object>
    {
        public static readonly KeyComparer Instance = new();

        public new bool Equals(object? x, object? y) =>
            x is ISymbol a && y is ISymbol b ? SymbolEqualityComparer.Default.Equals(a, b) : object.Equals(x, y);

        public int GetHashCode(object obj) =>
            obj is ISymbol symbol ? SymbolEqualityComparer.Default.GetHashCode(symbol) : obj.GetHashCode();
    }
}
