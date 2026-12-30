using System.Collections.Immutable;

namespace McpServer.Analyzers.Flow;

/// <summary>What a value could be used for if a caller controls it. Each use has its own safe forms.</summary>
internal enum FlowKind
{
    /// <summary>The caller controls some of the characters: commands, scripts and SQL.</summary>
    Text,

    /// <summary>The caller controls part of a file path.</summary>
    Path,

    /// <summary>The caller controls the start of a URL, and with it the host.</summary>
    Url,

    /// <summary>The value holds the access token sent with the request.</summary>
    Token,

    /// <summary>The value holds a stack trace.</summary>
    Detail,
}

/// <summary>
/// Where a value came from, tracked separately for each <see cref="FlowKind"/>. The bits are local to one method:
/// see <see cref="Origins"/>.
/// </summary>
internal readonly struct Taint : IEquatable<Taint>
{
    public static readonly ImmutableArray<FlowKind> Kinds =
        ImmutableArray.Create(FlowKind.Text, FlowKind.Path, FlowKind.Url, FlowKind.Token, FlowKind.Detail);

    private readonly ulong _text;
    private readonly ulong _path;
    private readonly ulong _url;
    private readonly ulong _token;
    private readonly ulong _detail;

    private Taint(ulong text, ulong path, ulong url, ulong token, ulong detail, bool isFullPath)
    {
        _text = text;
        _path = path;
        _url = url;
        _token = token;
        _detail = detail;
        IsFullPath = isFullPath;
    }

    /// <summary>Set once Path.GetFullPath has removed any ".." segments, which makes a prefix check meaningful.</summary>
    public bool IsFullPath { get; }

    public bool IsEmpty => (_text | _path | _url | _token | _detail) == 0;

    public ulong this[FlowKind kind] => kind switch
    {
        FlowKind.Text => _text,
        FlowKind.Path => _path,
        FlowKind.Url => _url,
        FlowKind.Token => _token,
        _ => _detail,
    };

    public static Taint From(ulong origin) => new(origin, origin, origin, origin, origin, isFullPath: false);

    public static Taint CallerInput { get; } = new(Origins.Source, Origins.Source, Origins.Source, 0, 0, isFullPath: false);

    public static Taint AccessToken { get; } = new(0, 0, 0, Origins.Source, 0, isFullPath: false);

    public static Taint StackTrace { get; } = new(0, 0, 0, 0, Origins.Source, isFullPath: false);

    public static Taint operator |(Taint a, Taint b)
    {
        if (a.IsEmpty)
            return b;
        if (b.IsEmpty)
            return a;
        return new(a._text | b._text, a._path | b._path, a._url | b._url, a._token | b._token, a._detail | b._detail,
            a.IsFullPath && b.IsFullPath);
    }

    public static Taint Combine(Func<FlowKind, ulong> origins) => new(
        origins(FlowKind.Text), origins(FlowKind.Path), origins(FlowKind.Url), origins(FlowKind.Token), origins(FlowKind.Detail),
        isFullPath: false);

    public Taint Without(FlowKind kind) => new(
        kind == FlowKind.Text ? 0 : _text,
        kind == FlowKind.Path ? 0 : _path,
        kind == FlowKind.Url ? 0 : _url,
        kind == FlowKind.Token ? 0 : _token,
        kind == FlowKind.Detail ? 0 : _detail,
        IsFullPath);

    /// <summary>Drops one origin from the kinds an input check covers. A check on a value doesn't stop it being a token.</summary>
    public Taint WithoutInput(ulong origin) =>
        new(_text & ~origin, _path & ~origin, _url & ~origin, _token, _detail, IsFullPath);

    public Taint WithoutInput() => new(0, 0, 0, _token, _detail, IsFullPath);

    public Taint WithUrl(ulong url) => new(_text, _path, url, _token, _detail, IsFullPath);

    public Taint AsFullPath() => new(_text, _path, _url, _token, _detail, isFullPath: true);

    /// <summary>The single origin of this value, or 0 when there are several.</summary>
    public ulong SingleOrigin
    {
        get
        {
            var all = _text | _path | _url;
            return all != 0 && (all & (all - 1)) == 0 ? all : 0;
        }
    }

    public bool Equals(Taint other) =>
        _text == other._text && _path == other._path && _url == other._url && _token == other._token
        && _detail == other._detail && IsFullPath == other.IsFullPath;

    public override bool Equals(object? obj) => obj is Taint other && Equals(other);

    public override int GetHashCode() => unchecked((int)((_text * 31) ^ (_path * 17) ^ _url ^ (_token << 3) ^ (_detail << 5)));
}

/// <summary>
/// Bit layout of a method's origins: parameters, then the results of calls to other methods in the project,
/// then a bit for values that are untrusted wherever they appear.
/// </summary>
internal static class Origins
{
    public const ulong Source = 1UL << 63;

    public const int FirstCallBit = 24;
    public const int LastCallBit = 62;

    // Methods past either limit share the last bit of the range, which can only add origins and never lose one.
    public static int ParameterBit(int ordinal) => Math.Min(ordinal, FirstCallBit - 1);

    public static int CallBit(int index) => Math.Min(FirstCallBit + index, LastCallBit);

    public static ulong Mask(int bit) => 1UL << bit;
}
