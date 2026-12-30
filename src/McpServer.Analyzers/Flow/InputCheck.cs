using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;

namespace McpServer.Analyzers.Flow;

/// <summary>
/// Recognizes conditions that prove a value is safe on one branch. Only checks that hold up are accepted:
/// a deny-list, an unanchored regex or a prefix test on an unresolved path proves nothing.
/// </summary>
internal sealed class InputCheck(FlowWalker walker)
{
    private static readonly string[] s_guardPrefixes = ["Validate", "Ensure", "Check", "Assert", "Guard", "Verify", "Require", "ThrowIf"];
    private static readonly string[] s_approvals =
        ["Allowed", "Valid", "Safe", "Permitted", "Trusted", "Within", "Inside", "Under", "Approved", "Known", "Supported", "Allowlist", "Whitelist"];
    private static readonly string[] s_rejections = ["Not", "Invalid", "Unsafe", "Disallowed", "Untrusted", "Unknown", "Unsupported"];

    public State Apply(State state, IOperation? condition, bool outcome)
    {
        switch (condition)
        {
            case IUnaryOperation { OperatorKind: UnaryOperatorKind.Not } not:
                return Apply(state, not.Operand, !outcome);
            case IConversionOperation conversion:
                return Apply(state, conversion.Operand, outcome);
            case ILocalReferenceOperation { Local: var flag } when walker.FlagCondition(flag) is { } origin:
                return Apply(state, origin, outcome);
            case IBinaryOperation { OperatorKind: BinaryOperatorKind.Equals, RightOperand.ConstantValue: { HasValue: true, Value: bool expected } } test:
                return Apply(state, test.LeftOperand, outcome == expected);
            case IBinaryOperation { OperatorKind: BinaryOperatorKind.Equals } equal when outcome:
                return Compare(state, equal.LeftOperand, equal.RightOperand);
            case IBinaryOperation { OperatorKind: BinaryOperatorKind.NotEquals } different when !outcome:
                return Compare(state, different.LeftOperand, different.RightOperand);
            case IIsPatternOperation pattern:
                return MatchPattern(state, pattern.Value, pattern.Pattern, outcome);
            case IInvocationOperation call when outcome:
                return Call(state, call);
            default:
                return state;
        }
    }

    /// <summary>True for void-style guards such as EnsureAllowed(path), which throw instead of returning a result.</summary>
    public static bool IsGuard(IMethodSymbol method) =>
        method.DeclaringSyntaxReferences.Length > 0
        && (method.ReturnsVoid || method.ReturnType is INamedTypeSymbol { Name: "Task" or "ValueTask", IsGenericType: false })
        && s_guardPrefixes.Any(p => method.Name.StartsWith(p, StringComparison.Ordinal));

    public State Trust(State state, IOperation? value)
    {
        value = Strip(value);
        return value switch
        {
            // Checking the host says nothing about the rest of the URL.
            IPropertyReferenceOperation { Property: { ContainingType.Name: "Uri", Name: "Host" or "IdnHost" or "DnsSafeHost" or "Authority" } } property
                when walker.KeyOf(Strip(property.Instance)) is { } uri => state.Set(uri, state[uri].Without(FlowKind.Url)),
            IPropertyReferenceOperation => state,
            _ => walker.KeyOf(value) is { } key ? state.Trust(key) : state,
        };
    }

    private State Compare(State state, IOperation left, IOperation right)
    {
        if (walker.Evaluate(right, state).IsEmpty)
            return Trust(state, left);
        return walker.Evaluate(left, state).IsEmpty ? Trust(state, right) : state;
    }

    private State MatchPattern(State state, IOperation value, IPatternOperation pattern, bool outcome) => pattern switch
    {
        INegatedPatternOperation not => MatchPattern(state, value, not.Pattern, !outcome),
        _ when outcome && IsConstant(pattern) => Trust(state, value),
        _ => state,
    };

    private static bool IsConstant(IPatternOperation pattern) => pattern switch
    {
        IConstantPatternOperation => true,
        IBinaryPatternOperation { OperatorKind: BinaryOperatorKind.Or } or => IsConstant(or.LeftPattern) && IsConstant(or.RightPattern),
        _ => false,
    };

    private State Call(State state, IInvocationOperation call)
    {
        var method = call.TargetMethod;
        var arguments = call.Arguments;
        var isExtension = call.Instance is null && method.IsExtensionMethod && arguments.Length > 0;
        var receiver = Unconvert(call.Instance ?? (isExtension ? arguments[0].Value : null));
        var value = arguments.Skip(isExtension ? 1 : 0).FirstOrDefault()?.Value;

        switch (method.Name)
        {
            case "Contains" or "ContainsKey" or "TryGetValue"
                when receiver is not null && receiver.Type?.SpecialType != SpecialType.System_String
                    && walker.Evaluate(receiver, state).IsEmpty:
                return Trust(state, value);

            case "Any" when receiver is not null && walker.Evaluate(receiver, state).IsEmpty && value is not null:
                return Any(state, value);

            case "Equals" when method.ContainingType.SpecialType is SpecialType.System_String or SpecialType.System_Object:
                return receiver is null
                    ? Compare(state, arguments[0].Value, arguments[1].Value)
                    : Compare(state, receiver, arguments[0].Value);

            case "StartsWith" when receiver?.Type?.SpecialType == SpecialType.System_String && value is not null:
                return Prefix(state, receiver, value);

            case "IsMatch" when method.ContainingType.Name == "Regex":
                return Match(state, call);
        }

        return IsApproval(method)
            ? arguments.Aggregate(state, (current, argument) => Trust(current, argument.Value))
            : state;
    }

    private State Prefix(State state, IOperation tested, IOperation prefix)
    {
        if (walker.KeyOf(Strip(tested)) is not { } key || !walker.Evaluate(prefix, state).IsEmpty)
            return state;
        if (state[key].IsFullPath)
            return state.Set(key, state[key].Without(FlowKind.Path));

        // "https://api.example.com" also matches https://api.example.com.evil.test, so the host has to be closed.
        return prefix.ConstantValue is { HasValue: true, Value: string text } && UrlText.FixesHost(text)
            ? state.Set(key, state[key].Without(FlowKind.Url))
            : state;
    }

    private State Match(State state, IInvocationOperation call)
    {
        var input = call.Arguments.FirstOrDefault(a => a.Parameter?.Name == "input")?.Value;
        var pattern = call.Arguments.FirstOrDefault(a => a.Parameter?.Name == "pattern")?.Value.ConstantValue;
        return pattern is { HasValue: true, Value: string text } && !IsAnchored(text) ? state : Trust(state, input);
    }

    private static bool IsAnchored(string pattern) =>
        (pattern.StartsWith("^", StringComparison.Ordinal) || pattern.StartsWith("\\A", StringComparison.Ordinal))
        && (pattern.EndsWith("$", StringComparison.Ordinal) || pattern.EndsWith("\\z", StringComparison.OrdinalIgnoreCase));

    /// <summary>Handles roots.Any(root => path.StartsWith(root)) and hosts.Any(host => host == value).</summary>
    private State Any(State state, IOperation predicate)
    {
        if (predicate.Syntax is not LambdaExpressionSyntax { ExpressionBody: { } body })
            return state;

        foreach (var pair in walker.KeysIn(state))
        {
            var isMentioned = body.DescendantNodesAndSelf().OfType<IdentifierNameSyntax>().Any(n => n.Identifier.ValueText == pair.Name);
            if (!isMentioned || body.DescendantNodesAndSelf().Any(n => n.IsKind(SyntaxKind.LogicalNotExpression) || n.IsKind(SyntaxKind.NotEqualsExpression)))
                continue;

            var text = body.ToString();
            if (body.IsKind(SyntaxKind.EqualsExpression) || text.Contains("Equals("))
                state = text.Contains($"{pair.Name}.Host") ? state.Set(pair, state[pair].Without(FlowKind.Url)) : state.Trust(pair);
            else if (text.Contains($"{pair.Name}.StartsWith(") && state[pair].IsFullPath)
                state = state.Set(pair, state[pair].Without(FlowKind.Path));
        }

        return state;
    }

    private static bool IsApproval(IMethodSymbol method) =>
        method.DeclaringSyntaxReferences.Length > 0
        && method.ReturnType is { SpecialType: SpecialType.System_Boolean } or INamedTypeSymbol { IsGenericType: true, Name: "Task" or "ValueTask" }
        && s_approvals.Any(w => method.Name.IndexOf(w, StringComparison.OrdinalIgnoreCase) >= 0)
        && !s_rejections.Any(w => method.Name.IndexOf(w, StringComparison.Ordinal) >= 0);

    /// <summary>Looks through changes that keep a comparison meaningful, such as Trim or ToLowerInvariant.</summary>
    private static IOperation? Strip(IOperation? value)
    {
        while (true)
        {
            value = Unconvert(value);
            if (value is IInvocationOperation
                {
                    Instance: { } instance,
                    TargetMethod: { ContainingType.SpecialType: SpecialType.System_String, Name: "Trim" or "ToLower" or "ToLowerInvariant" or "ToUpper" or "ToUpperInvariant" or "ToString" },
                })
            {
                value = instance;
                continue;
            }

            return value;
        }
    }

    private static IOperation? Unconvert(IOperation? value)
    {
        while (value is IConversionOperation conversion)
            value = conversion.Operand;
        return value;
    }
}
