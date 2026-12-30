using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace McpServer.Analyzers;

/// <summary>Decides whether a MapMcp call says anything about who may call it.</summary>
internal static class EndpointProtection
{
    /// <summary>
    /// True when the endpoint requires authorization, opts out with AllowAnonymous, or hands its
    /// convention builder to code we can't follow.
    /// </summary>
    public static bool IsDecided(IInvocationOperation mapMcp) =>
        ResultIsDecided(mapMcp) || GroupIsDecided(Receiver(mapMcp));

    private static bool ResultIsDecided(IOperation mapped)
    {
        var current = mapped;
        while (true)
        {
            var parent = current.Parent;
            while (parent is IConversionOperation or IArgumentOperation or IParenthesizedOperation)
                parent = parent.Parent;

            switch (parent)
            {
                case IInvocationOperation next when ReferenceEquals(Unwrap(Receiver(next)), current):
                    if (IsDecision(next))
                        return true;
                    current = next;
                    continue;
                case IExpressionStatementOperation:
                    return false;
                case IVariableInitializerOperation { Parent: IVariableDeclaratorOperation declarator }:
                    return IsDecidedLater(declarator.Symbol, declarator) || IsHandedOver(declarator.Symbol, declarator);
                default:
                    return true;
            }
        }
    }

    private static bool GroupIsDecided(IOperation? receiver)
    {
        while (true)
        {
            switch (Unwrap(receiver))
            {
                case IInvocationOperation call:
                    if (IsDecision(call))
                        return true;
                    receiver = Receiver(call);
                    continue;
                case ILocalReferenceOperation local:
                    if (IsDecidedLater(local.Local, local))
                        return true;
                    receiver = Initializer(local.Local, local);
                    continue;
                case IParameterReferenceOperation { Parameter.Type.Name: "RouteGroupBuilder" }:
                    return true;
                default:
                    return false;
            }
        }
    }

    private static bool IsDecision(IInvocationOperation call) =>
        call.TargetMethod.Name is "RequireAuthorization" or "AllowAnonymous" or "AddEndpointFilter";

    private static bool IsDecidedLater(ILocalSymbol local, IOperation from) =>
        Root(from).Descendants().OfType<IInvocationOperation>().Any(call => IsDecision(call) && Refers(ChainStart(call), local));

    private static bool IsHandedOver(ILocalSymbol local, IOperation from) =>
        Root(from).Descendants().OfType<ILocalReferenceOperation>().Any(reference =>
            Refers(reference, local)
            && reference.Parent is IArgumentOperation { Parent: IInvocationOperation call }
            && call.TargetMethod.DeclaringSyntaxReferences.Length > 0);

    private static IOperation? Initializer(ILocalSymbol local, IOperation from) =>
        Root(from).Descendants().OfType<IVariableDeclaratorOperation>()
            .FirstOrDefault(d => SymbolEqualityComparer.Default.Equals(d.Symbol, local))?.Initializer?.Value;

    private static IOperation? ChainStart(IInvocationOperation call)
    {
        IOperation? current = call;
        while (Unwrap(current) is IInvocationOperation invocation)
            current = Receiver(invocation);
        return Unwrap(current);
    }

    private static bool Refers(IOperation? operation, ILocalSymbol local) =>
        operation is ILocalReferenceOperation reference && SymbolEqualityComparer.Default.Equals(reference.Local, local);

    private static IOperation? Receiver(IInvocationOperation call) =>
        call.Instance ?? (call.TargetMethod.IsExtensionMethod && call.Arguments.Length > 0 ? call.Arguments[0].Value : null);

    private static IOperation? Unwrap(IOperation? operation)
    {
        while (operation is IConversionOperation conversion)
            operation = conversion.Operand;
        return operation;
    }

    private static IOperation Root(IOperation operation)
    {
        while (operation.Parent is { } parent)
            operation = parent;
        return operation;
    }
}
