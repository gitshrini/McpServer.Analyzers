using Microsoft.CodeAnalysis;

namespace McpServer.Analyzers.Flow;

/// <summary>Decides which types can carry attacker-chosen text. A Guid or an int can't hold "../" or "; rm".</summary>
internal static class Carriers
{
    public static bool CanCarry(ITypeSymbol? type)
    {
        switch (type)
        {
            case null:
                return false;
            case IArrayTypeSymbol array:
                return CanCarry(array.ElementType);
            case { TypeKind: TypeKind.Enum }:
                return false;
            case INamedTypeSymbol { IsGenericType: true, Name: "Task" or "ValueTask" or "Nullable" } wrapper:
                return CanCarry(wrapper.TypeArguments[0]);
            case INamedTypeSymbol { IsGenericType: true } collection when IsCollection(collection):
                return collection.TypeArguments.Any(CanCarry);
        }

        return type.SpecialType switch
        {
            SpecialType.System_Object or SpecialType.System_String => true,
            SpecialType.None or SpecialType.System_Collections_IEnumerable => type is not
            {
                Name: "Guid" or "DateTimeOffset" or "DateOnly" or "TimeOnly" or "TimeSpan" or "Version" or "CancellationToken"
                    or "Task" or "ValueTask" or "Half" or "Int128" or "UInt128" or "BigInteger",
            },
            _ => false,
        };
    }

    /// <summary>True for tool parameters that are filled from the request, as opposed to injected services.</summary>
    public static bool IsCallerInput(IParameterSymbol parameter)
    {
        if (parameter.GetAttributes().Any(a => a.AttributeClass?.Name is "FromKeyedServicesAttribute" or "FromServicesAttribute"))
            return false;
        return IsInputType(parameter.Type, depth: 0);
    }

    private static bool IsInputType(ITypeSymbol type, int depth)
    {
        if (type.SpecialType is SpecialType.System_String or SpecialType.System_Object)
            return true;
        if (type is IArrayTypeSymbol array)
            return IsInputType(array.ElementType, depth);
        if (depth > 3 || type is not INamedTypeSymbol named || !CanCarry(type))
            return false;

        var typeNamespace = named.ContainingNamespace?.ToDisplayString() ?? "";
        if (typeNamespace == "System.Text.Json" || typeNamespace == "System.Text.Json.Nodes")
            return true;
        if (named.Name == "Uri" && typeNamespace == "System")
            return true;
        if (IsCollection(named))
            return named.TypeArguments.Any(t => IsInputType(t, depth + 1));

        // A request model has settable data properties. A service injected into the method doesn't.
        return named is { TypeKind: TypeKind.Class or TypeKind.Struct, IsAbstract: false }
            && named.Locations.Any(l => l.IsInSource)
            && named.GetMembers().OfType<IPropertySymbol>().Any(p =>
                p is { IsStatic: false, SetMethod.DeclaredAccessibility: Accessibility.Public }
                && IsInputType(p.Type, depth + 1));
    }

    private static bool IsCollection(INamedTypeSymbol type) =>
        type.ContainingNamespace?.ToDisplayString().StartsWith("System.Collections", StringComparison.Ordinal) == true;
}
