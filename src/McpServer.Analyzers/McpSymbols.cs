using System.Collections.Immutable;
using Microsoft.CodeAnalysis;

namespace McpServer.Analyzers;

/// <summary>The SDK types the rules look for, resolved once per compilation.</summary>
internal sealed class McpSymbols
{
    private readonly ImmutableArray<INamedTypeSymbol> _entryPointAttributes;
    private readonly INamedTypeSymbol? _authorizeData;
    private readonly INamedTypeSymbol? _allowAnonymous;

    private McpSymbols(Compilation compilation, INamedTypeSymbol toolAttribute)
    {
        ToolAttribute = toolAttribute;
        _entryPointAttributes = ImmutableArray.CreateRange(
            new[]
            {
                toolAttribute,
                compilation.GetTypeByMetadataName("ModelContextProtocol.Server.McpServerPromptAttribute"),
                compilation.GetTypeByMetadataName("ModelContextProtocol.Server.McpServerResourceAttribute"),
            }.OfType<INamedTypeSymbol>());
        _authorizeData = compilation.GetTypeByMetadataName("Microsoft.AspNetCore.Authorization.IAuthorizeData");
        _allowAnonymous = compilation.GetTypeByMetadataName("Microsoft.AspNetCore.Authorization.IAllowAnonymous");
        Exception = compilation.GetTypeByMetadataName("System.Exception");
        DbCommand = compilation.GetTypeByMetadataName("System.Data.IDbCommand");
        DbContext = compilation.GetTypeByMetadataName("Microsoft.EntityFrameworkCore.DbContext");
    }

    public INamedTypeSymbol ToolAttribute { get; }

    public INamedTypeSymbol? Exception { get; }

    public INamedTypeSymbol? DbCommand { get; }

    public INamedTypeSymbol? DbContext { get; }

    public static McpSymbols? Find(Compilation compilation) =>
        compilation.GetTypeByMetadataName("ModelContextProtocol.Server.McpServerToolAttribute") is { } attribute
            ? new McpSymbols(compilation, attribute)
            : null;

    public bool IsEntryPoint(IMethodSymbol method)
    {
        foreach (var attribute in method.GetAttributes())
        {
            foreach (var known in _entryPointAttributes)
            {
                if (SymbolEqualityComparer.Default.Equals(attribute.AttributeClass, known))
                    return true;
            }
        }

        return false;
    }

    public AttributeData? GetToolAttribute(IMethodSymbol method) =>
        method.GetAttributes().FirstOrDefault(a => SymbolEqualityComparer.Default.Equals(a.AttributeClass, ToolAttribute));

    /// <summary>Authorization attributes on the method, its type and base types, unless [AllowAnonymous] switches them off.</summary>
    public IEnumerable<AttributeData> GetAuthorization(IMethodSymbol method)
    {
        var found = new List<AttributeData>();
        foreach (var attribute in method.GetAttributes().Concat(TypeAttributes(method.ContainingType)))
        {
            if (Implements(attribute.AttributeClass, _allowAnonymous))
                return [];
            if (Implements(attribute.AttributeClass, _authorizeData))
                found.Add(attribute);
        }

        return found;
    }

    public static bool Implements(ITypeSymbol? type, INamedTypeSymbol? target)
    {
        if (type is null || target is null)
            return false;
        if (target.TypeKind == TypeKind.Interface)
        {
            return SymbolEqualityComparer.Default.Equals(type, target)
                || type.AllInterfaces.Contains(target, SymbolEqualityComparer.Default);
        }

        for (var current = type; current is not null; current = current.BaseType)
        {
            if (SymbolEqualityComparer.Default.Equals(current, target))
                return true;
        }

        return false;
    }

    private static IEnumerable<AttributeData> TypeAttributes(INamedTypeSymbol? type)
    {
        for (; type is not null; type = type.BaseType)
        {
            foreach (var attribute in type.GetAttributes())
                yield return attribute;
        }
    }
}
