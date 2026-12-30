using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.FlowAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace McpServer.Analyzers.Flow;

/// <summary>Recognizes database commands that only change a session option, such as "SET SHOWPLAN_XML ON".</summary>
internal static class SessionCommand
{
    private static readonly Regex s_statement = new(
        @"^(SET\s+(?!IDENTITY_INSERT\b)[A-Z_]+(\s+[A-Z_]+)*\s+(ON|OFF)|BEGIN\s+TRAN(SACTION)?|ROLLBACK(\s+TRAN(SACTION)?)?)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>True when every text the command can hold is a constant that changes no data.</summary>
    public static bool Runs(IInvocationOperation call, ControlFlowGraph graph)
    {
        if (call.Instance is not ILocalReferenceOperation { Local: var command })
            return false;

        while (graph.Parent is { } parent)
            graph = parent;

        var found = false;
        foreach (var operation in graph.OriginalOperation.DescendantsAndSelf())
        {
            // Anything else that gets hold of the command could change its text.
            if (operation is IArgumentOperation { Value: var passed } && Refers(passed, command))
                return false;

            var text = operation switch
            {
                IVariableDeclaratorOperation declarator when Same(declarator.Symbol, command) => CreatedWith(declarator.GetVariableInitializer()?.Value),
                ISimpleAssignmentOperation assignment when Refers(assignment.Target, command) => CreatedWith(assignment.Value),
                IAssignmentOperation { Target: IPropertyReferenceOperation { Property.Name: "CommandText" } target } assignment
                    when Refers(target.Instance, command) => assignment is ISimpleAssignmentOperation ? assignment.Value : assignment,
                _ => null,
            };

            if (text is null)
                continue;
            if (text.ConstantValue is not { HasValue: true, Value: string sql } || !IsSessionOnly(sql))
                return false;
            found = true;
        }

        return found;
    }

    private static bool IsSessionOnly(string sql)
    {
        var statements = sql.Split(';').Select(s => s.Trim()).Where(s => s.Length > 0).ToList();
        return statements.Count > 0 && statements.All(s => s_statement.IsMatch(s));
    }

    /// <summary>The SQL given to a constructor or factory method. Null when there is none, as in connection.CreateCommand().</summary>
    private static IOperation? CreatedWith(IOperation? value)
    {
        while (value is IConversionOperation conversion)
            value = conversion.Operand;

        // An initializer can set the text too. Treat it as unknown.
        if (value is IObjectCreationOperation { Initializer: { } initializer }
            && initializer.Descendants().OfType<IPropertyReferenceOperation>().Any(p => p.Property.Name == "CommandText"))
        {
            return value;
        }

        var arguments = value switch
        {
            IObjectCreationOperation creation => creation.Arguments,
            IInvocationOperation factory => factory.Arguments,
            _ => default,
        };

        // Not created here, so its text is unknown.
        if (arguments.IsDefault)
            return value;
        return arguments.FirstOrDefault(a => a.Parameter?.Type.SpecialType == SpecialType.System_String)?.Value;
    }

    private static bool Refers(IOperation? operation, ILocalSymbol local)
    {
        while (operation is IConversionOperation conversion)
            operation = conversion.Operand;
        return operation is ILocalReferenceOperation reference && Same(reference.Local, local);
    }

    private static bool Same(ILocalSymbol left, ILocalSymbol right) => SymbolEqualityComparer.Default.Equals(left, right);
}
