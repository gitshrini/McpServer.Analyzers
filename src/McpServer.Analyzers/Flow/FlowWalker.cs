using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.FlowAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace McpServer.Analyzers.Flow;

/// <summary>Follows values through the control flow graph of one method and records what the solver needs.</summary>
internal sealed class FlowWalker
{
    private readonly McpSymbols _symbols;
    private readonly MethodSummary _summary;
    private readonly CancellationToken _cancellation;
    private readonly InputCheck _checks;
    private readonly Dictionary<ILocalSymbol, IOperation?> _flags = new(SymbolEqualityComparer.Default);
    private readonly Dictionary<CaptureId, object> _captureTargets = [];
    private readonly Dictionary<SyntaxNode, int> _callBits = [];
    private readonly HashSet<IMethodSymbol> _activeLocalFunctions = new(SymbolEqualityComparer.Default);
    private ControlFlowGraph _graph;
    private bool _recording;

    private FlowWalker(IMethodSymbol method, ControlFlowGraph graph, McpSymbols symbols, CancellationToken cancellation)
    {
        _symbols = symbols;
        _summary = new MethodSummary(method);
        _graph = graph;
        _cancellation = cancellation;
        _checks = new InputCheck(this);
    }

    public static MethodSummary Summarize(
        IMethodSymbol method, ControlFlowGraph graph, McpSymbols symbols, CancellationToken cancellation)
    {
        var walker = new FlowWalker(method, graph, symbols, cancellation);
        var state = State.Empty;
        foreach (var parameter in method.Parameters)
        {
            if (Carriers.CanCarry(parameter.Type))
                state = state.Set(parameter, Taint.From(Origins.Mask(Origins.ParameterBit(parameter.Ordinal))));
        }

        walker._recording = true;
        walker.Walk(graph, state, isBody: true);
        return walker._summary;
    }

    public IOperation? FlagCondition(ILocalSymbol local) => _flags.TryGetValue(local, out var condition) ? condition : null;

    public object? KeyOf(IOperation? operation) => operation switch
    {
        ILocalReferenceOperation local => local.Local,
        IParameterReferenceOperation parameter => parameter.Parameter,
        IDeclarationExpressionOperation declaration => KeyOf(declaration.Expression),
        IConversionOperation conversion => KeyOf(conversion.Operand),
        IFlowCaptureReferenceOperation capture => _captureTargets.TryGetValue(capture.Id, out var target) ? target : capture.Id,
        _ => null,
    };

    public IEnumerable<ISymbol> KeysIn(State state)
    {
        var symbols = _summary.Method.Parameters.Concat<ISymbol>(_graph.AllLocals());
        return symbols.Where(s => !state[s].IsEmpty);
    }

    private Taint Walk(ControlFlowGraph graph, State initial, bool isBody)
    {
        var outer = _graph;
        var wasRecording = _recording;
        _graph = graph;
        _recording = false;

        CollectFlags(graph);
        var entry = new State?[graph.Blocks.Length];
        entry[0] = initial;
        var pending = new SortedSet<int> { 0 };
        while (pending.Count > 0)
        {
            _cancellation.ThrowIfCancellationRequested();
            var ordinal = pending.Min;
            pending.Remove(ordinal);
            Flow(graph.Blocks[ordinal], entry, pending, isBody: false, out _);
        }

        _recording = wasRecording;
        var returned = default(Taint);
        foreach (var block in graph.Blocks)
        {
            if (entry[block.Ordinal] is null)
                continue;
            Flow(block, entry, pending: null, isBody, out var value);
            returned |= value;
        }

        _graph = outer;
        return returned;
    }

    private void Flow(BasicBlock block, State?[] entry, SortedSet<int>? pending, bool isBody, out Taint returned)
    {
        var state = entry[block.Ordinal]!.Value;
        returned = default;

        // An exception can leave a try block after any statement, so its handlers see every state in it.
        if (pending is not null)
            FlowToHandlers(block, state, entry, pending);
        foreach (var operation in block.Operations)
        {
            state = Execute(operation, state, isBody);
            if (operation is IReturnOperation { Kind: OperationKind.YieldReturn, ReturnedValue: { } item })
                returned |= Return(item, state, isBody);
            if (pending is not null)
                FlowToHandlers(block, state, entry, pending);
        }

        if (block.BranchValue is { } value)
        {
            state = Execute(value, state, isBody);
            if (block.FallThroughSuccessor?.Semantics == ControlFlowBranchSemantics.Return)
                returned |= Return(value, state, isBody);
        }

        if (pending is null)
            return;

        if (block.ConditionKind != ControlFlowConditionKind.None)
        {
            var branchOutcome = block.ConditionKind == ControlFlowConditionKind.WhenTrue;
            Enter(block.ConditionalSuccessor, _checks.Apply(state, block.BranchValue, branchOutcome), entry, pending);
            Enter(block.FallThroughSuccessor, _checks.Apply(state, block.BranchValue, !branchOutcome), entry, pending);
        }
        else
        {
            Enter(block.FallThroughSuccessor, state, entry, pending);
        }
    }

    private void FlowToHandlers(BasicBlock block, State state, State?[] entry, SortedSet<int> pending)
    {
        // The regions around a lambda belong to the method that contains it, so stop at this graph's root.
        for (var region = block.EnclosingRegion; region != _graph.Root; region = region.EnclosingRegion!)
        {
            if (region.Kind != ControlFlowRegionKind.Try || region.EnclosingRegion is not { } container)
                continue;
            foreach (var handler in container.NestedRegions)
            {
                if (handler.Kind != ControlFlowRegionKind.Try)
                    Enter(handler.FirstBlockOrdinal, state, entry, pending);
            }
        }
    }

    private static void Enter(ControlFlowBranch? branch, State state, State?[] entry, SortedSet<int> pending)
    {
        if (branch?.Destination is { } destination)
            Enter(destination.Ordinal, state, entry, pending);
    }

    private static void Enter(int ordinal, State state, State?[] entry, SortedSet<int> pending)
    {
        var joined = entry[ordinal] is { } existing ? existing.Join(state) : state;
        if (entry[ordinal] is { } previous && previous.Equals(joined))
            return;
        entry[ordinal] = joined;
        pending.Add(ordinal);
    }

    private Taint Return(IOperation value, State state, bool isBody)
    {
        var taint = Evaluate(value, state);
        if (isBody && _recording)
        {
            _summary.Returns |= taint;
            if (taint[FlowKind.Detail] != 0)
                _summary.Sinks.Add(new Sink(Rules.ExceptionDetail, FlowKind.Detail, taint[FlowKind.Detail], value.Syntax.GetLocation(), ReturnSink));
        }

        return taint;
    }

    /// <summary>Marks return values. They only matter in tools, whose results go to the caller.</summary>
    public const string ReturnSink = "return";

    /// <summary>Applies a statement's assignments and calls to the state.</summary>
    private State Execute(IOperation operation, State state, bool isBody)
    {
        foreach (var child in operation.ChildOperations)
        {
            if (child is not IFlowAnonymousFunctionOperation)
                state = Execute(child, state, isBody);
        }

        switch (operation)
        {
            case IFlowCaptureOperation capture:
                var captured = Evaluate(capture.Value, state);
                if (KeyOf(capture.Value) is { } source)
                    _captureTargets[capture.Id] = source;
                return state.Set(capture.Id, captured);

            case ICompoundAssignmentOperation compound:
                return KeyOf(compound.Target) is { } appended
                    ? state.Set(appended, Append(Evaluate(compound.Target, state), Evaluate(compound.Value, state), textBefore: null))
                    : Assign(compound.Target, Evaluate(compound.Value, state), state, compound.Syntax);

            case IDeconstructionAssignmentOperation { Target: ITupleOperation target } deconstruction:
                var parts = Evaluate(deconstruction.Value, state);
                return target.Elements.Aggregate(state, (current, element) => Assign(element, parts, current, deconstruction.Syntax));

            case IAssignmentOperation assignment:
                return Assign(assignment.Target, Evaluate(assignment.Value, state), state, assignment.Syntax);

            case IInvocationOperation call:
                return Invoke(call, state);

            case IObjectCreationOperation creation:
                CheckArguments(creation.Constructor, creation.Arguments, state, creation.Syntax);
                return state;

            default:
                foreach (var child in operation.ChildOperations.OfType<IFlowAnonymousFunctionOperation>())
                    WalkLambda(operation, child, state);
                return state;
        }
    }

    /// <summary>Walks a lambda where it is created. Its parameters are untrusted if it becomes a tool, or if its input is.</summary>
    private void WalkLambda(IOperation parent, IFlowAnonymousFunctionOperation lambda, State state)
    {
        if (!_recording)
            return;

        var argument = parent;
        while (argument is not null and not IArgumentOperation)
            argument = argument.Parent;

        var inputs = default(Taint);
        if (argument?.Parent is IInvocationOperation call)
        {
            if (call.TargetMethod is { Name: "Create", ContainingType.Name: "McpServerTool" or "McpServerPrompt" or "McpServerResource" })
            {
                foreach (var parameter in lambda.Symbol.Parameters.Where(Carriers.IsCallerInput))
                    state = state.Set(parameter, Taint.CallerInput);
            }
            else if (call.TargetMethod.DeclaringSyntaxReferences.Length == 0)
            {
                inputs = call.Arguments.Where(a => !ReferenceEquals(a, argument)).Aggregate(
                    call.Instance is null ? default : Evaluate(call.Instance, state), (taint, a) => taint | Evaluate(a.Value, state));
            }
        }

        foreach (var parameter in lambda.Symbol.Parameters)
        {
            if (!inputs.IsEmpty && Carriers.CanCarry(parameter.Type))
                state = state.Set(parameter, inputs);
        }

        Walk(_graph.GetAnonymousFunctionControlFlowGraph(lambda, _cancellation), state, isBody: false);
    }

    private State Assign(IOperation target, Taint value, State state, SyntaxNode syntax)
    {
        if (KeyOf(target) is { } key)
            return state.Set(key, value);

        if (target is IPropertyReferenceOperation property)
        {
            if (KnownCalls.Sink(property.Property, _symbols) is { } sink)
                Record(sink.Rule, sink.Kind, value, syntax, $"{property.Property.ContainingType.Name}.{property.Property.Name}");
            return Taints(property.Instance, value, state);
        }

        return target is IArrayElementReferenceOperation element ? Taints(element.ArrayReference, value, state) : state;
    }

    /// <summary>Storing a value in an object makes the object carry it. Fields of the current instance aren't tracked.</summary>
    private State Taints(IOperation? container, Taint value, State state) =>
        !value.IsEmpty && KeyOf(container) is { } key ? state.Set(key, state[key] | value) : state;

    private State Invoke(IInvocationOperation call, State state)
    {
        var method = call.TargetMethod;
        CheckArguments(method, call.Arguments, state, call.Syntax);

        if (_recording && KnownCalls.ChangesData(method, _symbols, out var deletes) && !SessionCommand.Runs(call, _graph))
        {
            var isFile = method.ContainingType.ContainingNamespace.ToDisplayString() == "System.IO";
            _summary.Changes.Add(new DataChange(
                $"{method.ContainingType.Name}.{method.Name}", deletes, call.Syntax.GetLocation(),
                isFile ? Evaluate(call.Instance, state) | All(call.Arguments, state) : null));
        }

        if (method.Name is "Add" or "TryAddWithoutValidation" && method.ContainingType.Name is "HttpHeaders" or "HttpRequestHeaders"
            && call.Arguments.Length == 2 && IsText(call.Arguments[0].Value, "Authorization"))
        {
            Record(Rules.TokenPassthrough, FlowKind.Token, Evaluate(call.Arguments[1].Value, state), call.Syntax, method.Name);
        }

        if (method.MethodKind == MethodKind.LocalFunction)
        {
            WalkLocalFunction(call, state);
        }
        else if (IsInProject(method))
        {
            RecordCall(call, state);
            if (InputCheck.IsGuard(method))
                return call.Arguments.Aggregate(state, (current, argument) => _checks.Trust(current, argument.Value));
        }
        else if (KnownCalls.FileSystemInfoMember(method) && call.Instance is { } info)
        {
            Record(Rules.PathTraversal, FlowKind.Path, Evaluate(info, state), call.Syntax, $"{method.ContainingType.Name}.{method.Name}");
        }

        return SetOutputs(call, state);
    }

    private State SetOutputs(IInvocationOperation call, State state)
    {
        var method = call.TargetMethod;
        if (IsInProject(method))
            return state;

        // sb.Append(input) and list.Add(input) change the receiver.
        if (call.Instance is { } receiver
            && (receiver.Type?.Name == "StringBuilder" || method.Name is "Add" or "AddRange" or "Insert" or "Push" or "Enqueue")
            && (receiver.Type?.ContainingNamespace?.ToDisplayString().StartsWith("System.Collections", StringComparison.Ordinal) == true
                || receiver.Type?.Name == "StringBuilder"))
        {
            state = Taints(receiver, All(call.Arguments, state), state);
        }

        foreach (var output in call.Arguments.Where(a => a.Parameter?.RefKind == RefKind.Out))
        {
            var taint = default(Taint);
            if (Carriers.CanCarry(output.Parameter!.Type))
            {
                if (IsHeaders(call.Instance) && call.Arguments.Any(a => IsText(a.Value, "Authorization")))
                    taint = Taint.AccessToken;
                else if (method.Name is "TryCreate" or "TryParse" && method.ContainingType.Name is "Uri" or "AuthenticationHeaderValue")
                    taint = CreateUri(call.Arguments, state);
                else if (call.Instance is not null)
                    taint = Evaluate(call.Instance, state);
            }

            if (KeyOf(output.Value) is { } key)
                state = state.Set(key, taint);
        }

        return state;
    }

    private void WalkLocalFunction(IInvocationOperation call, State state)
    {
        var function = call.TargetMethod.OriginalDefinition;
        if (!_recording || !_activeLocalFunctions.Add(function))
            return;

        foreach (var argument in call.Arguments)
        {
            if (argument.Parameter is { } parameter)
                state = state.Set(parameter.OriginalDefinition, Evaluate(argument.Value, state));
        }

        for (var graph = _graph; graph is not null; graph = graph.Parent)
        {
            if (graph.LocalFunctions.Contains(function))
            {
                Walk(graph.GetLocalFunctionControlFlowGraph(function, _cancellation), state, isBody: false);
                break;
            }
        }

        _activeLocalFunctions.Remove(function);
    }

    private void RecordCall(IInvocationOperation call, State state)
    {
        if (!_recording)
            return;

        var method = (call.TargetMethod.ReducedFrom ?? call.TargetMethod).OriginalDefinition;
        var arguments = new Taint[method.Parameters.Length];
        foreach (var argument in call.Arguments)
        {
            if (argument.Parameter is { } parameter)
                arguments[parameter.Ordinal] = Evaluate(argument.Value, state);
        }

        _summary.Calls.Add(new Call(method, ImmutableArray.Create(arguments), CallBit(call.Syntax)));
    }

    private void CheckArguments(IMethodSymbol? method, ImmutableArray<IArgumentOperation> arguments, State state, SyntaxNode syntax)
    {
        if (method is null || !_recording || IsInProject(method))
            return;

        foreach (var argument in arguments)
        {
            if (argument.Parameter is { } parameter && KnownCalls.Sink(method, parameter, _symbols) is { } sink)
            {
                var name = method.MethodKind == MethodKind.Constructor
                    ? $"new {method.ContainingType.Name}"
                    : $"{method.ContainingType.Name}.{method.Name}";
                Record(sink.Rule, sink.Kind, Evaluate(argument.Value, state), syntax, name);
            }
        }
    }

    private void Record(DiagnosticDescriptor rule, FlowKind kind, Taint value, SyntaxNode syntax, string name)
    {
        if (_recording && value[kind] != 0)
            _summary.Sinks.Add(new Sink(rule, kind, value[kind], syntax.GetLocation(), name));
    }

    public Taint Evaluate(IOperation? operation, State state)
    {
        if (operation is null || operation.ConstantValue.HasValue)
            return default;

        switch (operation)
        {
            case ILocalReferenceOperation or IParameterReferenceOperation or IDeclarationExpressionOperation:
                return KeyOf(operation) is { } key ? state[key] : default;
            case IFlowCaptureReferenceOperation capture:
                return state[capture.Id];
            case IInvocationOperation call:
                return EvaluateCall(call, state);
            case IPropertyReferenceOperation property:
                return EvaluateProperty(property, state);
            case IFieldReferenceOperation field:
                return Evaluate(field.Instance, state);
            case IObjectCreationOperation creation:
                return EvaluateCreation(creation, state);
            case IInterpolatedStringOperation text:
                return Interpolate(text, state);
            case IBinaryOperation { OperatorKind: BinaryOperatorKind.Add } sum:
                return Append(Evaluate(sum.LeftOperand, state), Evaluate(sum.RightOperand, state), LeadingText(sum.LeftOperand));
            case IBinaryOperation or IUnaryOperation or IIsPatternOperation or IIsTypeOperation or IIsNullOperation
                or ITypeOfOperation or INameOfOperation or IInstanceReferenceOperation or IDelegateCreationOperation
                or IFlowAnonymousFunctionOperation:
                return default;
            case IAssignmentOperation assignment:
                return Evaluate(assignment.Value, state);
            default:
                return operation.Type is not null && !Carriers.CanCarry(operation.Type)
                    ? default
                    : operation.ChildOperations.Aggregate(default(Taint), (taint, child) => taint | Evaluate(child, state));
        }
    }

    private Taint EvaluateCall(IInvocationOperation call, State state)
    {
        var method = call.TargetMethod;
        if (!Carriers.CanCarry(method.ReturnType))
            return default;

        if (method.MethodKind == MethodKind.LocalFunction)
            return All(call.Arguments, state);
        if (IsInProject(method))
            return Taint.From(Origins.Mask(CallBit(call.Syntax)));

        var type = method.ContainingType;
        switch (type.Name, method.Name)
        {
            case ("Path", "GetFullPath"):
                return All(call.Arguments, state).AsFullPath();
            case ("Path", "Combine" or "Join") when call.Arguments.Length > 0 && Evaluate(call.Arguments[0].Value, state)[FlowKind.Url] == 0:
                return All(call.Arguments, state).WithUrl(0);
            case ("Path", "GetFileName" or "GetFileNameWithoutExtension" or "GetExtension"):
                return All(call.Arguments, state).Without(FlowKind.Path);
            case ("Uri", "EscapeDataString") or ("WebUtility" or "HttpUtility", "UrlEncode"):
                return All(call.Arguments, state).Without(FlowKind.Url);
            case ("Regex", "Replace") when call.Arguments.Any(a => a.Value.ConstantValue is { HasValue: true, Value: string p } && p.StartsWith("[^", StringComparison.Ordinal)):
                return default;
            case ("AuthenticationHttpContextExtensions" or "AuthenticationTokenExtensions", "GetTokenAsync" or "GetTokenValue")
                when call.Arguments.Any(a => IsText(a.Value, "access_token")):
                return Taint.AccessToken;
            case (_, "ToString") when McpSymbols.Implements(call.Instance?.Type, _symbols.Exception):
                return Taint.StackTrace;
            case ("String", "Format"):
                return Format(call, state);
            case ("String", "Replace") when call.Instance is not null:
                // Filling in a template: the template decides the host. Evaluate it once, since these calls are often chained.
                var template = Evaluate(call.Instance, state);
                var replacement = All(call.Arguments, state);
                return template[FlowKind.Url] == 0 ? template | replacement.WithUrl(0) : template | replacement;
            case ("String", "Concat"):
                return call.Arguments.Aggregate(default(Taint), (taint, a) => Append(taint, Evaluate(a.Value, state), textBefore: null));
        }

        return KnownCalls.KeepsText(method)
            ? Evaluate(call.Instance, state) | All(call.Arguments, state)
            : default;
    }

    private Taint EvaluateProperty(IPropertyReferenceOperation property, State state)
    {
        if (!Carriers.CanCarry(property.Type))
            return default;
        if (IsHeaders(property.Instance)
            && (property.Property.Name == "Authorization" || property.Arguments.Any(a => IsText(a.Value, "Authorization"))))
        {
            return Taint.AccessToken;
        }

        if (McpSymbols.Implements(property.Instance?.Type, _symbols.Exception))
            return property.Property.Name == "StackTrace" ? Taint.StackTrace : default;
        return Evaluate(property.Instance, state);
    }

    private Taint EvaluateCreation(IObjectCreationOperation creation, State state)
    {
        if (creation.Type is not { } type)
            return default;
        if (type.Name == "Uri")
            return CreateUri(creation.Arguments, state);
        return type.Locations.Any(l => l.IsInSource) || KnownCalls.HoldsText(type) ? All(creation.Arguments, state) : default;
    }

    /// <summary>new Uri(baseUri, input) counts as well: an absolute input replaces the base address.</summary>
    private Taint CreateUri(ImmutableArray<IArgumentOperation> arguments, State state) =>
        All(arguments.Where(a => a.Parameter?.RefKind != RefKind.Out), state);

    private Taint Interpolate(IInterpolatedStringOperation text, State state)
    {
        var result = default(Taint);
        var before = "";
        var hostIsFixed = false;
        foreach (var part in text.Parts)
        {
            switch (part)
            {
                case IInterpolatedStringTextOperation literal when literal.Text.ConstantValue is { HasValue: true, Value: string value }:
                    before += value;
                    hostIsFixed |= UrlText.FixesHost(before);
                    break;
                case IInterpolationOperation { Expression: var expression }:
                    if (expression.ConstantValue is { HasValue: true, Value: string constant })
                    {
                        before += constant;
                        hostIsFixed |= UrlText.FixesHost(before);
                        break;
                    }

                    var taint = McpSymbols.Implements(expression.Type, _symbols.Exception)
                        ? Taint.StackTrace
                        : Evaluate(expression, state);
                    result |= hostIsFixed ? taint.WithUrl(0) : taint;

                    // A base URL from configuration already names the host.
                    hostIsFixed |= taint[FlowKind.Url] == 0;
                    break;
            }
        }

        return result;
    }

    private Taint Format(IInvocationOperation call, State state)
    {
        var taint = All(call.Arguments, state);
        var format = call.Arguments.FirstOrDefault(a => a.Parameter?.Name == "format")?.Value.ConstantValue;
        if (format is not { HasValue: true, Value: string text })
            return taint;
        var firstHole = text.IndexOf('{');
        return firstHole > 0 && UrlText.FixesHost(text.Substring(0, firstHole)) ? taint.WithUrl(0) : taint;
    }

    private static Taint Append(Taint left, Taint right, string? textBefore)
    {
        var startsWithOwnHost = textBefore is null ? left[FlowKind.Url] == 0 : UrlText.FixesHost(textBefore);
        return startsWithOwnHost ? left | right.WithUrl(0) : left | right;
    }

    /// <summary>The constant text at the left of a concatenation, or null when it starts with a variable.</summary>
    private static string? LeadingText(IOperation left)
    {
        if (left.ConstantValue is { HasValue: true, Value: string text })
            return text;
        return left is IBinaryOperation { OperatorKind: BinaryOperatorKind.Add } sum && LeadingText(sum.LeftOperand) is { } start
            ? start + (sum.RightOperand.ConstantValue is { HasValue: true, Value: string rest } ? rest : "")
            : null;
    }

    private Taint All(IEnumerable<IArgumentOperation> arguments, State state) =>
        arguments.Aggregate(default(Taint), (taint, argument) => taint | Evaluate(argument.Value, state));

    private int CallBit(SyntaxNode syntax)
    {
        if (!_callBits.TryGetValue(syntax, out var index))
            _callBits.Add(syntax, index = _callBits.Count);
        return Origins.CallBit(index);
    }

    private void CollectFlags(ControlFlowGraph graph)
    {
        foreach (var assignment in graph.Blocks.SelectMany(b => b.Operations).SelectMany(o => o.DescendantsAndSelf()).OfType<ISimpleAssignmentOperation>())
        {
            if (assignment.Target is ILocalReferenceOperation { Local: { Type.SpecialType: SpecialType.System_Boolean } local })
                _flags[local] = _flags.TryGetValue(local, out var known) && !ReferenceEquals(known, assignment.Value) ? null : assignment.Value;
        }
    }

    private static bool IsInProject(IMethodSymbol method) => method.DeclaringSyntaxReferences.Length > 0;

    private static bool IsHeaders(IOperation? instance) =>
        instance?.Type is { Name: "IHeaderDictionary" or "HeaderDictionary" or "RequestHeaders" };

    private static bool IsText(IOperation value, string expected) =>
        value.ConstantValue is { HasValue: true, Value: string text } && text.Equals(expected, StringComparison.OrdinalIgnoreCase)
        || value is IConversionOperation conversion && IsText(conversion.Operand, expected)
        || value is IFieldReferenceOperation { Field.Name: var field } && field == expected
        || value is IPropertyReferenceOperation { Property: { Name: var name, ContainingType.Name: "HeaderNames" } } && name == expected;
}
