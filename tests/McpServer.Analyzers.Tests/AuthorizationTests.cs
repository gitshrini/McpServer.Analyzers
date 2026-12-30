using Xunit;

namespace McpServer.Analyzers.Tests;

public sealed class AuthorizationTests
{
    private const string Tool = """
        [McpServerToolType]
        public class Tools
        {
            [McpServerTool] public static string Ping() => "pong";
        }
        """;

    private static Task HttpAsync(string configure, string map, string tools = Tool) => Verify.ProgramAsync($$"""
        var builder = WebApplication.CreateBuilder(args);
        {{configure}}
        var app = builder.Build();
        {{map}}
        app.Run();

        {{tools}}
        """);

    [Theory]
    [InlineData("app.MapMcp(); // MCPS1001")]
    [InlineData("app.MapMcp(\"/mcp\"); // MCPS1001")]
    [InlineData("var mcp = app.MapMcp(); // MCPS1001")]
    [InlineData("app.MapMcp().WithDisplayName(\"mcp\"); // MCPS1001")]
    [InlineData("app.MapGroup(\"/api\").MapMcp(); // MCPS1001")]
    public Task Open_endpoint_is_reported(string map) =>
        HttpAsync("builder.Services.AddMcpServer().WithHttpTransport();", map);

    [Theory]
    [InlineData("app.MapMcp().RequireAuthorization();")]
    [InlineData("app.MapMcp().WithDisplayName(\"mcp\").RequireAuthorization();")]
    [InlineData("app.MapMcp().AllowAnonymous();")]
    [InlineData("var mcp = app.MapMcp(); if (args.Length > 0) mcp.RequireAuthorization();")]
    [InlineData("var mcp = app.MapMcp(); Secure(mcp); static void Secure(IEndpointConventionBuilder b) => b.RequireAuthorization();")]
    [InlineData("app.MapGroup(\"/api\").RequireAuthorization().MapMcp();")]
    [InlineData("var api = app.MapGroup(\"/api\"); api.RequireAuthorization(); api.MapMcp();")]
    public Task Decided_endpoint_is_not_reported(string map) =>
        HttpAsync("builder.Services.AddMcpServer().WithHttpTransport();", map);

    [Theory]
    [InlineData("builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());")]
    [InlineData("builder.Services.AddAuthorizationBuilder().SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());")]
    public Task Fallback_policy_covers_the_endpoint(string configure) =>
        HttpAsync(configure + "\nbuilder.Services.AddMcpServer().WithHttpTransport();", "app.MapMcp();");

    [Theory]
    [InlineData("app.UseMiddleware<ApiKeyMiddleware>(); app.MapMcp();")]
    [InlineData("app.UseMiddleware<TimingMiddleware>(); app.MapMcp(); // MCPS1001")]
    [InlineData("app.MapMcp().AddEndpointFilter((context, next) => next(context));")]
    [InlineData("builder.WebHost.UseUrls(\"http://localhost:5000\"); app.MapMcp();")]
    [InlineData("builder.WebHost.UseUrls(\"http://localhost:5000\", \"http://*:5001\"); app.MapMcp(); // MCPS1001")]
    public Task Other_protection(string map) => HttpAsync(
        "builder.Services.AddMcpServer().WithHttpTransport();", map, Tool + """

        public class ApiKeyMiddleware(RequestDelegate next) { public Task Invoke(HttpContext context) => next(context); }
        public class TimingMiddleware(RequestDelegate next) { public Task Invoke(HttpContext context) => next(context); }
        """);

    [Fact]
    public Task Clearing_the_fallback_policy_does_not_count() => HttpAsync(
        "builder.Services.AddAuthorization(o => o.FallbackPolicy = null);\nbuilder.Services.AddMcpServer().WithHttpTransport();",
        "app.MapMcp(); // MCPS1001");

    [Fact]
    public Task Tool_level_authorization_covers_the_endpoint() => HttpAsync(
        "builder.Services.AddMcpServer().WithHttpTransport().AddAuthorizationFilters();",
        "app.MapMcp();",
        Tool.Replace("[McpServerTool]", "[McpServerTool, Authorize]"));

    [Theory]
    [InlineData("[McpServerTool, Authorize]", "")]
    [InlineData("[McpServerTool]", "[Authorize(Roles = \"admin\")]")]
    public Task Authorize_without_filters_is_reported(string onMethod, string onClass) => HttpAsync(
        "builder.Services.AddMcpServer().WithHttpTransport(); // MCPS1003",
        "app.MapMcp().RequireAuthorization();",
        onClass + Tool.Replace("[McpServerTool]", onMethod));

    [Fact]
    public Task Allow_anonymous_tool_does_not_need_filters() => HttpAsync(
        "builder.Services.AddMcpServer().WithHttpTransport();",
        "app.MapMcp().RequireAuthorization();",
        "[Authorize]" + Tool.Replace("[McpServerTool]", "[McpServerTool, AllowAnonymous]"));

    [Fact]
    public Task Authorize_over_stdio_is_reported() => Verify.ProgramAsync("""
        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddMcpServer().WithStdioServerTransport().WithTools<Tools>();
        builder.Build().Run();

        [McpServerToolType]
        public class Tools
        {
            [McpServerTool]
            [Authorize(Roles = "admin")] // MCPS1002
            public static string Reset() => "done";
        }
        """);

    [Fact]
    public Task Tool_library_without_a_transport_is_left_alone() => Verify.ToolAsync("""
        [McpServerTool, Authorize] public static string Reset() => "done";
        """);

    [Fact]
    public Task Policy_and_roles_are_honored() => Verify.ToolAsync("""
        [McpServerTool, Authorize(Policy = "FilesWrite", Roles = "admin")] public static string Reset() => "done";
        """);

    [Theory]
    [InlineData("string password", true)]
    [InlineData("string apiKey", true)]
    [InlineData("string connectionString", true)]
    [InlineData("string pageToken", false)]
    [InlineData("int secret", false)]
    public Task Credential_parameters(string parameter, bool reported) => Verify.ToolAsync($$"""
        [McpServerTool] public static string Login({{parameter}}) => "ok"; {{(reported ? "// MCPS1102" : "")}}
        """);

    [Fact]
    public Task Project_without_the_sdk_types_in_use_is_quiet() => Verify.ProgramAsync("""
        Process.Start("sh", args[0]);
        """);
}
