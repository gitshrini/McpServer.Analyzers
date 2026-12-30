using System.IO.Pipelines;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Xunit;

namespace SdkBehavior.Tests;

/// <summary>
/// The authorization rules rest on how the SDK behaves today. If one of these fails after an SDK update,
/// the matching rule needs another look.
/// </summary>
public sealed class AuthorizationBehaviorTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task MCPS1002_stdio_style_server_ignores_authorize()
    {
        var input = new Pipe();
        var output = new Pipe();
        var builder = Host.CreateEmptyApplicationBuilder(null);
        builder.Services.AddMcpServer()
            .WithStreamServerTransport(input.Reader.AsStream(), output.Writer.AsStream())
            .WithTools<Tools>();
        using var host = builder.Build();
        await host.StartAsync(Cancellation);
        await using var client = await McpClient.CreateAsync(
            new StreamClientTransport(input.Writer.AsStream(), output.Reader.AsStream()), cancellationToken: Cancellation);

        Assert.Contains(await client.ListToolsAsync(cancellationToken: Cancellation), t => t.Name == "admin_only");
        Assert.Equal("ran", await CallAsync(client, "admin_only"));
    }

    [Fact]
    public async Task MCPS1003_listing_fails_without_the_filters()
    {
        await using var app = await StartAsync(filters: false);
        await using var client = await ConnectAsync(app);

        await Assert.ThrowsAnyAsync<McpException>(async () => await client.ListToolsAsync(cancellationToken: Cancellation));
    }

    [Fact]
    public async Task Filters_enforce_roles()
    {
        await using var app = await StartAsync(filters: true);
        await using var client = await ConnectAsync(app);

        Assert.DoesNotContain(await client.ListToolsAsync(cancellationToken: Cancellation), t => t.Name == "admin_only");
        await Assert.ThrowsAnyAsync<McpException>(() => CallAsync(client, "admin_only"));
    }

    private static async Task<string> CallAsync(McpClient client, string tool)
    {
        var result = await client.CallToolAsync(tool, cancellationToken: Cancellation);
        return Assert.IsType<TextContentBlock>(Assert.Single(result.Content)).Text;
    }

    private static Task<McpClient> ConnectAsync(WebApplication app) => McpClient.CreateAsync(
        new HttpClientTransport(new() { Endpoint = new Uri(app.Urls.First() + "/mcp") }), cancellationToken: Cancellation);

    private static async Task<WebApplication> StartAsync(bool filters)
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddAuthentication("default").AddScheme<AuthenticationSchemeOptions, SignedIn>("default", null);
        builder.Services.AddAuthorization();
        var server = builder.Services.AddMcpServer().WithHttpTransport().WithTools<Tools>();
        if (filters)
            server.AddAuthorizationFilters();

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapMcp("/mcp").RequireAuthorization();
        await app.StartAsync(Cancellation);
        return app;
    }

    [McpServerToolType]
    private sealed class Tools
    {
        [McpServerTool, Authorize(Roles = "admin")]
        public static string AdminOnly() => "ran";
    }

    private sealed class SignedIn(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, "reader")], Scheme.Name);
            return Task.FromResult(AuthenticateResult.Success(new(new ClaimsPrincipal(identity), Scheme.Name)));
        }
    }
}
