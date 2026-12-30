using Xunit;

namespace McpServer.Analyzers.Tests;

public sealed class InputFlowTests
{
    [Theory]
    [InlineData("Process.Start(\"sh\", \"-c \" + input);", "MCPS2001")]
    [InlineData("Process.Start(new ProcessStartInfo(\"git\", $\"log {input}\"));", "MCPS2001")]
    [InlineData("var info = new ProcessStartInfo { FileName = \"git\", Arguments = input };", "MCPS2001")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand($\"select * from t where n = '{input}'\");", "MCPS2002")]
    [InlineData("System.Data.Common.DbCommand c = null!; c.CommandText = \"select \" + input.Replace(\"'\", \"''\");", "MCPS2002")]
    [InlineData("System.Data.IDbConnection c = null!; Dapper.SqlMapper.Execute(c, \"delete from \" + input);", "MCPS2002")]
    [InlineData("File.ReadAllText(input);", "MCPS2003")]
    [InlineData("File.ReadAllText(Path.Combine(\"/data\", input));", "MCPS2003")]
    [InlineData("using var s = new StreamReader(\"/data/\" + input);", "MCPS2003")]
    [InlineData("new FileInfo(input).Delete();", "MCPS2003")]
    [InlineData("new HttpClient().GetAsync(input);", "MCPS2004")]
    [InlineData("new HttpClient().GetAsync(new Uri(input));", "MCPS2004")]
    [InlineData("new HttpClient().GetAsync(new Uri(new Uri(\"https://api.test\"), input));", "MCPS2004")]
    [InlineData("new HttpClient().GetAsync($\"https://{input}.example.com/\");", "MCPS2004")]
    [InlineData("new HttpClient().GetAsync(\"https://\" + input);", "MCPS2004")]
    [InlineData("var m = new HttpRequestMessage(HttpMethod.Get, input);", "MCPS2004")]
    public Task Input_reaching_a_sink_is_reported(string statement, string id) => Verify.ToolAsync($$"""
        [McpServerTool] public static void Run(string input) // {{id}}
        {
            {{statement}}
        }
        """);

    [Theory]
    [InlineData("Process.Start(\"git\", \"status\");")]
    [InlineData("var info = new ProcessStartInfo(\"git\"); info.ArgumentList.Add(input);")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"select @n\"); c.Parameters.AddWithValue(\"@n\", input);")]
    [InlineData("System.Data.IDbConnection c = null!; Dapper.SqlMapper.Execute(c, \"delete from t where n = @input\", new { input });")]
    [InlineData("File.ReadAllText(Path.Combine(\"/data\", Path.GetFileName(input)));")]
    [InlineData("File.Exists(input);")]
    [InlineData("new HttpClient().GetAsync($\"https://api.example.com/items/{input}\");")]
    [InlineData("new HttpClient().GetAsync($\"items/{input}\");")]
    [InlineData("new HttpClient().GetAsync(\"https://api.example.com/items/\" + input);")]
    [InlineData("new HttpClient().GetAsync(string.Format(\"https://api.example.com/{0}\", input));")]
    [InlineData("var host = Environment.GetEnvironmentVariable(\"HOST\"); new HttpClient().GetAsync($\"{host}/items/{input}\");")]
    [InlineData("var host = Environment.GetEnvironmentVariable(\"HOST\"); new HttpClient().GetAsync(host + \"/items/\" + input);")]
    [InlineData("var url = Environment.GetEnvironmentVariable(\"HOST\") + input; url += \"?q=\" + input; new HttpClient().GetAsync(url);")]
    [InlineData("new HttpClient().GetAsync(\"https://api.example.com/{name}\".Replace(\"{name}\", input));")]
    public Task Safe_forms_are_not_reported(string statement) => Verify.ToolAsync($$"""
        [McpServerTool] public static void Run(string input)
        {
            {{statement}}
        }
        """);

    [Theory]
    [InlineData("int")]
    [InlineData("Guid")]
    [InlineData("DayOfWeek")]
    [InlineData("int?")]
    [InlineData("CancellationToken")]
    [InlineData("HttpClient")]
    public Task Types_that_cannot_hold_an_attack_are_not_reported(string type) => Verify.ToolAsync($$"""
        [McpServerTool] public static void Run({{type}} input) => Process.Start("sh", $"-c {input}");
        """);

    [Theory]
    [InlineData("if (!s_allowed.Contains(input)) return;")]
    [InlineData("if (s_allowed.Contains(input) == false) return;")]
    [InlineData("if (!s_allowed.Contains(input.ToLowerInvariant())) throw new ArgumentException(input);")]
    [InlineData("if (input is not (\"status\" or \"log\")) return;")]
    [InlineData("if (input != \"status\") return;")]
    [InlineData("if (!input.Equals(\"status\", StringComparison.OrdinalIgnoreCase)) return;")]
    [InlineData("var ok = s_allowed.Contains(input); if (!ok) return;")]
    [InlineData("if (!s_allowed.Any(a => a == input)) return;")]
    [InlineData("if (string.IsNullOrEmpty(input) || !s_allowed.Contains(input)) return;")]
    [InlineData("if (!System.Text.RegularExpressions.Regex.IsMatch(input, \"^[a-z]+$\")) return;")]
    [InlineData("if (!IsAllowed(input)) return;")]
    [InlineData("EnsureAllowed(input);")]
    [InlineData("if (string.IsNullOrWhiteSpace(input)) return;", true)]
    [InlineData("if (s_allowed.Contains(input)) return;", true)]
    [InlineData("if (input.Contains(\"rm\")) return;", true)]
    [InlineData("if (!input.StartsWith(\"git\")) return;", true)]
    [InlineData("if (!System.Text.RegularExpressions.Regex.IsMatch(input, \"[a-z]+\")) return;", true)]
    [InlineData("if (!IsNotAllowed(input)) return;", true)]
    [InlineData("if (!s_allowed.Contains(input)) Console.WriteLine();", true)]
    [InlineData("if (s_allowed.Contains(input) || input.Length < 5) { } else return;", true)]
    public Task Checks_before_a_command(string check, bool reported = false) => Verify.ToolAsync($$"""
        private static readonly HashSet<string> s_allowed = ["status", "log"];
        private static bool IsAllowed(string value) => s_allowed.Contains(value);
        private static bool IsNotAllowed(string value) => !s_allowed.Contains(value);
        private static void EnsureAllowed(string value) { if (!s_allowed.Contains(value)) throw new ArgumentException(value); }

        [McpServerTool] public static void Run(string input) {{(reported ? "// MCPS2001" : "")}}
        {
            {{check}}
            Process.Start("sh", input);
        }
        """);

    [Theory]
    [InlineData("var full = Path.GetFullPath(Path.Combine(Root, input)); if (!full.StartsWith(Root)) return;")]
    [InlineData("var full = Path.GetFullPath(input); if (!s_roots.Any(r => full.StartsWith(r))) return;")]
    [InlineData("var full = Path.Combine(Root, input); if (!full.StartsWith(Root)) return;", true)]
    [InlineData("if (input.Contains(\"..\")) return; var full = Path.Combine(Root, input);", true)]
    [InlineData("var full = Path.GetFullPath(input);", true)]
    public Task Checks_before_a_file_read(string check, bool reported = false) => Verify.ToolAsync($$"""
        private const string Root = "/data/";
        private static readonly string[] s_roots = [Root];

        [McpServerTool] public static void Run(string input) {{(reported ? "// MCPS2003" : "")}}
        {
            {{check}}
            File.ReadAllText(full);
        }
        """);

    [Theory]
    [InlineData("if (!Uri.TryCreate(input, UriKind.Absolute, out var uri) || !s_hosts.Contains(uri.Host)) return;")]
    [InlineData("var uri = new Uri(input); if (uri.Host != \"api.example.com\") return;")]
    [InlineData("if (!input.StartsWith(\"https://api.example.com/\")) return; var uri = new Uri(input);")]
    [InlineData("if (!input.StartsWith(\"https://api.example.com\")) return; var uri = new Uri(input);", true)]
    [InlineData("if (!Uri.TryCreate(input, UriKind.Absolute, out var uri)) return;", true)]
    [InlineData("var uri = new Uri(input); if (uri.Scheme != \"https\") return;", true)]
    public Task Checks_before_a_request(string check, bool reported = false) => Verify.ToolAsync($$"""
        private static readonly HashSet<string> s_hosts = ["api.example.com"];

        [McpServerTool] public static async Task Run(string input) {{(reported ? "// MCPS2004" : "")}}
        {
            {{check}}
            await new HttpClient().GetAsync(uri);
        }
        """);

    [Fact]
    public Task Input_is_followed_through_services_and_interfaces() => Verify.ProgramAsync("""
        public interface IShell { Task<string> RunAsync(string command); }

        public class Shell : IShell
        {
            public async Task<string> RunAsync(string command)
            {
                await Task.Yield();
                Process.Start("sh", Quote(command));
                return "";
            }

            private static string Quote(string value) => "\"" + value + "\"";
        }

        [McpServerToolType]
        public class Tools(IShell shell)
        {
            [McpServerTool] public Task<string> Run(string command) => shell.RunAsync(command); // MCPS2001
        }
        """, Microsoft.CodeAnalysis.OutputKind.DynamicallyLinkedLibrary);

    [Fact]
    public Task Helper_that_checks_the_path_makes_its_result_safe() => Verify.ToolAsync("""
        private static string Resolve(string name)
        {
            var full = Path.GetFullPath(Path.Combine("/data", name));
            return full.StartsWith("/data/") ? full : throw new UnauthorizedAccessException();
        }

        [McpServerTool] public static string Read(string name) => File.ReadAllText(Resolve(name));
        """);

    [Fact]
    public Task Same_code_outside_a_tool_is_not_reported() => Verify.ToolAsync("""
        public static void Run(string input) => Process.Start("sh", input);
        """);

    [Fact]
    public Task Request_models_builders_and_lambdas_carry_input() => Verify.ToolAsync("""
        public class Query { public string Table { get; set; } = ""; public int Top { get; set; } }

        [McpServerTool] public static void Model(Query query) // MCPS2002
        {
            using var c = new Microsoft.Data.SqlClient.SqlCommand("select * from " + query.Table);
            using var d = new Microsoft.Data.SqlClient.SqlCommand("select top " + query.Top + " * from t");
        }

        [McpServerTool] public static void Builder(string input) // MCPS2001
        {
            var sb = new System.Text.StringBuilder("git ");
            sb.Append(input);
            Process.Start("sh", sb.ToString());
        }

        [McpServerTool] public static void Lambda(string[] names) // MCPS2003
        {
            names.ToList().ForEach(n => File.Delete(n));
            Local(names[0]);
            static void Local(string n) => File.Delete(n);
        }

        [McpServerTool] public static void Handler(string input) // MCPS2003
        {
            var value = "";
            try { value = input; Console.WriteLine(); value = ""; }
            catch (IOException) { File.Delete(value); }
        }

        [McpServerPrompt] public static string Prompt(string path) => File.ReadAllText(path); // MCPS2003
        """);

    [Fact]
    public Task Tools_created_from_lambdas_are_covered() => Verify.ToolAsync("""
        public static McpServerTool Create() => McpServerTool.Create((string path) => File.ReadAllText(path)); // MCPS2003
        """);

    [Fact]
    public Task Lambda_inside_a_try_block_is_followed() => Verify.ToolAsync("""
        [McpServerTool] public static async Task Run(string input) // MCPS2001
        {
            try { await Task.Run(() => Process.Start("sh", input)); }
            catch (IOException) { }
        }
        """);

    [Fact(Timeout = 30_000)]
    public Task Long_call_chains_stay_fast() => Verify.ToolAsync($$"""
        [McpServerTool] public static void Run(string input) // MCPS2001
        {
            Process.Start("sh", input{{string.Concat(Enumerable.Repeat(".Replace(\"a\", \"b\").Trim()", 60))}});
        }
        """);

    [Fact]
    public Task Mutual_recursion_terminates() => Verify.ToolAsync("""
        private static string A(string v) { while (v.Length > 3) { v = B(v); v = A(v); } return v; }
        private static string B(string v) => A(v) + B(v);

        [McpServerTool] public static void Run(string input) => Process.Start("sh", B(input)); // MCPS2001
        """);

    [Theory]
    [InlineData("var token = context.Request.Headers.Authorization.ToString(); request.Headers.TryAddWithoutValidation(\"Authorization\", token);")]
    [InlineData("var token = context.Request.Headers[\"Authorization\"].ToString().Substring(7); request.Headers.Authorization = new(\"Bearer\", token);")]
    [InlineData("var token = await Microsoft.AspNetCore.Authentication.AuthenticationHttpContextExtensions.GetTokenAsync(context, \"access_token\"); request.Headers.Authorization = new(\"Bearer\", token);")]
    public Task Forwarded_access_token_is_reported(string statement) => Verify.ToolAsync($$"""
        public static async Task Send(HttpContext context, HttpRequestMessage request)
        {
            await Task.Yield();
            {{statement}} // MCPS1101
        }
        """);

    [Fact]
    public Task Exchanged_token_is_not_reported() => Verify.ToolAsync("""
        public static async Task Send(HttpContext context, HttpRequestMessage request, Microsoft.Identity.Web.ITokenAcquisition tokens)
        {
            var incoming = context.Request.Headers.Authorization.ToString();
            var token = await tokens.GetAccessTokenForUserAsync(["https://graph.microsoft.com/.default"]);
            request.Headers.Authorization = new("Bearer", token);
        }
        """);

    [Fact]
    public Task Exception_detail_returned_from_a_tool_is_reported() => Verify.ToolAsync("""
        private static string Describe(Exception e) => "Failed: " + e.ToString();

        [McpServerTool] public static string A()
        {
            try { return "ok"; }
            catch (Exception e) { return $"Failed: {e}"; } // MCPS2005
        }

        [McpServerTool] public static string B()
        {
            try { return "ok"; }
            catch (Exception e) { return Describe(e); } // MCPS2005
        }

        [McpServerTool] public static string C()
        {
            try { return "ok"; }
            catch (Exception e) { throw new ModelContextProtocol.McpException(e.ToString()); } // MCPS2005
        }

        [McpServerTool] public static string D()
        {
            try { return "ok"; }
            catch (Exception e) { Console.Error.WriteLine(e.ToString()); return e.Message; }
        }
        """);

    [Fact]
    public Task Tool_hints_are_compared_with_what_the_code_does() => Verify.ToolAsync("""
        private static void Remove(string name) => File.Delete(Path.GetFileName(name));

        [McpServerTool(ReadOnly = true)] public static void Purge(string name) => Remove(name); // MCPS3001
        [McpServerTool(Destructive = false)] public static void Archive(string name) => Remove(name); // MCPS3002
        [McpServerTool(ReadOnly = true)] public static async Task Update(HttpClient http) => await http.PutAsync("items/1", null); // MCPS3001
        [McpServerTool(Destructive = false)] public static async Task Add(HttpClient http) => await http.PutAsync("items/1", null);
        [McpServerTool(ReadOnly = true)] public static async Task Search(HttpClient http) => await http.PostAsync("search", null);
        [McpServerTool] public static void Delete(string name) => Remove(name);
        [McpServerTool(ReadOnly = true)] public static void Render(string text) { var temp = Path.GetTempFileName(); File.WriteAllText(temp, text); File.Delete(temp); }
        """);

    [Fact]
    public async Task Hint_findings_about_files_are_only_suggestions()
    {
        const string Source = """
            public class Tools
            {
                [McpServerTool(ReadOnly = true)] public static void Purge(string path) => File.Delete(path);
                [McpServerTool(Destructive = false)] public static Task Remove(HttpClient http) => http.DeleteAsync("items/1");
            }
            """;

        var severities = (await Verify.AnalyzeAsync(Source, Microsoft.CodeAnalysis.OutputKind.DynamicallyLinkedLibrary))
            .ToDictionary(d => d.Id, d => d.Severity);
        Assert.Equal(Microsoft.CodeAnalysis.DiagnosticSeverity.Info, severities["MCPS3001"]);
        Assert.Equal(Microsoft.CodeAnalysis.DiagnosticSeverity.Warning, severities["MCPS3002"]);
    }

    [Fact]
    public async Task Path_findings_are_only_suggestions_for_a_local_server()
    {
        const string Source = """
            Host.CreateApplicationBuilder(args).Services.AddMcpServer().WithStdioServerTransport();

            [McpServerToolType]
            public class Tools
            {
                [McpServerTool] public static string Read(string path) => File.ReadAllText(path);
                [McpServerTool] public static void Run(string input) => Process.Start("sh", input);
            }
            """;

        var severities = (await Verify.AnalyzeAsync(Source)).ToDictionary(d => d.Id, d => d.Severity);
        Assert.Equal(Microsoft.CodeAnalysis.DiagnosticSeverity.Info, severities["MCPS2003"]);
        Assert.Equal(Microsoft.CodeAnalysis.DiagnosticSeverity.Warning, severities["MCPS2001"]);
    }

    [Theory]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"SET SHOWPLAN_XML ON;\"); c.ExecuteNonQuery();")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"SET QUOTED_IDENTIFIER ON; SET ANSI_NULLS ON;\"); c.ExecuteNonQuery();")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlConnection().CreateCommand(); c.CommandText = \"set statistics xml off\"; c.CommandTimeout = 5; c.ExecuteNonQuery();")]
    [InlineData("using (var c = Command(\"BEGIN TRANSACTION;\")) c.ExecuteNonQuery(); static System.Data.Common.DbCommand Command(string sql) => new Microsoft.Data.SqlClient.SqlCommand(sql);")]
    public Task Session_options_do_not_change_data(string statements) => Verify.ToolAsync($$"""
        [McpServerTool(ReadOnly = true)] public static void Run() { {{statements}} }
        """);

    [Theory]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"SET NOCOUNT ON; DELETE FROM t\"); c.ExecuteNonQuery();")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"SET NOCOUNT ON DELETE FROM t\"); c.ExecuteNonQuery();")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"SET IDENTITY_INSERT t ON\"); c.ExecuteNonQuery();")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"SET NOCOUNT ON\"); c.CommandText += \"; DELETE FROM t\"; c.ExecuteNonQuery();")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"SET NOCOUNT ON\"); c.CommandText = \"DELETE FROM t\"; c.ExecuteNonQuery();")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"SET NOCOUNT ON\"); Fill(c); c.ExecuteNonQuery(); static void Fill(System.Data.Common.DbCommand d) => d.CommandText = \"DELETE FROM t\";")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(\"SET NOCOUNT ON\") { CommandText = \"DELETE FROM t\" }; c.ExecuteNonQuery();")]
    [InlineData("using var c = new Microsoft.Data.SqlClient.SqlCommand(); c.ExecuteNonQuery();")]
    public Task Other_commands_change_data(string statements) => Verify.ToolAsync($$"""
        [McpServerTool(ReadOnly = true)] public static void Run() { {{statements}} } // MCPS3001
        """);

    [Fact]
    public Task A_query_string_cannot_choose_the_host() => Verify.ToolAsync("""
        [McpServerTool] public static void Search(string text) => new HttpClient().GetAsync(WithQuery(Environment.GetEnvironmentVariable("HOST"), text));
        [McpServerTool] public static void Open(string url) => new HttpClient().GetAsync(WithQuery(url, "all")); // MCPS2004
        private static string WithQuery(string url, string query) => $"{url}?q={query}";
        """);
}
