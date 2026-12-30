namespace McpServer.Analyzers.Flow;

internal static class UrlText
{
    /// <summary>True when text appended after this can no longer change the host.</summary>
    public static bool FixesHost(string text)
    {
        // Whatever comes first, a query string can't name a host.
        if (text.IndexOfAny(['?', '#']) >= 0)
            return true;

        var scheme = text.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0)
            return text.IndexOf('/', scheme + 3) >= 0;

        // A relative URL: "items/" stays on the base address, but "/" followed by "/evil.test" does not.
        return text.Length > 1 && !text.StartsWith("//", StringComparison.Ordinal) && text.IndexOf('/') >= 0;
    }
}
