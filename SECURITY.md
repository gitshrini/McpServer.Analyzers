# Security policy

## Reporting a vulnerability

Please use [private vulnerability reporting](https://github.com/gitshrini/McpServer.Analyzers/security/advisories/new) and not a public issue. You should get a reply within a week.

A pattern the rules miss is not a vulnerability in this package. Open a normal issue for it, without naming the server where you found it.

## Supported versions

Only the latest minor release gets fixes.

## What the package does

It runs inside the compiler, reads the code being compiled and reports diagnostics. It doesn't access the network, write files or start processes, and it adds nothing to your build output.
