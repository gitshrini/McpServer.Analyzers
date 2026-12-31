#!/usr/bin/env bash
# Installs the packed analyzer into a new project and checks that a warning comes out.
set -euo pipefail

packages=$(realpath "${1:?usage: smoke-test.sh <folder with the .nupkg>}")
version=$(basename "$packages"/McpSecurity.Analyzers.*.nupkg .nupkg)
version=${version#McpSecurity.Analyzers.}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

cat > Smoke.csproj <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <RestoreAdditionalProjectSources>$packages</RestoreAdditionalProjectSources>
    <RestorePackagesPath>$work/packages</RestorePackagesPath>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="ModelContextProtocol" Version="2.5.0" />
    <PackageReference Include="McpSecurity.Analyzers" Version="$version" PrivateAssets="all" />
  </ItemGroup>
</Project>
EOF

cat > Tools.cs <<'EOF'
using ModelContextProtocol.Server;

[McpServerToolType]
public static class Tools
{
    [McpServerTool]
    public static string Read(string path) => File.ReadAllText(path);
}
EOF

output=$(dotnet build 2>&1) || { echo "$output"; exit 1; }
if ! grep -q "warning MCPS2003" <<< "$output"; then
  echo "$output"
  echo "MCPS2003 was not reported by the packed analyzer" >&2
  exit 1
fi
echo "McpSecurity.Analyzers $version works"
