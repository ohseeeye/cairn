#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1

mkdir -p /work/Acme.Hello && cd /work/Acme.Hello
dotnet new classlib -n Acme.Hello -o .
cat > Acme.Hello.csproj <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <PackageId>Acme.Hello</PackageId>
    <Version>1.0.0</Version>
    <Authors>Acme Corp</Authors>
    <Description>Acme NuGet package</Description>
  </PropertyGroup>
</Project>
EOF
cat > Class1.cs <<'EOF'
namespace Acme.Hello;
public static class Greeter { public static string Greet() => "hello from cairn nuget!"; }
EOF
dotnet pack -c Release

if [ "${AUTH_MODE:-0}" = "1" ]; then
  if dotnet nuget push bin/Release/Acme.Hello.1.0.0.nupkg --source http://cairn:5000/pkg/nuget/v3/index.json --api-key "$RO_TOK" >/dev/null 2>&1; then
    echo "expected read-only api-key push to fail" >&2; exit 1
  fi
  PUSH_KEY="$RW_TOK"
else
  PUSH_KEY="dummy"
fi

dotnet nuget push bin/Release/Acme.Hello.1.0.0.nupkg \
  --source http://cairn:5000/pkg/nuget/v3/index.json \
  --api-key "$PUSH_KEY"

mkdir -p /work/Consumer && cd /work/Consumer
if [ "${AUTH_MODE:-0}" = "1" ]; then
  cat > NuGet.Config <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="cairn" value="http://cairn:5000/pkg/nuget/v3/index.json" allowInsecureConnections="true" />
  </packageSources>
  <packageSourceCredentials>
    <cairn>
      <add key="Username" value="$READER_USER" />
      <add key="ClearTextPassword" value="$READER_PASS" />
    </cairn>
  </packageSourceCredentials>
</configuration>
EOF
  dotnet package search Acme --source cairn | grep -q "Acme.Hello"
else
  cat > NuGet.Config <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="cairn" value="http://cairn:5000/pkg/nuget/v3/index.json" allowInsecureConnections="true" />
  </packageSources>
</configuration>
EOF
  dotnet package search Acme --source http://cairn:5000/pkg/nuget/v3/index.json | grep -q "Acme.Hello"
fi

dotnet new console -n Consumer -o .
dotnet add package Acme.Hello --version 1.0.0
cat > Program.cs <<'EOF'
Console.WriteLine(Acme.Hello.Greeter.Greet());
EOF
out="$(dotnet run)"
test "$out" = "hello from cairn nuget!"

dotnet nuget delete Acme.Hello 1.0.0 \
  --source http://cairn:5000/pkg/nuget/v3/index.json \
  --api-key "$PUSH_KEY" \
  --non-interactive
