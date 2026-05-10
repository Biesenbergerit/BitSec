$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$dist = Join-Path $projectRoot "dist"
$fallbackDist = Join-Path $projectRoot "dist-neu"
$intermediate = Join-Path $env:TEMP "BiesenbergerIT.EndpointSicherheitscheck.obj"
$usingFallback = $false

if (Test-Path -LiteralPath $dist) {
    try {
        Remove-Item -LiteralPath $dist -Recurse -Force
    }
    catch {
        $usingFallback = $true
        $dist = $fallbackDist
        Write-Host "Die alte EXE ist gesperrt. Es wird nach dist-neu gebaut." -ForegroundColor Yellow
    }
}

if ($usingFallback -and (Test-Path -LiteralPath $dist)) {
    Remove-Item -LiteralPath $dist -Recurse -Force
}

if (Test-Path -LiteralPath $intermediate) {
    Remove-Item -LiteralPath $intermediate -Recurse -Force
}

New-Item -ItemType Directory -Path $dist | Out-Null

dotnet publish (Join-Path $projectRoot "BiesenbergerIT.EndpointSicherheitscheck.csproj") `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -o $dist `
    -v minimal `
    /m:1 `
    /p:PublishSingleFile=true `
    /p:IncludeNativeLibrariesForSelfExtract=true `
    /p:EnableCompressionInSingleFile=true `
    /p:DebugType=None `
    /p:DebugSymbols=false `
    /p:UseSharedCompilation=false `
    /p:BaseIntermediateOutputPath="$intermediate\"

Write-Host ""
Write-Host "Fertige EXE:" -ForegroundColor Green
Get-ChildItem -LiteralPath $dist -Filter "*.exe" | Select-Object -ExpandProperty FullName
