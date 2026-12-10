<#
.SYNOPSIS
    One-command start: local Elastic + example dataset + backend + frontend.
    Needs only Docker Desktop. Safe to re-run.
#>
$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

$es = Join-Path 'infrastructure' 'elastic'
$esEnv = Join-Path $es '.env'
$loaded = Join-Path (Join-Path $es 'data') '.loaded'
$backendEnv = Join-Path 'backend' '.env'

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker is not installed or not on PATH.'
}

function New-Secret([int]$bytes) {
    $buf = New-Object byte[] $bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return -join ($buf | ForEach-Object { $_.ToString('x2') })
}

function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "docker $($args -join ' ') failed (exit $LASTEXITCODE)" }
}

function Write-EnvFile([string]$path, [string[]]$lines) {
    # UTF-8 without a BOM and LF line endings, so Docker and the backend read it cleanly.
    $text = ($lines -join "`n") + "`n"
    [System.IO.File]::WriteAllText((Join-Path $PSScriptRoot $path), $text, (New-Object System.Text.UTF8Encoding($false)))
}

# 1. Secrets for the local Elastic stack (generated once, never committed).
if (-not (Test-Path $esEnv)) {
    Write-Host "[1/4] Generating $esEnv with random local passwords"
    $lines = Get-Content (Join-Path $es '.env.example') | ForEach-Object {
        if     ($_ -match '^ELASTIC_PASSWORD=')      { "ELASTIC_PASSWORD=$(New-Secret 16)" }
        elseif ($_ -match '^KIBANA_PASSWORD=')       { "KIBANA_PASSWORD=$(New-Secret 16)" }
        elseif ($_ -match '^SOC_APP_PASSWORD=')      { "SOC_APP_PASSWORD=$(New-Secret 16)" }
        elseif ($_ -match '^KIBANA_ENCRYPTION_KEY=') { "KIBANA_ENCRYPTION_KEY=$(New-Secret 24)" }
        else { $_ }
    }
    Write-EnvFile $esEnv $lines
} else {
    Write-Host "[1/4] Using existing $esEnv"
}

# 2. Elasticsearch + Kibana, then the example dataset (first run only, ~4 min).
Write-Host '[2/4] Starting Elasticsearch and Kibana'
Push-Location $es
try {
    Invoke-Docker compose up -d
    if (-not (Test-Path (Join-Path $PSScriptRoot $loaded))) {
        Write-Host '      Downloading and indexing the APT29 example dataset (about 4 minutes)'
        Invoke-Docker compose run --rm loader setup
        New-Item -ItemType File -Path (Join-Path $PSScriptRoot $loaded) -Force | Out-Null
    } else {
        Write-Host '      Example dataset already loaded'
    }
} finally {
    Pop-Location
}

# 3. Backend config. The AI provider defaults to the offline rule-based engine;
#    edit backend\.env to add an OpenAI, Claude or local-model provider.
if (-not (Test-Path $backendEnv)) {
    Write-Host '[3/4] Creating backend\.env'
    $appPw = ((Get-Content $esEnv | Where-Object { $_ -match '^SOC_APP_PASSWORD=' } | Select-Object -First 1) -replace '^SOC_APP_PASSWORD=', '')
    $lines = Get-Content (Join-Path 'backend' '.env.example') | ForEach-Object {
        if ($_ -match '^ELASTIC_PASSWORD=') { "ELASTIC_PASSWORD=$appPw" } else { $_ }
    }
    Write-EnvFile $backendEnv $lines
} else {
    Write-Host '[3/4] Using existing backend\.env'
}

# 4. The application.
Write-Host '[4/4] Building and starting the backend and frontend'
Invoke-Docker compose up -d --build

Write-Host ''
Write-Host 'Running.'
Write-Host '  App     http://localhost:5173'
Write-Host '  API     http://localhost:8000/docs'
Write-Host "  Kibana  http://localhost:5601   (user: elastic, password: ELASTIC_PASSWORD in $esEnv)"
Write-Host ''
Write-Host 'Kibana can take a minute or two to come up on a cold start.'
Write-Host 'Stop the app:      docker compose down'
Write-Host "Stop Elastic too:  cd $es; docker compose down"
