<#
.SYNOPSIS
    Thin wrapper around the Compose commands for the SOC Tool Elastic stack.

.DESCRIPTION
    Everything here can equally be typed by hand -- see README.md.
    Run from anywhere:  .\scripts\soc.ps1 <command>

.PARAMETER Command
    up        Start Elasticsearch and Kibana, then wait until both are ready
    setup     Download, verify, bootstrap and index the dataset
    down      Stop and remove the containers (keeps all data)
    destroy   Stop and remove the containers AND delete all indexed data
    status    Container state and corpus summary
    validate  Full end-to-end check; exits non-zero if the environment is broken
    queries   Run the example query pack
    reload    Wipe the event data and re-index it
    apikey    Mint a read-only API key for the backend service
    logs      Follow the Elasticsearch and Kibana logs

.EXAMPLE
    .\scripts\soc.ps1 up
    .\scripts\soc.ps1 setup
    .\scripts\soc.ps1 validate
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('up', 'setup', 'down', 'destroy', 'status', 'validate',
                 'queries', 'reload', 'apikey', 'logs', 'help')]
    [string]$Command = 'help',

    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)

$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

function Require-Env {
    if (-not (Test-Path '.env')) {
        Write-Error @"
.env not found. Copy .env.example to .env and fill in the secrets:
    Copy-Item .env.example .env
"@
    }
}

function Get-EnvValue([string]$Name) {
    (Get-Content '.env' | Where-Object { $_ -match "^$Name=" } |
        Select-Object -First 1) -replace "^$Name=", ''
}

function Invoke-Loader([string[]]$LoaderArgs) {
    docker compose run --rm loader @LoaderArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

switch ($Command) {
    'up' {
        Require-Env
        docker compose up -d
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Invoke-Loader @('wait')
        ""
        "Kibana:        http://localhost:$(Get-EnvValue 'KIBANA_PORT')"
        "Elasticsearch: http://localhost:$(Get-EnvValue 'ES_PORT')"
    }
    'setup'    { Require-Env; Invoke-Loader (@('setup')    + $Rest) }
    'validate' { Require-Env; Invoke-Loader (@('validate') + $Rest) }
    'queries'  { Require-Env; Invoke-Loader (@('queries')  + $Rest) }
    'apikey'   { Require-Env; Invoke-Loader (@('apikey')   + $Rest) }
    'down'     { docker compose down }
    'destroy'  { docker compose down -v }
    'status'   { docker compose ps; Invoke-Loader @('stats') }
    'reload'   {
        Require-Env
        Invoke-Loader @('reset', '--yes')
        Invoke-Loader @('load')
    }
    'logs'     { docker compose logs -f elasticsearch kibana }
    default    { Get-Help $PSCommandPath -Detailed }
}
