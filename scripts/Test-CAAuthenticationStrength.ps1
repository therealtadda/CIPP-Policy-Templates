#requires -Version 7.0
<#
.SYNOPSIS
Read-only, existing-only CA-001 strength preflight in an authenticated CIPP backend.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$PolicyType
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Test-CABaseline.ps1')
Test-CAStrengthSelection $Name $PolicyType
$tenantGuid = [guid]::Empty
if (-not [guid]::TryParseExact($TenantId, 'D', [ref]$tenantGuid) -or $tenantGuid -eq [guid]::Empty) {
    throw 'TenantId must be one explicit, nonempty tenant GUID.'
}
if (-not (Get-Command New-GraphGETRequest -CommandType Function, Cmdlet -ErrorAction SilentlyContinue)) {
    throw 'Run this preflight in an initialized, authenticated CIPP backend session with New-GraphGETRequest available.'
}
$root = 'https://graph.microsoft.com/v1.0/policies/authenticationStrengthPolicies'

function Read-CAStrengthResponse {
    param([string]$Uri)
    $response = @(New-GraphGETRequest -uri $Uri -tenantid $TenantId -AsApp $true `
        -noPagination $true -SkipValueExtraction -ErrorAction Stop)
    if ($response.Count -ne 1 -or $null -eq $response[0]) { throw 'Incomplete strength response.' }
    $object = ConvertTo-Json -InputObject $response[0] -Depth 40 | ConvertFrom-Json -AsHashtable -Depth 40
    if ($object -isnot [System.Collections.IDictionary] -or $object.Contains('error')) {
        throw 'Invalid strength response.'
    }
    return $object
}

function Assert-CAStrengthIdentity {
    param($Policy)
    $id = [guid]::Empty
    if ($Policy -isnot [System.Collections.IDictionary] -or $Policy.id -isnot [string] -or
        -not [guid]::TryParseExact($Policy.id, 'D', [ref]$id) -or $id -eq [guid]::Empty -or
        $Policy.displayName -isnot [string] -or [string]::IsNullOrWhiteSpace($Policy.displayName)) {
        throw 'Incomplete strength identity in Graph response.'
    }
}

$policies = @()
$visited = @{}
$uri = $root
do {
    if ($visited.ContainsKey($uri)) { throw 'Repeated strength pagination link.' }
    $visited[$uri] = $true
    $page = Read-CAStrengthResponse $uri
    if (-not $page.Contains('value') -or $page.value -isnot [array]) { throw 'Invalid strength collection response.' }
    foreach ($policy in $page.value) {
        Assert-CAStrengthIdentity $policy
        $policies += $policy
    }
    $next = $page['@odata.nextLink']
    if ($null -ne $next) {
        $parsed = $null
        if ($next -isnot [string] -or -not [uri]::TryCreate($next, [UriKind]::Absolute, [ref]$parsed) -or
            $parsed.Scheme -cne 'https' -or $parsed.Authority -cne 'graph.microsoft.com' -or
            $parsed.AbsolutePath -cne ([uri]$root).AbsolutePath -or $parsed.UserInfo -or $parsed.Fragment) {
            throw 'Unsafe strength pagination link.'
        }
    }
    $uri = $next
} while ($uri)

# Match the same case-insensitive name semantics as CIPP, across all types.
$matches = @($policies | Where-Object { $_.displayName -eq $Name })
if ($matches.Count -eq 0) { throw "Strength '$Name' does not exist in tenant $TenantId. No strength was created." }
if ($matches.Count -ne 1) { throw "Duplicate strengths named '$Name'; resolve ambiguity before deployment." }
$selected = $matches[0]
if ($selected.policyType -isnot [string] -or $selected.policyType -cne $PolicyType) {
    throw 'Selected strength policyType does not match the tenant variable.'
}
$detail = Read-CAStrengthResponse "$root/$($selected.id)"
Assert-CAStrengthIdentity $detail
if ($detail.id -ne $selected.id -or $detail.displayName -cne $selected.displayName -or
    $detail.policyType -isnot [string] -or $detail.policyType -cne $PolicyType) {
    throw 'Selected strength identity/type changed or mismatched during preflight.'
}
if ($detail.requirementsSatisfied -isnot [string] -or $detail.requirementsSatisfied -cne 'mfa') {
    throw 'Selected strength is not classified as MFA (requirementsSatisfied=mfa required).'
}

[pscustomobject]@{
    TenantId = $TenantId
    DisplayName = $detail.displayName
    PolicyType = $detail.policyType
    PolicyId = $detail.id
    Status = 'ExistingMfaStrengthVerified'
}
