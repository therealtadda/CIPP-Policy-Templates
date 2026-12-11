#requires -Version 7.0
<#
.SYNOPSIS
    Inspects or pilot-targets existing passkey profiles and Temporary Access Pass.
.DESCRIPTION
    Run in an authenticated CIPP backend session. Read-only unless -Apply is
    supplied. Profiles must already exist and match the reviewed definition.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$PasskeyGroupId,
    [Parameter(Mandatory)][string]$TapGroupId,
    [string]$TemplatePath = (Join-Path $PSScriptRoot '..\AuthenticationMethods\AM-001-Passkeys-TAP.json'),
    [switch]$Apply,
    [switch]$AcknowledgeSelfServiceTenantWide,
    [switch]$AcknowledgeMultiUseTapTenantWide,
    [switch]$AcknowledgeChangeFreeze
)

$ErrorActionPreference = 'Stop'
$root = 'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations'

function Assert-Guid([object]$Value, [string]$Label) {
    $parsed = [guid]::Empty
    if ($Value -isnot [string] -or -not [guid]::TryParseExact($Value, 'D', [ref]$parsed) -or $parsed -eq [guid]::Empty) {
        throw "$Label must be a nonempty GUID in D format."
    }
}

function Assert-Keys($Value, [string[]]$Required, [string[]]$Optional, [string]$Label) {
    if ($Value -isnot [System.Collections.IDictionary]) { throw "$Label must be an object." }
    foreach ($key in $Required) {
        if (-not $Value.Contains($key) -or $null -eq $Value[$key]) { throw "$Label is missing $key." }
    }
    foreach ($key in $Value.Keys) {
        if ($key -cnotin ($Required + $Optional)) { throw "$Label has unsupported field $key; no write is safe." }
    }
}

function Read-Object([string]$Uri) {
    $result = @(New-GraphGETRequest -uri $Uri -tenantid $TenantId -AsApp $true -noPagination $true -SkipValueExtraction -ErrorAction Stop)
    if ($result.Count -ne 1 -or $null -eq $result[0]) { throw "Incomplete Graph response from $Uri." }
    $value = ConvertTo-Json -InputObject $result[0] -Depth 50 | ConvertFrom-Json -AsHashtable -Depth 50
    if ($value -isnot [System.Collections.IDictionary] -or $value.Contains('error')) { throw "Invalid Graph response from $Uri." }
    return $value
}

function ConvertTo-Comparable($Value) {
    if ($Value -is [System.Collections.IDictionary]) {
        $result = [ordered]@{}
        foreach ($key in @($Value.Keys | Sort-Object -CaseSensitive)) {
            if ($key -notmatch '(^@odata\.|@odata\.(context|etag)$)') {
                $result[$key] = ConvertTo-Comparable $Value[$key]
            }
        }
        return $result
    }
    if ($Value -is [array]) {
        return ,@($Value | ForEach-Object { ConvertTo-Comparable $_ })
    }
    return $Value
}

function Compare-ObjectJson($Left, $Right) {
    $a = ConvertTo-Json -InputObject (ConvertTo-Comparable $Left) -Depth 50 -Compress
    $b = ConvertTo-Json -InputObject (ConvertTo-Comparable $Right) -Depth 50 -Compress
    return $a -ceq $b
}

function Assert-Targets($Policy, [string]$Method) {
    foreach ($key in @('includeTargets', 'excludeTargets')) {
        if ($Policy[$key] -isnot [array] -or $Policy.Contains("$key@odata.nextLink")) {
            throw "$Method $key is absent, incomplete, or paginated; refusing to replace it."
        }
    }
    $seen = @{}
    foreach ($target in $Policy.includeTargets) {
        $required = @('id', 'targetType')
        $optional = @('@odata.type', 'isRegistrationRequired')
        if ($Method -eq 'Fido2') { $required += @('isRegistrationRequired', 'allowedPasskeyProfiles') }
        Assert-Keys $target $required $optional "$Method include target"
        if ($target.targetType -cne 'group' -or $seen.ContainsKey($target.id)) { throw "$Method has invalid or duplicate include targets." }
        if ($target.id -ne 'all_users') { Assert-Guid $target.id "$Method target" }
        if ($target.Contains('isRegistrationRequired') -and $target.isRegistrationRequired -isnot [bool]) {
            throw "$Method has an invalid registration requirement."
        }
        if ($Method -eq 'Fido2') {
            if ($target.isRegistrationRequired -isnot [bool] -or $target.allowedPasskeyProfiles -isnot [array]) {
                throw 'Incomplete FIDO2 profile association.'
            }
            foreach ($id in $target.allowedPasskeyProfiles) { Assert-Guid $id 'Associated passkey profile ID' }
        }
        $seen[$target.id] = $true
    }
    foreach ($target in $Policy.excludeTargets) {
        Assert-Keys $target @('id', 'targetType') @('@odata.type') "$Method exclude target"
        if ($target.targetType -cne 'group') { throw "$Method has an unsupported exclusion type." }
        if ($target.id -ne 'all_users') { Assert-Guid $target.id "$Method exclusion" }
    }
}

function Assert-Policy($Policy, [string]$Method, [string]$Group) {
    if ($Policy.id -ine $Method -or $Policy.state -cnotin @('enabled', 'disabled')) {
        throw "Unexpected $Method policy identity or state."
    }
    Assert-Targets $Policy $Method
    if (@($Policy.excludeTargets | Where-Object { $_.id -in @($Group, 'all_users') }).Count) {
        throw "$Method excludes the pilot group or all users."
    }
    if ($Policy.state -eq 'disabled' -and @($Policy.includeTargets | Where-Object { $_.id -ne $Group }).Count) {
        throw "Enabling $Method would activate existing targets beyond the pilot."
    }
    if ($Method -eq 'Fido2' -and @($Policy.includeTargets | Where-Object { $_.id -eq 'all_users' }).Count) {
        throw 'FIDO2 has an all-users target; review overlapping profile scope manually.'
    }
}

function Get-MatchedProfileIds($Policy, $Definition) {
    if ($Policy.passkeyProfiles -isnot [array] -or $Policy.passkeyProfiles.Count -eq 0 -or
        $Policy.Contains('passkeyProfiles@odata.nextLink')) {
        throw 'Passkey profiles are absent or incomplete. Do not opt in automatically; see the operator guide.'
    }
    Assert-Guid $Policy.defaultPasskeyProfile 'Default passkey profile ID'
    $ids = @{}
    foreach ($profile in $Policy.passkeyProfiles) {
        Assert-Guid $profile.id 'Passkey profile ID'
        if ($ids.ContainsKey($profile.id)) { throw 'Duplicate passkey profile ID.' }
        $ids[$profile.id] = $true
    }
    if (-not $ids.ContainsKey($Policy.defaultPasskeyProfile)) { throw 'Default passkey profile is missing from the collection.' }
    foreach ($target in $Policy.includeTargets) {
        foreach ($id in $target.allowedPasskeyProfiles) {
            if (-not $ids.ContainsKey($id)) { throw "Target references missing passkey profile $id." }
        }
    }
    $matches = @()
    foreach ($expected in $Definition.profiles) {
        $found = @($Policy.passkeyProfiles | Where-Object { $_.name -eq $expected.name })
        if ($found.Count -ne 1) {
            throw "Expected one pre-created passkey profile named '$($expected.name)'; found $($found.Count). Create it in Entra before retrying."
        }
        $profile = $found[0]
        Assert-Keys $profile @('id', 'name', 'passkeyTypes', 'attestationEnforcement', 'keyRestrictions') @('@odata.type') 'Passkey profile'
        Assert-Keys $profile.keyRestrictions @('isEnforced', 'enforcementType', 'aaGuids') @('@odata.type') 'Passkey key restrictions'
        $actual = [ordered]@{
            name = $profile.name
            passkeyTypes = $profile.passkeyTypes
            attestationEnforcement = $profile.attestationEnforcement
            keyRestrictions = [ordered]@{
                isEnforced = $profile.keyRestrictions.isEnforced
                enforcementType = $profile.keyRestrictions.enforcementType
                aaGuids = @($profile.keyRestrictions.aaGuids | Sort-Object)
            }
        }
        $expectedComparable = [ordered]@{
            name = $expected.name
            passkeyTypes = $expected.passkeyTypes
            attestationEnforcement = $expected.attestationEnforcement
            keyRestrictions = [ordered]@{
                isEnforced = $expected.keyRestrictions.isEnforced
                enforcementType = $expected.keyRestrictions.enforcementType
                aaGuids = @($expected.keyRestrictions.aaGuids | Sort-Object)
            }
        }
        if (-not (Compare-ObjectJson $actual $expectedComparable)) { throw "Profile '$($expected.name)' differs from the reviewed definition." }
        if ($profile.id -eq $Policy.defaultPasskeyProfile) { throw 'The default profile cannot be reused as a dedicated pilot profile.' }
        $matches += $profile.id
    }
    return ,$matches
}

foreach ($pair in @(@($TenantId, 'TenantId'), @($PasskeyGroupId, 'PasskeyGroupId'), @($TapGroupId, 'TapGroupId'))) {
    Assert-Guid $pair[0] $pair[1]
}
foreach ($name in @('New-GraphGETRequest', 'New-GraphPOSTRequest')) {
    if (-not (Get-Command $name -CommandType Function, Cmdlet -ErrorAction SilentlyContinue)) {
        throw "Missing $name. Run in an initialized, authenticated CIPP backend session."
    }
}
$definition = Get-Content -LiteralPath $TemplatePath -Raw | ConvertFrom-Json -AsHashtable -Depth 30
Assert-Keys $definition @('profiles') @() 'Definition'
if ($definition.profiles -isnot [array] -or $definition.profiles.Count -ne 2) { throw 'Definition must contain exactly two profiles.' }
foreach ($profile in $definition.profiles) {
    Assert-Keys $profile @('name', 'passkeyTypes', 'attestationEnforcement', 'keyRestrictions') @() 'Profile definition'
    Assert-Keys $profile.keyRestrictions @('isEnforced', 'enforcementType', 'aaGuids') @() 'Profile definition key restrictions'
    if ([string]::IsNullOrWhiteSpace($profile.name) -or $profile.passkeyTypes -cnotin @('deviceBound', 'synced') -or
        $profile.attestationEnforcement -cnotin @('disabled', 'registrationOnly') -or
        $profile.keyRestrictions.isEnforced -cne $true -or $profile.keyRestrictions.enforcementType -cne 'allow' -or
        $profile.keyRestrictions.aaGuids -isnot [array] -or $profile.keyRestrictions.aaGuids.Count -eq 0) {
        throw 'Invalid profile definition.'
    }
    foreach ($id in $profile.keyRestrictions.aaGuids) { Assert-Guid $id 'Definition AAGUID' }
}
if ($definition.profiles[0].name -eq $definition.profiles[1].name) { throw 'Profile names must be distinct.' }

foreach ($id in @($PasskeyGroupId, $TapGroupId) | Select-Object -Unique) {
    $group = Read-Object "https://graph.microsoft.com/v1.0/groups/$id`?`$select=id,securityEnabled"
    if ($group.id -ine $id -or $group.securityEnabled -cne $true) { throw "Group $id is not a verified security group in tenant $TenantId." }
}
$fido = Read-Object "$root/Fido2"
$tap = Read-Object "$root/TemporaryAccessPass"
Assert-Policy $fido 'Fido2' $PasskeyGroupId
Assert-Policy $tap 'TemporaryAccessPass' $TapGroupId
if ($fido.isSelfServiceRegistrationAllowed -isnot [bool] -or $tap.isUsableOnce -isnot [bool]) {
    throw 'Missing FIDO2 self-service or TAP usage setting.'
}
$profileIds = Get-MatchedProfileIds $fido $definition
$fidoBody = [ordered]@{ '@odata.type' = '#microsoft.graph.fido2AuthenticationMethodConfiguration' }
$tapBody = [ordered]@{ '@odata.type' = '#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration' }
if ($fido.state -eq 'disabled') { $fidoBody.state = 'enabled' }
if (-not $fido.isSelfServiceRegistrationAllowed) { $fidoBody.isSelfServiceRegistrationAllowed = $true }
if ($tap.state -eq 'disabled') { $tapBody.state = 'enabled' }
if ($tap.isUsableOnce) { $tapBody.isUsableOnce = $false }

$fidoTargets = @(ConvertTo-Json -InputObject $fido.includeTargets -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30)
$target = @($fidoTargets | Where-Object { $_.id -eq $PasskeyGroupId })
if ($target.Count -eq 0) {
    $fidoTargets += @{ id = $PasskeyGroupId; targetType = 'group'; isRegistrationRequired = $false; allowedPasskeyProfiles = @($profileIds) }
    $fidoBody.includeTargets = $fidoTargets
} else {
    $missing = @($profileIds | Where-Object { $_ -notin $target[0].allowedPasskeyProfiles })
    if ($missing.Count) {
        $target[0].allowedPasskeyProfiles = @($target[0].allowedPasskeyProfiles) + $missing
        $fidoBody.includeTargets = $fidoTargets
    }
}
if (-not @($tap.includeTargets | Where-Object { $_.id -eq $TapGroupId -or $_.id -eq 'all_users' }).Count) {
    $tapBody.includeTargets = @($tap.includeTargets) + @(@{ id = $TapGroupId; targetType = 'group' })
}
$plans = @(
    @{ name = 'Fido2'; before = $fido; body = $fidoBody },
    @{ name = 'TemporaryAccessPass'; before = $tap; body = $tapBody }
)
Write-Information -InformationAction Continue -MessageData "Tenant $TenantId. Review exclusion overlap and freeze other policy writers. Global changes: FIDO2 self-service=$($fidoBody.Contains('isSelfServiceRegistrationAllowed')); multi-use TAP=$($tapBody.Contains('isUsableOnce'))."
foreach ($plan in $plans) {
    Write-Information -InformationAction Continue -MessageData ("Proposed {0} PATCH: {1}" -f $plan.name, (ConvertTo-Json -InputObject $plan.body -Depth 30 -Compress))
}
if (-not $Apply -or $WhatIfPreference) {
    if ($WhatIfPreference) { $null = $PSCmdlet.ShouldProcess($TenantId, 'Apply proposed authentication method changes') }
    return
}
if (@($plans | Where-Object { $_.body.Count -gt 1 }).Count -and -not $AcknowledgeChangeFreeze) {
    throw 'Apply requires -AcknowledgeChangeFreeze for competing policy writers.'
}
if ($fidoBody.Contains('isSelfServiceRegistrationAllowed') -and -not $AcknowledgeSelfServiceTenantWide) {
    throw 'Apply requires -AcknowledgeSelfServiceTenantWide.'
}
if ($tapBody.Contains('isUsableOnce') -and -not $AcknowledgeMultiUseTapTenantWide) {
    throw 'Apply requires -AcknowledgeMultiUseTapTenantWide.'
}
$completed = @()
foreach ($plan in $plans) {
    if ($plan.body.Count -le 1) { continue }
    if (-not $PSCmdlet.ShouldProcess("$TenantId : $($plan.name)", 'Apply reviewed authentication method changes')) {
        Write-Warning "Stopped before $($plan.name). Confirmed updates: $(if ($completed.Count) { $completed -join ', ' } else { 'none' })."
        return
    }
    try {
        $current = Read-Object "$root/$($plan.name)"
        if (-not (Compare-ObjectJson $current $plan.before)) { throw 'Policy changed since preflight; retry after reviewing the new state.' }
        $null = New-GraphPOSTRequest -uri "$root/$($plan.name)" -tenantid $TenantId -AsApp $true -type PATCH -body (
            ConvertTo-Json -InputObject $plan.body -Depth 30 -Compress
        ) -maxRetries 1 -ScheduleRetry $false -ErrorAction Stop
        $expected = ConvertTo-Json -InputObject $plan.before -Depth 50 | ConvertFrom-Json -AsHashtable -Depth 50
        foreach ($key in $plan.body.Keys) { if ($key -ne '@odata.type') { $expected[$key] = $plan.body[$key] } }
        $after = Read-Object "$root/$($plan.name)"
        Assert-Policy $after $plan.name $(if ($plan.name -eq 'Fido2') { $PasskeyGroupId } else { $TapGroupId })
        if ($plan.name -eq 'Fido2') { $null = Get-MatchedProfileIds $after $definition }
        if (-not (Compare-ObjectJson $expected $after)) { throw 'Read-back differs from the proposed policy or preserved settings.' }
        $completed += $plan.name
    } catch {
        $done = if ($completed.Count) { $completed -join ', ' } else { 'none' }
        throw "Tenant ${TenantId}: $($plan.name) failed or could not be verified; confirmed updates: $done. Inspect both policies before retrying; no rollback was attempted. $($_.Exception.Message)"
    }
}
[pscustomobject]@{ TenantId = $TenantId; Updated = @($completed); Status = 'Verified' }
