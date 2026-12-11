#requires -Version 7.0
$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot '..\scripts\Invoke-CIPPAuthenticationMethods.ps1'
$template = Get-Content -Raw (Join-Path $PSScriptRoot '..\AuthenticationMethods\AM-001-Passkeys-TAP.json') | ConvertFrom-Json -AsHashtable
$tenant = '11111111-1111-4111-8111-111111111111'
$passkeyGroup = '22222222-2222-4222-8222-222222222222'
$tapGroup = '33333333-3333-4333-8333-333333333333'
$otherGroup = '44444444-4444-4444-8444-444444444444'
$defaultId = '55555555-5555-4555-8555-555555555555'
$authId = '66666666-6666-4666-8666-666666666666'
$passwordId = '77777777-7777-4777-8777-777777777777'
$root = 'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations'
$passed = 0

function Copy-Data($Value) {
    ConvertTo-Json -InputObject $Value -Depth 40 | ConvertFrom-Json -AsHashtable -Depth 40
}
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    $script:passed++
}
function Assert-Rejected([scriptblock]$Action, [string]$Expected) {
    $errorText = $null
    try { $null = & $Action } catch { $errorText = $_.Exception.Message }
    Assert-True ($errorText -like "*$Expected*") "Expected '$Expected', got '$errorText'."
}
function Reset-Scenario {
    $profiles = @(
        @{ id = $defaultId; name = 'Default'; passkeyTypes = 'deviceBound'; attestationEnforcement = 'disabled'
           keyRestrictions = @{ isEnforced = $false; enforcementType = 'allow'; aaGuids = @() } },
        (Copy-Data $template.profiles[0]),
        (Copy-Data $template.profiles[1])
    )
    $profiles[1].id = $authId
    $profiles[2].id = $passwordId
    $global:MethodTest = @{
        Fido2 = @{
            id = 'Fido2'; state = 'enabled'; defaultPasskeyProfile = $defaultId
            isSelfServiceRegistrationAllowed = $false; isAttestationEnforced = $false
            keyRestrictions = @{ isEnforced = $false; enforcementType = 'allow'; aaGuids = @() }
            passkeyProfiles = $profiles
            includeTargets = @(@{ id = $otherGroup; targetType = 'group'; isRegistrationRequired = $false; allowedPasskeyProfiles = @($defaultId) })
            excludeTargets = @(@{ id = '88888888-8888-4888-8888-888888888888'; targetType = 'group' })
        }
        TemporaryAccessPass = @{
            id = 'TemporaryAccessPass'; state = 'enabled'; isUsableOnce = $true
            defaultLength = 12; defaultLifetimeInMinutes = 90; minimumLifetimeInMinutes = 30; maximumLifetimeInMinutes = 480
            includeTargets = @(@{ id = $otherGroup; targetType = 'group'; isRegistrationRequired = $false })
            excludeTargets = @()
        }
        Writes = @(); Reads = @{}; FailWrite = ''; DriftOnSecondRead = ''; Mismatch = ''
    }
}
function New-GraphGETRequest {
    param($uri, $tenantid, $AsApp, $noPagination, [switch]$SkipValueExtraction)
    if ($tenantid -ne $tenant -or -not $AsApp -or -not $noPagination -or -not $SkipValueExtraction) { throw 'Incorrect GET arguments' }
    if ($uri -like 'https://graph.microsoft.com/v1.0/groups/*') {
        $id = ($uri -split '/groups/')[1] -split '\?' | Select-Object -First 1
        return @{ id = $id; securityEnabled = $true }
    }
    $name = $uri.Substring($root.Length + 1)
    if ($name -notin @('Fido2', 'TemporaryAccessPass')) { throw "Unexpected GET $uri" }
    if (-not $global:MethodTest.Reads.ContainsKey($name)) { $global:MethodTest.Reads[$name] = 0 }
    $global:MethodTest.Reads[$name]++
    $item = Copy-Data $global:MethodTest[$name]
    if ($global:MethodTest.DriftOnSecondRead -eq $name -and $global:MethodTest.Reads[$name] -eq 2) { $item.state = 'disabled' }
    if ($global:MethodTest.Mismatch -eq $name -and $global:MethodTest.Reads[$name] -ge 3) { $item.isSelfServiceRegistrationAllowed = $false }
    return $item
}
function New-GraphPOSTRequest {
    param($uri, $tenantid, $AsApp, $type, $body, $maxRetries, $ScheduleRetry)
    $name = $uri.Substring($root.Length + 1)
    if ($tenantid -ne $tenant -or -not $AsApp -or $type -ne 'PATCH' -or $maxRetries -ne 1 -or $ScheduleRetry) {
        throw 'Incorrect PATCH arguments'
    }
    if ($global:MethodTest.FailWrite -eq $name) { throw 'Simulated failure' }
    $patch = $body | ConvertFrom-Json -AsHashtable
    $global:MethodTest.Writes += $name
    foreach ($key in $patch.Keys) {
        if ($key -ne '@odata.type') { $global:MethodTest[$name][$key] = $patch[$key] }
    }
}
function Invoke-Runner([hashtable]$Options = @{}) {
    & $runner -TenantId $tenant -PasskeyGroupId $passkeyGroup -TapGroupId $tapGroup @Options
}
$approved = @{ Apply = $true; Confirm = $false; AcknowledgeChangeFreeze = $true
    AcknowledgeSelfServiceTenantWide = $true; AcknowledgeMultiUseTapTenantWide = $true }

Reset-Scenario
$null = Invoke-Runner
$null = Invoke-Runner @{ Apply = $true; WhatIf = $true }
Assert-True ($global:MethodTest.Writes.Count -eq 0) 'Preview and WhatIf must not write.'
Assert-Rejected { Invoke-Runner @{ Apply = $true; Confirm = $false } } 'AcknowledgeChangeFreeze'
Assert-Rejected { Invoke-Runner @{ Apply = $true; Confirm = $false; AcknowledgeChangeFreeze = $true } } 'AcknowledgeSelfServiceTenantWide'
Assert-Rejected { Invoke-Runner @{ Apply = $true; Confirm = $false; AcknowledgeChangeFreeze = $true; AcknowledgeSelfServiceTenantWide = $true } } 'AcknowledgeMultiUseTapTenantWide'
Assert-True ($global:MethodTest.Writes.Count -eq 0) 'All acknowledgments must be checked before either write.'

Reset-Scenario
$result = Invoke-Runner $approved
Assert-True ($result.Status -eq 'Verified' -and $global:MethodTest.Writes.Count -eq 2) 'Apply must verify both writes.'
Assert-True ($global:MethodTest.Fido2.includeTargets.Count -eq 2 -and $global:MethodTest.Fido2.includeTargets[0].allowedPasskeyProfiles[0] -eq $defaultId) 'Existing target and default association must survive.'
Assert-True ($global:MethodTest.Fido2.passkeyProfiles.Count -eq 3 -and $global:MethodTest.Fido2.defaultPasskeyProfile -eq $defaultId) 'Existing profiles must survive.'
Assert-True ($global:MethodTest.Fido2.excludeTargets[0].id -eq '88888888-8888-4888-8888-888888888888') 'Existing exclusions must survive.'
Assert-True ($global:MethodTest.TemporaryAccessPass.defaultLength -eq 12 -and $global:MethodTest.TemporaryAccessPass.defaultLifetimeInMinutes -eq 90 -and -not $global:MethodTest.TemporaryAccessPass.isUsableOnce) 'TAP settings must survive while allowing both usage modes.'
$null = Invoke-Runner $approved
Assert-True ($global:MethodTest.Writes.Count -eq 2) 'A second invocation must be idempotent.'

Reset-Scenario
$global:MethodTest.Fido2.state = 'disabled'
$global:MethodTest.Fido2.includeTargets = @()
$global:MethodTest.TemporaryAccessPass.state = 'disabled'
$global:MethodTest.TemporaryAccessPass.includeTargets = @()
$null = Invoke-Runner $approved
Assert-True ($global:MethodTest.Fido2.state -eq 'enabled' -and $global:MethodTest.Fido2.includeTargets.Count -eq 1 -and $global:MethodTest.TemporaryAccessPass.state -eq 'enabled' -and $global:MethodTest.TemporaryAccessPass.includeTargets.Count -eq 1) 'Disabled methods without existing targets must be enabled only for the pilot.'

Reset-Scenario
$global:MethodTest.Fido2.includeTargets += @{ id = $passkeyGroup; targetType = 'group'; isRegistrationRequired = $true; allowedPasskeyProfiles = @($defaultId) }
$null = Invoke-Runner $approved
$existing = @($global:MethodTest.Fido2.includeTargets | Where-Object id -eq $passkeyGroup)[0]
Assert-True ($existing.isRegistrationRequired -and $existing.allowedPasskeyProfiles.Count -eq 3 -and $existing.allowedPasskeyProfiles -contains $defaultId) 'Existing pilot target associations and settings must survive.'

Reset-Scenario
$global:MethodTest.Fido2.passkeyProfiles = @($global:MethodTest.Fido2.passkeyProfiles[0])
Assert-Rejected { Invoke-Runner $approved } 'pre-created'
Assert-True ($global:MethodTest.Writes.Count -eq 0) 'Missing profiles must not trigger writes.'
Reset-Scenario
$global:MethodTest.Fido2.passkeyProfiles[1].keyRestrictions.isEnforced = $false
Assert-Rejected { Invoke-Runner $approved } 'differs'
Reset-Scenario
$global:MethodTest.Fido2.state = 'disabled'
Assert-Rejected { Invoke-Runner $approved } 'beyond the pilot'
Reset-Scenario
$global:MethodTest.Fido2.includeTargets[0].id = 'all_users'
Assert-Rejected { Invoke-Runner $approved } 'all-users'
Reset-Scenario
$global:MethodTest.TemporaryAccessPass.excludeTargets = @(@{ id = $tapGroup; targetType = 'group' })
Assert-Rejected { Invoke-Runner $approved } 'excludes'
Reset-Scenario
$global:MethodTest.Fido2.includeTargets[0].unexpected = 'unknown'
Assert-Rejected { Invoke-Runner $approved } 'unsupported field'
Reset-Scenario
$global:MethodTest.Fido2['includeTargets@odata.nextLink'] = 'next'
Assert-Rejected { Invoke-Runner $approved } 'incomplete'
Reset-Scenario
$global:MethodTest.DriftOnSecondRead = 'Fido2'
Assert-Rejected { Invoke-Runner $approved } 'changed since preflight'
Assert-True ($global:MethodTest.Writes.Count -eq 0) 'Drift must block the write.'
Reset-Scenario
$global:MethodTest.FailWrite = 'TemporaryAccessPass'
Assert-Rejected { Invoke-Runner $approved } 'confirmed updates: Fido2'
Assert-True ($global:MethodTest.Writes.Count -eq 1) 'Partial failures must not roll back the completed method.'
Reset-Scenario
$global:MethodTest.Mismatch = 'Fido2'
Assert-Rejected { Invoke-Runner $approved } 'Read-back differs'
Assert-True ($global:MethodTest.Writes.Count -eq 1) 'Read-back failure must stop subsequent writes.'
Assert-Rejected { & $runner -TenantId 'all_tenants' -PasskeyGroupId $passkeyGroup -TapGroupId $tapGroup } 'TenantId'

$intunePath = Join-Path $PSScriptRoot '..\IntuneTemplate\ed17be06-9633-4dcc-a749-f4add28cd98b.IntuneTemplate.json'
$intune = Get-Content -Raw $intunePath | ConvertFrom-Json -AsHashtable
$policy = $intune.RAWJson | ConvertFrom-Json -AsHashtable
$biometrics = $policy.settings[0].settingInstance
$provisioning = $policy.settings[1].settingInstance.groupSettingCollectionValue[0].children
Assert-True ($intune.Type -ceq 'Catalog' -and $intune.GUID -eq (Split-Path $intunePath -Leaf) -and $policy.platforms -eq 'windows10' -and $policy.technologies -eq 'mdm') 'Intune wrapper and platform must use the CIPP catalog shape.'
Assert-True ($policy.settings.Count -eq 2 -and $provisioning.Count -eq 1 -and -not $policy.Contains('assignments')) 'Intune payload must contain only two assignment-free settings.'
Assert-True ($biometrics.settingDefinitionId -eq 'device_vendor_msft_passportforwork_biometrics_usebiometrics' -and $biometrics.choiceSettingValue.value -eq 'device_vendor_msft_passportforwork_biometrics_usebiometrics_true') 'Biometrics must be permitted.'
Assert-True ($provisioning[0].settingDefinitionId -eq 'device_vendor_msft_passportforwork_{tenantid}_policies_usepassportforwork' -and $provisioning[0].choiceSettingValue.value -eq 'device_vendor_msft_passportforwork_{tenantid}_policies_usepassportforwork_true') 'WHfB provisioning must be enabled.'
Assert-True ($intune.RAWJson -notmatch 'pincomplexity|requiresecuritydevice|usecloudtrustforonpremauth|assignments') 'PIN, TPM, cloud trust and assignment must be absent.'
Write-Host "Passed $passed authentication methods and Intune template assertions."
