#requires -Version 7.0
$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot '..\scripts\Test-CAAuthenticationStrength.ps1'
$root = 'https://graph.microsoft.com/v1.0/policies/authenticationStrengthPolicies'
$tenant = '11111111-1111-4111-8111-111111111111'
$id = '22222222-2222-4222-8222-222222222222'
$passed = 0

function Assert-True {
    param([bool]$Value, [string]$Label)
    if (-not $Value) { throw "FAIL: $Label" }
    $script:passed++
}
function Assert-Rejected {
    param([scriptblock]$Action, [string]$Expected)
    $message = ''
    try { & $Action | Out-Null } catch { $message = $_.Exception.Message }
    Assert-True ($message.Contains($Expected)) "Expected '$Expected', got '$message'"
}
function Reset-Fixture {
    $script:policy = @{ id = $id; displayName = 'Tenant MFA'; policyType = 'custom'; requirementsSatisfied = 'mfa' }
    $script:pages = @{ $root = @{ value = @($script:policy.Clone()) } }
    $global:caStrengthTestState = @{ Policy = $script:policy; Pages = $script:pages; Calls = [Collections.Generic.List[string]]::new() }
}
function New-GraphGETRequest {
    param($uri, $tenantid, $AsApp, $noPagination, [switch]$SkipValueExtraction, $ErrorAction)
    if ($tenantid -ne $tenant -or -not $AsApp -or -not $noPagination -or -not $SkipValueExtraction) {
        throw 'Incorrect tenant/read response contract.'
    }
    $global:caStrengthTestState.Calls.Add($uri)
    if ($uri -eq "$root/$id") { return $global:caStrengthTestState.Policy }
    if (-not $global:caStrengthTestState.Pages.ContainsKey($uri)) { throw 'Unexpected endpoint' }
    return $global:caStrengthTestState.Pages[$uri]
}
function New-GraphPOSTRequest { throw 'A read-only preflight attempted a write.' }

Reset-Fixture
$result = & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom
Assert-True ($result.PolicyId -eq $id -and $result.Status -eq 'ExistingMfaStrengthVerified') 'Existing custom MFA'
Reset-Fixture
$script:policy.policyType = 'builtIn'; $script:pages[$root].value[0].policyType = 'builtIn'
Assert-True ((& $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType builtIn).PolicyId -eq $id) 'Existing built-in MFA'
Reset-Fixture
$script:pages[$root].value = @()
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } 'does not exist'
Reset-Fixture
$next = $root + '?$skiptoken=next'
$script:pages[$root]['@odata.nextLink'] = $next
$duplicate = $script:policy.Clone(); $duplicate.policyType = 'builtIn'
$script:pages[$next] = @{ value = @($duplicate) }
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } 'Duplicate'
Reset-Fixture
$script:pages[$root].value = @()
$script:pages[$root]['@odata.nextLink'] = $next
$script:pages[$next] = @{ value = @($script:policy.Clone()) }
Assert-True ((& $runner -TenantId $tenant -Name 'tenant mfa' -PolicyType custom).PolicyId -eq $id) 'Selection across pages with CIPP name semantics'
foreach ($nextLink in @('https://example.invalid/steal', "$root#fragment", $root)) {
    Reset-Fixture
    $script:pages[$root]['@odata.nextLink'] = $nextLink
    $expected = if ($nextLink -eq $root) { 'Repeated' } else { 'Unsafe' }
    Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } $expected
}
foreach ($classification in @('sfa', 'unknownFutureValue', '', $null)) {
    Reset-Fixture
    $script:policy.requirementsSatisfied = $classification
    Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } 'not classified as MFA'
}
Reset-Fixture
$script:policy.requirementsSatisfied = @('mfa')
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } 'not classified as MFA'
Reset-Fixture
$script:pages[$root].value[0].policyType = @('custom')
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } 'policyType'
Reset-Fixture
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType builtIn } 'policyType'
foreach ($field in @('id', 'displayName', 'policyType')) {
    Reset-Fixture
    $script:policy[$field] = 'mismatched'
    $expected = if ($field -eq 'id') { 'Incomplete' } else { 'changed or mismatched' }
    Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } $expected
}
Reset-Fixture
$script:pages[$root] = @{ unexpected = @() }
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } 'collection response'
Reset-Fixture
$script:pages[$root].value = @(@{ id = 'not-a-guid'; displayName = 'Tenant MFA' })
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } 'Incomplete'
Reset-Fixture
$global:caStrengthTestState.Policy = @{ error = @{ message = 'Failure' } }
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } 'Invalid strength response'
Reset-Fixture
Assert-Rejected { & $runner -TenantId AllTenants -Name 'Tenant MFA' -PolicyType custom } 'explicit'
Assert-Rejected { & $runner -TenantId $tenant -Name '%unresolved%' -PolicyType custom } 'caauthstrengthname'
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType unknown } 'caauthstrengthtype'
Assert-True ($global:caStrengthTestState.Calls.Count -eq 0) 'Invalid inputs rejected before Graph'
Remove-Item Function:\New-GraphGETRequest
Assert-Rejected { & $runner -TenantId $tenant -Name 'Tenant MFA' -PolicyType custom } 'authenticated CIPP backend'
Remove-Variable caStrengthTestState -Scope Global
Write-Output "PASS: $passed read-only strength preflight checks. No tenant calls performed."
