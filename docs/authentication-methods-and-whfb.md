# Authentication methods and WHfB pilot preparation

These are separate from AS-001: an authentication strength does not enable
methods, issue TAPs, or provision Windows Hello for Business (WHfB). No tenant
has been accessed or changed. Test in an explicitly authorized test tenant before
production; offline tests do not establish CIPP/Graph compatibility.

## Passkey profiles and TAP

`AuthenticationMethods\AM-001-Passkeys-TAP.json` is a repository-specific
definition, not a CIPP import. The runner currently **does not create profiles**:
the Graph profile-creation and collection-replacement contract has not been
verified sufficiently to safely automate creation. It requires the following
profiles to exist already, with unique names and exactly matching settings:

| Name | Type | Attestation | Key restriction: allow |
| --- | --- | --- | --- |
| `CIPP AS-001 Authenticator` | Device-bound | Registration only | `de1e552d-db1d-4423-a619-566b625cdc84`, `90a3ccdf-635c-4729-a248-9b709135078f` |
| `CIPP AS-001 1Password` | Synced | Disabled | `bada5566-a7aa-401f-bd96-45619a55120d` |

After separate authorization, an Authentication Policy Administrator can create
them in Entra ID > Security > Authentication methods > Policies > Passkey
(FIDO2) > Configure. Passkey profiles require opt-in; **opting in cannot be
undone**. Review that decision separately; the runner never opts in. Microsoft
currently documents a limit of three profiles including the default, and a
20-KB policy limit. Do not remove existing profiles to make room. Preserve
existing targets and the default profile; inspect the effective policy before
and after creating profiles.

Synced 1Password passkeys do not support attestation. Without attestation, an
AAGUID is a policy guide, not proof of provider or managed vault. Registration
attestation for Authenticator is a separate profile setting. Existing profile
associations can also allow other credentials, and exclusions take precedence.
Review all overlapping group membership and existing profiles, and verify
independent account/vault recovery. AS-001 has its own AAGUID restriction.

`scripts\Invoke-CIPPAuthenticationMethods.ps1` uses the existing CIPP backend
Graph helpers in one explicitly authorized public-cloud tenant. The executing
identity needs `Policy.Read.AuthenticationMethod` to inspect, or
`Policy.ReadWrite.AuthenticationMethod` to apply, and a group-read permission
that returns `id` and `securityEnabled` (for example `Group.Read.All`). Confirm
the current Graph permission requirements and CIPP tenant authorization on the
installed build. It does not initialize CIPP or obtain credentials; CIPP Custom
Tests and Graph Explorer are not a write execution route.

Use explicit tenant-local **user security group** GUIDs for both methods. Inspect
group membership, nested memberships, exclusions, all-users coverage, existing
methods and CIPP standards first. The runner checks group identity and directly
excluded targets, not transitive membership or effective user eligibility.

```powershell
$TenantId = '<tenant-guid>'
$PasskeyGroupId = '<pilot-user-security-group-guid>'
$TapGroupId = '<pilot-user-security-group-guid>'

# Read-only; prints proposed complete PATCHes.
.\scripts\Invoke-CIPPAuthenticationMethods.ps1 -TenantId $TenantId `
  -PasskeyGroupId $PasskeyGroupId -TapGroupId $TapGroupId

.\scripts\Invoke-CIPPAuthenticationMethods.ps1 -TenantId $TenantId `
  -PasskeyGroupId $PasskeyGroupId -TapGroupId $TapGroupId -Apply -WhatIf

# After independent tenant approval and review of the printed changes:
.\scripts\Invoke-CIPPAuthenticationMethods.ps1 -TenantId $TenantId `
  -PasskeyGroupId $PasskeyGroupId -TapGroupId $TapGroupId -Apply `
  -AcknowledgeChangeFreeze -AcknowledgeSelfServiceTenantWide `
  -AcknowledgeMultiUseTapTenantWide
```

The two global acknowledgments are required only if the corresponding change is
needed. Enabling FIDO2 self-service registration changes a **tenant-wide**
setting. Setting TAP `isUsableOnce` to `false` allows creation of both one-time
and reusable TAPs **tenant-wide**, including existing targets outside the
pilot. This does not create, deliver, or revoke a TAP and leaves TAP lifetime
and length settings unchanged. The change-freeze acknowledgment is required for
any write.

The runner adds pilot targets or profile associations without intentionally
removing existing ones. It refuses to enable a disabled method with other
existing includes; refuses FIDO2 all-users targeting rather than risk changing
overlapping profile scope; and fails on missing, incomplete, unrecognized or
conflicting target/profile data. It requires matching pre-created profiles,
never modifies the default or profile collection, and does not issue TAPs or
change Conditional Access. Preview both proposed PATCHes before applying.

Before applying, save complete private policy snapshots and document the
existing targets, exclusions, profile associations, global settings, and
standards owners. Freeze other administrators and automated CIPP standards for
the duration. The runner re-reads immediately before each PATCH but cannot
guarantee atomicity against concurrent writes. It verifies read-back and stops
on the first failure. A timeout or verification error may mean a write applied;
inspect both policies before retrying. It never automatically rolls back over
intervening changes. Restore only reviewed values under a separate approved
change, preserving any later legitimate edits, then verify actual effective
settings. CIPP's Authentication Methods group action replaces include targets;
its default-profile standard can change existing users. Do not use either as an
assumed additive fallback.

## Separate Intune WHfB pilot

`IntuneTemplate\ed17be06-9633-4dcc-a749-f4add28cd98b.IntuneTemplate.json`
uses the CIPP Settings Catalog wrapper. Its two device settings enable WHfB
provisioning and allow biometrics. They do not require biometrics. The payload
contains no assignments, PIN complexity, TPM, cloud-trust or hybrid settings.
Leaving PIN settings unconfigured does not remove existing policy or Windows
defaults. The `{tenantid}` in the Settings Catalog definition ID is a catalog
placeholder, not a tenant GUID to replace in this file.

The wrapper follows [CIPP's own catalog example](https://github.com/CyberDrain/CIPP/blob/main/backend/Config/b79d0123-3105-4c5d-9f15-62cc7a7eb7e1.IntuneTemplate.json);
the two definition IDs and choices are present in a [published Intune policy
example](https://github.com/madhuperera/Intune/blob/main/Windows/Configurations/WIN-SEC-D-EnableWindowsHelloForBusinessWithCloudTrust-01.json).
Import and deployment have **not** been validated on an installed CIPP build
or tenant. Check the template in CIPP's catalog and use **Validate Template**
with the intended tenant; resolve all warnings about unavailable settings before
deployment. If import or validation fails, do not claim the JSON is deployable:
create it in CIPP **Policy Templates > Create New Template**, select Windows 10
and later / MDM / Settings Catalog, and add the device **Use Windows Hello for
Business** and **Use biometrics** settings with enabled values. Validate before
saving. Use the actual setting labels/IDs in the tenant catalog.

For an authorized cloud-only Entra-joined pilot, deploy to **one tenant** and
choose **Assign to Custom Group**, selecting an explicit pilot **device security
group**. Do not assign All Devices or All Users. CIPP matches policies by name
and may overwrite a same-name Settings Catalog policy, removing settings absent
from the template; assignments are added, not replaced. Before deploying, ensure
the name does not collide and inspect any existing assignments. Do not alter the
tenant-wide WHfB enrollment policy, which applies to all enrolling devices.

Review conflicting enrollment, Settings Catalog, Account protection, security
baseline, user/device and GPO settings, and the tenant's effective policy
precedence. Verify Intune licensing and permissions, supported Entra-joined
Windows version, compatible TPM and biometric hardware, registration and
recovery. Check per-device Intune policy and conflict status, then test actual
WHfB PIN provisioning, biometric enrollment/sign-in on supported hardware,
passkey registration, both TAP issuance/use modes and emergency access under
all applicable CA policies. Remove only the pilot assignment or policy under a
separately approved rollback; verify resulting effective settings and avoid
disturbing other assignments or controls.

## References

- [Graph FIDO2 update](https://learn.microsoft.com/en-us/graph/api/fido2authenticationmethodconfiguration-update?view=graph-rest-1.0)
- [Graph TAP configuration](https://learn.microsoft.com/en-us/graph/api/resources/temporaryaccesspassauthenticationmethodconfiguration?view=graph-rest-1.0)
- [Microsoft passkey profiles and attestation](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2)
- [CIPP Settings Catalog editor](https://docs.cipp.app/user-documentation/endpoint/mem/list-templates/add)
- [CIPP configuration deployment and assignment](https://docs.cipp.app/user-documentation/endpoint/mem/list-policies)
- [WHfB configuration and precedence](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/configure)
- [WHfB cloud-only deployment](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/deploy/cloud-only)
