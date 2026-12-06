# Conditional Access baseline

| Policy | Persona | What it does | Why | License |
| --- | --- | --- | --- | --- |
| `CA001-Admins-RequirePhishingResistantMFA` | Admins | Requires the built-in Phishing-resistant MFA authentication strength for all resources. | Protects privileged sign-ins from credential phishing. | Entra ID P1 |
| `CA002-Admins-RequireReauthenticationEveryFourHours` | Admins | Configures a four-hour sign-in frequency for all resources. | Limits the time privileged sessions can continue before reauthentication is required. | Entra ID P1 |
| `CA003-Admins-NeverPersistBrowserSession` | Admins | Sets the persistent browser session mode to `never`. | Limits privileged browser session persistence across restarts. | Entra ID P1 |
| `CA004-Admins-RequireCompliantOrHybridJoinedDevice` | Admins | Requires a compliant device or a Microsoft Entra hybrid joined device. | Restricts privileged access to devices meeting one of the organization's device requirements. | Entra ID P1 |
| `CA005-Users-BlockLegacyAuthentication` | All users | Blocks `exchangeActiveSync` and `other` legacy clients. | Prevents use of protocols that cannot satisfy modern authentication controls. | Entra ID P1 |
| `CA006-Users-RequireMFA` | All users | Requires MFA for all resources. | Reduces the impact of stolen passwords. | Entra ID P1 |
| `CA007-Guests-RequireMFA` | Guests and external users | Requires MFA for `GuestsOrExternalUsers`. | Maintains an explicit MFA requirement for external access. | Entra ID P1 |
| `CA008-Users-BlockDeviceCodeFlow` | All users | Blocks the `deviceCodeFlow` transfer method. | Reduces exposure to device-code phishing. | Entra ID P1 |
| `CA009-Users-RequirePasswordChangeForHighUserRisk` | All users | Requires both MFA and password change at high user risk. | Lets users remediate suspected credential compromise after verifying their identity. | Entra ID P2 |
| `CA010-Users-RequireMFAForElevatedSignInRisk` | All users | Requires MFA at medium or high sign-in risk. | Adds verification to risky sign-in attempts. | Entra ID P2 |
| `CA011-WorkloadIdentities-BlockOutsideTrustedLocation` | Workload identities | Blocks eligible service principals in this tenant outside the configured named location. | Limits token requests to expected network egress. | Workload Identities Premium |
| `CA012-Users-RequireMFAToRegisterSecurityInfo` | All users | Requires MFA for `urn:user:registersecurityinfo`. | Protects authentication method enrollment against account takeover. | Entra ID P1 |

The Admins policies use the 13 directory-role template IDs stored in their JSON files. All-users targeting includes B2B guests, so guest sign-ins can match the Users policies as well as `CA007`. [User and workload assignments](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-users-groups)

Every source policy records the `{{BreakGlassGroupId}}` exclusion. For `CA011`, the source sets user targeting to `None` and the publisher sends the workload assignment. Emergency user accounts are outside that policy's evaluation scope. The workload policy uses `{{TrustedLocationId}}` as a named-location object ID and applies to eligible single-tenant service principals. [Workload identity Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity)

All 12 policies ship in report-only state. The registration policy targets a user action, so validate enrollment in a scoped enforcement pilot. For risk-based password change, check that targeted users can complete MFA and self-service password reset. [Report-only evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only), [Risk-based Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview)
