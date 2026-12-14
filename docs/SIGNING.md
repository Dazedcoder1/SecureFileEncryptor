# Signing the Windows and macOS downloads

Unsigned apps make Windows show "Windows protected your PC" and make macOS refuse to open the app until the user goes into System Settings. Signing fixes that, and lets people check the download really came from this project.

The build workflow (`.github/workflows/build.yml`) signs the downloads when the secrets below are set, and builds them unsigned, exactly as before, when they are not. Nothing else changes: the apps, the file format and the Android APK signing stay the same.

What gets signed:

- **Windows:** `SecureFileEncryptor.exe` (also inside the portable `.zip`) and `SecureFileEncryptor-Setup-<version>.exe`, with a SHA-256 signature and a timestamp, so they stay valid after the certificate expires.
- **macOS:** every binary inside `Secure File Encryptor Pro.app` and the app itself, with Apple's hardened runtime. With the Apple API key set, the app is also notarized and the ticket is stapled to it, so it opens without a warning even offline.
- **Linux:** not signed. Item 11 adds checksums and build attestations for every download.

## What to get, and what it costs

Prices are what each company's site showed in December 2026. Check them before you buy.

### Windows: pick one

| | Microsoft Artifact Signing | SSL.com IV code signing + eSigner |
|---|---|---|
| Who can use it | Companies in the US, Canada, EU, UK and a few other countries; **individuals only in the US or Canada** | Individuals and companies, worldwide (photo ID needed, no company required) |
| Cost | About US$9.99 a month (Basic plan, 5,000 signatures) | Certificate US$129 for 1 year (less a year on longer terms), plus eSigner cloud signing from US$20 a month for 20 signatures |
| Per release | 2 signatures | 2 signatures |
| Secrets | `AZURE_*` (below) | `ES_*` (below) |

If you are not a company and not in the US or Canada, SSL.com is the one that will verify you. If both sets of secrets are present, the workflow uses Microsoft's.

Either way, Windows SmartScreen may still warn for the first downloads of a new certificate until it has built up a reputation; the warning then names you as the publisher instead of "Unknown publisher".

A free route exists for open-source projects: [SignPath Foundation](https://signpath.org/). It needs an OSI-approved licence (this repository has none yet), a code-signing policy page, and the downloads would name "SignPath Foundation" as the publisher. It is not wired in; ask if you want it.

### macOS

- **Apple Developer Program:** US$99 a year, for a person or a company. It gives you the *Developer ID Application* certificate (for signing apps outside the App Store) and notarization.

## Secrets to create

Add each one in GitHub: **Settings → Secrets and variables → Actions → New repository secret**. Names must match exactly. Never send these values to anyone, me included; GitHub keeps them hidden in logs.

### Windows, Microsoft Artifact Signing

Create an Artifact Signing account and a *Public Trust* certificate profile in the Azure portal (Microsoft's quickstart: https://learn.microsoft.com/azure/artifact-signing/quickstart). Then make an app registration in Microsoft Entra ID with a client secret, and give it the *Certificate Profile Signer* role on that certificate profile.

| Secret | What goes in it |
|---|---|
| `AZURE_TENANT_ID` | Directory (tenant) ID of the app registration |
| `AZURE_CLIENT_ID` | Application (client) ID of the app registration |
| `AZURE_CLIENT_SECRET` | The client secret's value |
| `AZURE_SIGNING_ENDPOINT` | Your account's region endpoint, for example `https://eus.codesigning.azure.net` |
| `AZURE_SIGNING_ACCOUNT` | The Artifact Signing account name |
| `AZURE_CERT_PROFILE` | The certificate profile name |

### Windows, SSL.com eSigner

Buy an *IV* (individual) or *OV* (company) code signing certificate with eSigner cloud signing, finish the identity check, and turn on automated signing for it (SSL.com's guide: https://www.ssl.com/guide/esigner-pricing-for-code-signing/ and https://github.com/SSLcom/esigner-codesign).

| Secret | What goes in it |
|---|---|
| `ES_USERNAME` | Your SSL.com account user name |
| `ES_PASSWORD` | Your SSL.com account password |
| `ES_CREDENTIAL_ID` | The eSigner credential ID shown on the certificate's order page |
| `ES_TOTP_SECRET` | The eSigner OTP secret (the text behind the QR code shown when you set up the signing PIN) |

### macOS

1. In your Apple Developer account, create a **Developer ID Application** certificate. Download it and open it on a Mac so it lands in Keychain Access.
2. In Keychain Access, right-click the certificate (with its private key) → *Export* → `.p12`, and set an export password.
3. In App Store Connect → *Users and Access* → *Integrations* → *Team Keys*, create a key with *Developer* access and download the `AuthKey_XXXXXXXXXX.p8` file (it can be downloaded once).

| Secret | What goes in it |
|---|---|
| `MACOS_CERT_P12_BASE64` | The `.p12` file as base64: `base64 -i DeveloperID.p12 \| pbcopy`, then paste |
| `MACOS_CERT_PASSWORD` | The export password from step 2 |
| `APPLE_API_KEY_P8` | The whole text of the `.p8` file, including the `BEGIN` and `END` lines |
| `APPLE_API_KEY_ID` | The key ID (the `XXXXXXXXXX` in the file name) |
| `APPLE_API_ISSUER_ID` | The issuer ID shown above the keys list |

With only the two `MACOS_CERT_*` secrets, the app is signed but not notarized, and macOS still warns on first open.

## Trying it

After adding secrets, run **Actions → Build apps → Run workflow** on `main`. The run's summary shows a *Code signing* notice for anything skipped or only partly set up (it names the missing secrets, never their values). The workflow then checks the result: Windows with `Get-AuthenticodeSignature`, macOS with `codesign --verify` and, when notarized, `spctl`. A wrong certificate or a rejected notarization fails the run instead of publishing unsigned files by surprise.

To check a download yourself:

- **Windows:** right-click the `.exe` → *Properties* → *Digital Signatures*.
- **macOS:** `codesign -dv --verbose=2 "Secure File Encryptor Pro.app"` and `spctl -a -vv "Secure File Encryptor Pro.app"` (shows *Notarized Developer ID*).

## Known limits

- The uninstaller that Inno Setup writes on the user's PC (`unins000.exe`) is not signed. Signing it needs Inno's `SignTool` hook with a local signing tool, which neither cloud service offers in a simple way, so Windows may name an unknown publisher if it asks for permission while uninstalling.
- The Python and Qt libraries inside the Windows app keep their own publishers' signatures (or none); only our `.exe` files are signed.
