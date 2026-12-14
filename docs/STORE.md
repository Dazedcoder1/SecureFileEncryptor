# Getting into app stores

What this repository has ready for each store, and the steps only the owner can take
(accounts, fees, licence, submitting). Nothing here is submitted automatically.

## First: pick a licence

The repository has no `LICENSE` file yet. F-Droid only takes free software, winget and
Flathub ask for the licence's name, and without a licence nobody else may legally reuse the
code. Add a `LICENSE` file (for example MIT, Apache-2.0 or GPL-3.0-or-later) and use its
[SPDX name](https://spdx.org/licenses/) below where it says `TODO-SPDX-licence` or `--license`.

## Release tags

The store files point at a release's own downloads, so releases need tags like `v2.1.0`
(see "Making a release" in the README). Release 2.0.2 was tagged `Securitythree`, which the
F-Droid update check and the manifest script below don't understand.

## Google Play

**In the repository**

- `fastlane/metadata/android/en-US/`: title, short and full description, what's new for
  version code 20100, the 512 px icon and the 1024 × 500 banner (`scripts/store_images.py`
  draws both). This is the layout `fastlane supply` reads; the text can also be pasted into
  Play Console by hand.
- Phone screenshots: the *Android app* workflow's emulator job takes them from the release
  APK, in light and dark mode, and uploads them as the `play-screenshots` artifact
  (`android/scripts/store_screenshots.py`). Pick 2 to 8 and put them in
  `fastlane/metadata/android/en-US/images/phoneScreenshots/`.

**What you need to do**

1. Make a Play Console developer account: a one-time fee of US$25 and an identity check.
2. New personal accounts must run a **closed test with at least 12 testers who stay opted in
   for 14 days in a row** before the app can go to production. Organisation accounts don't.
3. Build an app bundle with the same key as the GitHub APK (it reads the same `SFE_KEYSTORE_*`
   variables as CI; see android/README.md), from the release tag:
   `cd android && SFE_RELAY_URL=https://sfe-relay.securefileencryptor.workers.dev ./gradlew :app:bundleRelease`.
   The bundle is `android/app/build/outputs/bundle/release/app-release.aab`.
4. Play App Signing: Play signs what it delivers. When you set it up, Play Console offers to
   use **your existing key** (it gives you a tool that encrypts `release.jks` for upload). Choose
   that, and copies from Play and from GitHub update each other. If you let Play make a new
   key instead, the two have different fingerprints and people switching have to uninstall
   first (encrypted files aren't affected either way). This is a one-time choice.
5. Fill in the forms below, add the privacy policy link (roadmap item 14), upload the bundle
   and the store files, and send the app for review.

**Data safety answers** (from what the app does; check them against the current build)

| Question | Answer | Why |
| --- | --- | --- |
| Does your app collect or share any of the required user data types? | **No** | Encrypting and decrypting happen on the phone. Files sent in rooms are end-to-end encrypted, which Play doesn't count as collected. The room server keeps a count of recent attempts per IP address in memory for 10 minutes to limit abuse, and uses it for nothing else, so it isn't location data |
| Is all of the user data collected by your app encrypted in transit? | Yes (only asked if you answer yes above) | Rooms use TLS to the server and AES-256-GCM end to end |
| Do you provide a way for users to request that their data is deleted? | No data is kept | Nothing about the user is stored off the phone |

**Other Play Console forms**

- App access: everything works without signing in.
- Ads: the app has no ads.
- Content rating (IARC questionnaire): category *Utility, Productivity, Communication or
  Other*; no violence, sexual content, language, drugs or gambling. To the question about
  users exchanging content, answer **yes**: rooms let two people send each other files.
- Target audience: I suggest 18 and over, which keeps the app out of the Families programme's
  extra rules. It's your choice.
- News app, government app, financial features, health: no.
- Permissions: only internet access, used by rooms.

## F-Droid

**In the repository**

- `packaging/fdroid/io.github.dazedcoder1.sfe.yml`: draft build recipe. F-Droid builds the
  app from source and signs it with its own key, so its copies also can't update the GitHub
  or Play ones.
- F-Droid reads the store text and pictures from `fastlane/metadata/android/` in this repo.
- The room server address is passed as the Gradle property `sfeRelayUrl`, because F-Droid's
  builders can't set environment variables.

**What you need to do**

1. Add a licence (above) and set `License` in the draft.
2. After the next release tagged `v…`, set `commit` to that tag's full commit hash.
3. Make a GitLab account, fork `gitlab.com/fdroid/fdroiddata`, add the file as
   `metadata/io.github.dazedcoder1.sfe.yml` and open a merge request. F-Droid's reviewers may
   ask questions, for example whether rooms count as depending on a network service.

## Windows: winget

`python scripts/store_manifests.py --tag v2.1.0 --license <SPDX>` writes the three manifest
files to `build/store/winget/manifests/d/Dazedcoder1/SecureFileEncryptor/2.1.0/`, with the
installer's address and SHA-256 taken from the release's `SHA256SUMS`.

**What you need to do:** fork `github.com/microsoft/winget-pkgs`, copy the folder in under
`manifests/`, and open a pull request (each new version is a new pull request; the
`wingetcreate` tool can do this for you). winget accepts installers without a code signature,
but Microsoft Defender SmartScreen may still warn people until roadmap item 10 is done.

## macOS: Homebrew

The same script writes `build/store/homebrew/Casks/secure-file-encryptor.rb`.

Homebrew's main cask list no longer accepts apps that fail Apple's Gatekeeper check, and the
macOS app isn't signed or notarised while roadmap item 10 waits. So publish the cask in your
own tap for now:

1. Make a public repository named `homebrew-tap` under your account.
2. Put the cask in `Casks/secure-file-encryptor.rb` there.
3. People install it with `brew install --cask dazedcoder1/tap/secure-file-encryptor`.

The cask has no `zap` step on purpose: the app's data folder holds private keys, and an
uninstall must never delete them. Once the app is signed and notarised, it can go to
`Homebrew/homebrew-cask` instead.

## Linux: AppImage

The *Build apps* workflow now also makes `SecureFileEncryptor-x86_64.AppImage` and attaches
it to releases. It runs on most distributions without installing:
`chmod +x SecureFileEncryptor-x86_64.AppImage && ./SecureFileEncryptor-x86_64.AppImage`.
The tools that pack it are pinned by version and SHA-256 in `scripts/appimage.py`.

Nothing to submit. Sites like AppImageHub list AppImages if you'd like it found more easily.
The AppStream file `packaging/linux/io.github.dazedcoder1.sfe.metainfo.xml` is also what a
Flathub submission would start from later.

## Checklist of what only you can do

- [ ] Choose a licence and add `LICENSE`
- [ ] Tag the next release `v2.1.0` (or later)
- [ ] Google Play: account and fee, 12-tester closed test for 14 days, forms, upload
- [ ] F-Droid: GitLab account, merge request to fdroiddata
- [ ] winget: pull request to microsoft/winget-pkgs
- [ ] Homebrew: create the `homebrew-tap` repository and add the cask
- [ ] Pick the Play screenshots from the `play-screenshots` artifact
