# Getting into app stores

What this repository has ready for each store, and the steps only the owner can take
(accounts, submitting). Nothing here is submitted automatically.

The app is not going on Google Play or Apple's App Store (the owner's choice, Dec 14).
Android users get the APK from GitHub releases or F-Droid; Mac users get the download or the
Homebrew cask.

## Licence

The project is published under the GNU General Public License, version 3 or later
(`GPL-3.0-or-later`, in `LICENSE`). F-Droid only takes free software, and winget, Flathub
and the AppStream data ask for the licence's name; all the files here use that one.

## Release tags

The store files point at a release's own downloads, so releases need tags like `v2.1.0`
(see "Making a release" in the README). Releases 2.0.2 and 2.2.0 were tagged `Securitythree` and
`Securityfour`. The apps build fine from those (they take the version from the VERSION file), but
the F-Droid update check and the manifest script below only understand `v` tags.

## F-Droid

**In the repository**

- `packaging/fdroid/io.github.dazedcoder1.sfe.yml`: draft build recipe. F-Droid builds the
  app from source and signs it with its own key, so its copies can't update the GitHub
  ones (and the other way round).
- F-Droid reads the store text and pictures from `fastlane/metadata/android/en-US/` in this
  repo: title, short and full description, what's new for version code 20200, the 512 px icon
  and the 1024 × 500 banner (`scripts/store_images.py` draws both).
- Phone screenshots: the *Android app* workflow's emulator job takes them from the release
  APK, in light and dark mode, and uploads them as the `store-screenshots` artifact
  (`android/scripts/store_screenshots.py`). Pick 2 to 8 and put them in
  `fastlane/metadata/android/en-US/images/phoneScreenshots/`.
- The room server address is passed as the Gradle property `sfeRelayUrl`, because F-Droid's
  builders can't set environment variables.
- Permissions, as the listing explains them: internet access, used only by rooms, and the
  fingerprint permission (`USE_BIOMETRIC`), used only when someone turns on fingerprint or face
  unlock for a key. The app never receives fingerprint data. The camera (`CAMERA`) is used only
  to scan a public key's QR code, asked for the first time someone chooses *Scan*; frames stay on
  the phone and are never kept or sent.

**What you need to do**

1. After the next release tagged `v…`, set `commit` to that tag's full commit hash.
2. Make a GitLab account, fork `gitlab.com/fdroid/fdroiddata`, add the file as
   `metadata/io.github.dazedcoder1.sfe.yml` and open a merge request. F-Droid's reviewers may
   ask questions, for example whether rooms count as depending on a network service.

## Windows: winget

`python scripts/store_manifests.py --tag v2.1.0 --license GPL-3.0-or-later` writes the three manifest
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

- [ ] Tag the next release like `v2.2.1`
- [ ] F-Droid: GitLab account, merge request to fdroiddata
- [ ] winget: pull request to microsoft/winget-pkgs
- [ ] Homebrew: create the `homebrew-tap` repository and add the cask
- [ ] Pick the F-Droid screenshots from the `store-screenshots` artifact
