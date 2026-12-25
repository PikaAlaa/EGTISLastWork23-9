# ETIS apps: install and build

Design and security: [docs/design/apps-v1.md](design/apps-v1.md).

## Windows

1. Open `ETIS-Setup.exe` and choose **Install**. No administrator rights, Python or Node are needed. It uses about 350 MB, plus about 70 MB if you download the detection data.
2. The installer has no paid signature, so Windows may show "Windows protected your PC". Compare the file's SHA-256 with the published one
   (`Get-FileHash ETIS-Setup.exe`) before you choose **More info → Run anyway**.
3. Open **ETIS** from the Start menu. The first start needs the internet to load the public phishing lists. Until then, some results say "Could not check fully".

| Button | What it does |
| --- | --- |
| Open ETIS | Opens the console |
| Connect a phone | Turns on phone access and shows an address and a code |
| Scan a folder for malware signs | Reads program files in a folder with YARA rules; changes nothing |
| Download detection data | Downloads the pinned ATT&CK, YARA and Sigma files and checks each one |

The X button leaves ETIS running beside the clock. **Quit** stops it. Remove it in Windows Settings → Apps; you choose whether to keep your history.
An update keeps your settings and history. Installing next to an ETIS started from the project folder is fine, but only one can run at a time.

## Phones

The phone app checks messages with the ETIS on your PC. It cannot check anything when that PC is off or on another network.

1. On the PC: **Connect a phone → Turn on phone access**. If Windows asks about network access, allow **private networks only**.
2. On the phone: type the address and the code. The code works once, for 10 minutes.
3. Paste a message, or use **Share → ETIS** in another app. Nothing is sent before you press **Check**.

If the PC gets a new address, change it under **Connection** in the phone app. You do not need to pair again.

- **Android 8 or later:** install `ETIS.apk`. Android asks you to allow installation from this source.
- **iPhone, iOS 16 or later:** Apple does not allow an app file to be installed directly. On a Mac: `brew install xcodegen`, then `xcodegen generate` in
  `mobile/ios`, open `ETIS.xcodeproj`, choose your Apple account under Signing for both targets, connect the iPhone and press Run. With a free Apple account
  the app works for 7 days before it must be installed again. The App Store and TestFlight need a paid Apple Developer account.

## Build

| App | Command |
| --- | --- |
| Windows | `npm run build` in `etis-frontend`, then `python desktop/build.py`. Output: `release-artifacts/desktop/` |
| Android | `gradle assembleRelease` in `mobile/android`, or the GitHub workflow "ETIS Android app" |
| iPhone | `mobile/e2e/ios.sh` on a Mac, or the GitHub workflow "ETIS iPhone app" |

After a change in `mobile/shared` or in the console's result texts, run `node mobile/build-shared.mjs`.

For a store, sign the Android app with a key that the team keeps: set `ETIS_ANDROID_KEYSTORE` (alias `etis`) and `ETIS_ANDROID_PASSWORD`. Without them the
file is signed with the build machine's test key, so a later build may have to be installed fresh.
