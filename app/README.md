# yew_app

The Flutter application of YEW (see the repository README). Generated with
`flutter create --project-name yew_app --org cash.ycash.yew --platforms ios,android app`
on Flutter 3.47.5 / Dart 3.13.4. Phase W3 added the screens (`lib/screens`), the one app state
(`lib/state`), the `WalletApi` interface (`lib/api`) and the generated bridge (`lib/src/rust`,
from `scripts/gen-bridge.sh` at the repository root; do not edit by hand). See the repository
README for how to build the core for a device and run the tests, and `docs/design-notes.md`
for the rules behind the screens.

Regenerate platform folders (after a Flutter upgrade): run the same `flutter create` command from
the repository root; it leaves `lib/` and `test/` alone. Re-apply the pins afterwards: the NDK
version in `android/app/build.gradle.kts` and the `environment:` block in `pubspec.yaml`, and the
W3 platform edits: `INTERNET` / `USE_BIOMETRIC` in `android/app/src/main/AndroidManifest.xml`,
`MainActivity : FlutterFragmentActivity()` (local_auth), `NSCameraUsageDescription` /
`NSFaceIDUsageDescription` in `ios/Runner/Info.plist`.

App icon (iOS `AppIcon.appiconset`, Android `mipmap-*/ic_launcher.png`): the Ycash wallet logo from
YecWallet v4.5.0, `res/logo.icns` (MIT; Copyright 2018 adityapk, Copyright 2019 Ycash Developers),
centred with an 8 % margin; flattened onto white for iOS (no alpha), transparent background on
Android. Resized by The Ycash developers 2026.
