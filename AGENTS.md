# ktcrypto development

Preserve signature/key wire encodings across JVM, JS and native; JVM raw r||s interoperability is required by social.

Read the build scripts and relevant tests before editing. Source examples:
- `library/src/commonMain/kotlin/com/latenighthack/ktcrypto/Crypto.kt`
- `library/src/commonMain/kotlin/com/latenighthack/ktcrypto/tools/Base64.kt`

## Dependency development

Released builds do not consult global Maven Local. For paired Fullhouse work, use its `./fh deps resolve` and `./fh deps publish --library NAME`; configure explicit repository paths in Fullhouse's ignored `.fh/workspace.json`. The CLI passes `-PfhWorkspace` and an isolated `-Dmaven.repo.local`. Do not republish different bytes under the same version.

Use the repository Gradle wrapper and inspect target-specific test tasks. Run changed-library tests plus Fullhouse consumer verification for affected JVM, Android, JS and Apple variants. Also run the desktop variants' tests:

- macOS: `macosArm64Test`.
- Linux: on a Mac, link the test binaries (`linkDebugTestLinuxX64`, `linkDebugTestLinuxArm64`) and run `scripts/linux-test.sh` (Docker); on a Linux x64 host, `linuxX64Test`. Don't use `allTests` there: it also pulls in the Android tests.
- Windows: `linkDebugTestMingwX64`, then `scripts/wine-test.sh`. Wine lacks EC in ncrypt and AES-192-GCM, so the `windows-latest` CI job (`mingwX64Test`) is the real check.

Builds and generators require separate worktrees for concurrent edits. Never edit generated bindings to fix their source generator.

Publication to external repositories and app/service releases are separate from local validation.
