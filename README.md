clone of https://sourceforge.net/projects/eidauthenticate/

EIDAuthenticate is the solution to perform smart card authentication on stand alone computers or to protect local accounts on domain computers. Originally made by certified security experts, EIDAuthenticate respects the spirit of the deep internal Windows security mechanisms and offers a user friendly interface.

Changes added by @andrysky to start dropping XP support

Using msbuild, the solution builds without WIX but needs the Cryptographic Provider Development Kit https://www.microsoft.com/en-us/download/details.aspx?id=30688

Build by installing Build Tools for Visual Studio https://visualstudio.microsoft.com/downloads/#build-tools-for-visual-studio-2022  

This link provides information on how to start linking VSCode and old Visual Stuido 2022 projects.
https://code.visualstudio.com/docs/cpp/config-msvc


If you would like to track how I am doing with working on this fork, check out this Discussion and leave a comment if you are interested in testing/helping out or even if you are just interested in using it when I am done.  Feedback helps to motivate me.

https://github.com/uberlinuxguy/EIDAuthentication/discussions/2

> **Plain-language overview:** [Documentation/HOW-IT-WORKS.md](Documentation/HOW-IT-WORKS.md)

![Animated summary of smart-card sign-in: insert, trust check, PIN, card unlocks, signed in](Documentation/img/windows-signin.gif)

## AndersonTech changes (v0.3.0): card sign-in with LSA protection on

Kiosk mode: inserting an enrolled badge signs in to, or unlocks, a local Windows account without typing.

How it works: no EID code runs inside lsass, so LSA protection (`RunAsPPL`) stays on. The credential provider (`EIDCredentialProvider.dll`, loaded by LogonUI as SYSTEM) has the card decrypt the account's stored password, then hands Windows an ordinary password logon through Negotiate. Design: `Documentation/LSA-PROTECTION-PLAN.md`.

- Turn it on with the DWORD policy `HKLM\SOFTWARE\Policies\EIDAuthentication\AutoLogonOnCardInsert = 1`.
- Enrollment happens at the lock screen. An unenrolled card from a trusted CA gets a tile that asks once for the Windows user name, the Windows password and the card PIN. The card is saved only after that sign-in works and a decrypt proves card and PIN. Set `DisableEnrollAtLogon = 1` (same key) to turn this off.
- Per-employee PIN: the first successful PIN sign-in of a user on a computer saves that PIN for the user (LSA secret `L$_EID_AutoLogonPin_<RID>`, readable only by SYSTEM and administrators). With a usable TPM 2.0 the PIN is sealed by the TPM first, which protects it against offline copies but not against an administrator of the running computer. See [How a saved PIN is protected](Documentation/HOW-IT-WORKS.md#how-a-saved-pin-is-protected). Every later insertion signs in without typing. A PIN the user mistypes saves and forgets nothing. A saved PIN the card refuses is forgotten, so a changed card PIN can't use up the card's retries.
- After a Windows password change, the stored password is refused once. The tile then asks for the new password, saves it, and tapping works again. It never retries the old password, so it can't lock the account.
- Optional computer-wide fallback PIN for legacy enrollments: `-SetStation` / `-ClearStation` in the admin script.
- Only a card *inserted* while the sign-in or lock screen is shown triggers it. A card left in the reader doesn't unlock a session that was just locked.
- With a PIN saved, holding the badge is enough to sign in. Treat badges like keys.
- Revoking a card: put its certificate in the computer's `Disallowed` store (`LocalMachine\Disallowed`). From the next insertion it gets no tile and no tap sign-in. Online revocation (CRL/OCSP) is not checked, so a certificate without a CRL distribution point works.
- UAC prompts get no card tile.
- Uninstalling removes every saved PIN. The TPM key `EIDAuthentication Saved PIN` stays and opens nothing.
- Older versions can't read TPM-sealed PINs, and can't read a protected enrollment that holds one. Before a downgrade, clear account PINs with `-Clear -User *` and the station PIN with `-ClearStation`.

Install and upgrade:

- Silent install: `EIDInstallx64.exe /S`, then reboot. The installer writes `EIDAuthenticationPackage.dll` (admin commands only, never loaded by lsass), `EIDCredentialProvider.dll` and `EIDUninstall.exe` to System32.
- Upgrade: the installer refuses to run over an existing install ("Please uninstall first !"), and uninstalling would erase the saved PINs. Rename the existing `System32\EID*.dll` / `EIDConfigurationWizard.exe` files to `<name>.old-<stamp>` first (v0.2.0's lsass DLLs are locked until reboot), then install, reboot, and delete the `.old` files.
- Upgrading from v0.2.0 removes its lsass authentication package, its password-change notification package and the configuration wizard. Enrollments and saved PINs carry over.
- Then set `RunAsPPL` back on (2, or 1 with Secure Boot). Check after the reboot: System event Wininit 12 (lsass started as a protected process), and no CodeIntegrity 3033/3063/3065/3066 events.

Audit trail: the Application log, source `EIDAuthentication`.

| Event | Meaning |
|---|---|
| 1000 / 1001 | Tap sign-in or unlock succeeded / failed (account, card) |
| 1002 / 1003 | Sign-in or unlock with a typed PIN succeeded / failed |
| 1010 | PIN saved for an account (first PIN sign-in, or the PIN changed) |
| 1011 | Saved PIN forgotten (refused by the card, or the card was removed) |
| 1012 | Card enrolled for an account at the lock screen |
| 1013 | Stored password updated after a Windows password change |
| 1014 | Saved PIN protection: a PIN sealed by the TPM, a TPM failure, or (once per computer) no usable TPM |
| 1020 | An administrator set or cleared a PIN |

For a manual certificate-only copy, export with `eid-autologon-pin.ps1 -ExportCard -User ian -Path C:\Temp\ian.eidcard -NoPin` and import on the destination with `eid-autologon-pin.ps1 -ImportCard -Path C:\Temp\ian.eidcard`. The file contains card-encrypted Windows credential data. Restrict access and delete it when finished. If the destination has no saved PIN or legacy fallback PIN, the employee types the card PIN once. Import requires a locally trusted certificate that is enrolled to at most one account.

The Windows PowerShell 5.1 admin tool refuses PIN-bearing files and sealed imports. Protected imports require a trusted local SYSTEM broker and use the native [protected enrollment interface](Documentation/ProtectedEnrollmentIpc.md). The interface accepts an empty destination or an exact revision of a protected enrollment. Existing legacy enrollments remain readable. To replace one through protected import, remove it with the admin tool first. Replacing an enrolled card at the lock screen also requires administrative removal first, so a failed replacement cannot erase an existing enrollment. Upgrade the package and credential provider together before invoking protected import. Older binaries only read legacy enrollments, so protected enrollments are unavailable after a downgrade.

Run `Tools\eid-autologon-pin.ps1` as administrator. Use `-List` for saved PIN status, its protection (`tpm` or `lsa`) and enrolled certificates, `-Clear -User <name|*>` to clear saved PINs, and `-RemoveCard -User <name>` to remove a card and saved PIN. Station settings use `-SetStation` and `-ClearStation`. Audit entries are available through `-Events [-Last N]`. The tool runs the native administrative commands as SYSTEM through a one-shot scheduled task. List output goes to a temporary folder writable by SYSTEM and administrators.

Card readers held exclusively by another application at insertion (for example a badge service reading NDEF) are waited for instead of being missed.
