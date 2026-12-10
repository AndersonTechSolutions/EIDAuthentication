# EID Authentication: how smart-card sign-in works (plain-language guide)

EID Authentication lets a Windows PC that is **not** joined to a domain sign in, or unlock, with a smart card.
This fork (v0.3.0 and later) is tuned for kiosk-style use: insert an enrolled badge and you are signed in.

This guide explains what happens, what is protected, and what to remember when running it. Technical design
notes are in [LSA-PROTECTION-PLAN.md](LSA-PROTECTION-PLAN.md) and the [project README](../README.md).

## The idea in one picture

![Animated summary of smart-card sign-in: insert, trust check, PIN, card unlocks, signed in](img/windows-signin.gif)

The card holds a secret key that never leaves the chip. Windows keeps the user's password **encrypted so that
only that card can unlock it**. Inserting the card and entering the PIN lets the card decrypt the password,
and the credential provider hands it to Windows as an ordinary logon.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant LP as Credential provider (sign-in screen)
    participant Card as Smart card
    participant LSA as Stored secret (SYSTEM only)
    participant Win as Windows logon

    U->>LP: Inserts the card at the lock screen
    LP->>LP: Is the certificate from a trusted CA, with the Smart Card Logon usage, and not blocked?
    LP->>LSA: Fetch the encrypted password for this card
    U->>LP: Types the PIN (or a saved PIN is used)
    LP->>Card: Please decrypt this
    Card-->>LP: Decrypted only if the PIN is right
    LP->>Win: Normal password logon
    Win-->>U: Signed in
```

## What is stored, and where

| Item | Where | Protected by |
|---|---|---|
| Card's private key | Inside the card chip | The PIN. Cannot be exported. |
| Windows password | An encrypted blob in the Windows LSA secret store | A random AES-256 key, itself wrapped (RSA) to the card's public key. Only the card can unwrap it. |
| Saved PIN (optional convenience) | LSA secret, per user | Readable only by SYSTEM and administrators |
| Which cards are trusted | Windows certificate stores | Admin-controlled |

## Enrolling a card

The first time an unknown card from a trusted CA is inserted, the sign-in screen shows a tile that asks for:

1. the Windows **user name**,
2. the Windows **password**, and
3. the card **PIN**.

The card is saved only if the sign-in **succeeds** and a test decryption proves the card and PIN work.
Administrators can turn enrollment at the lock screen off (`DisableEnrollAtLogon = 1`).

## Why it is built this way

- **Nothing of ours runs inside Windows' protected security process (lsass).** Older versions loaded code
  there, which forced LSA protection (RunAsPPL) off. This version keeps it on. The credential provider runs
  in the sign-in screen process, and Windows' own logon code does the real sign-in.
- **Safe with wrong PINs.** A saved PIN that the card refuses is forgotten at once, so it cannot use up the
  card's limited retries.
- **Safe after a password change.** If the stored password is refused, it is not retried. The tile asks for
  the new one once, saves it, and tap sign-in works again. This avoids locking the account.
- **Deliberate, not accidental.** Only a card *inserted* while the screen is showing triggers sign-in. A card
  left in the reader does nothing.

## Blocking a lost card

Put the card's certificate into the computer's **`LocalMachine\Disallowed`** certificate store. From the next
insertion that card gets no tile and no tap sign-in. This version does not check online revocation lists, so
the Disallowed store is the control. Blocking must be done on each PC that could see the card.

## Things to remember

- With a PIN saved, **holding the card is enough to sign in** on that PC. Treat badges like keys.
- A card works for **one Windows account** per PC. To replace a card from the lock screen, an
  administrator first removes the old enrollment with `eid-autologon-pin.ps1 -RemoveCard -User <name>`.
  This preserves the existing enrollment until an administrator explicitly removes it or a protected
  import supplies its current revision.
- UAC prompts do not get a card tile. Users type their password there.
- Manual card copies use `eid-autologon-pin.ps1 -ExportCard -NoPin` and `-ImportCard`. The
  employee types the PIN once on a destination without a saved or legacy fallback PIN. The native protected import interface accepts a PIN
  over a local SYSTEM pipe and commits the credential and PIN in one LSA record.
- Every sign-in, enrollment and PIN change is written to the Windows **Application** log, source
  `EIDAuthentication`. See the event table in the README.

## Glossary

- **Credential provider.** The Windows component that draws sign-in tiles.
- **lsass / LSA protection.** The Windows security process, and the setting that stops unsigned code loading
  into it.
- **Certificate store.** Windows' list of trusted (and blocked) certificates.
- **PIV.** The smart-card standard these badges follow.
