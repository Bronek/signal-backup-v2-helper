# Signal Backup V2 Helper

This is a small Node.js helper for inspecting, validating, and merging Signal local backup v2 snapshots. It was written for the current Signal Desktop/Android backup-v2 layout, where a backup archive looks like this:

```text
SignalBackups/
  files/
    00/
    01/
    ...
  signal-backup-yyyy-mm-dd-hh-mm-ss/
    main
    metadata
    files
```

The script source is [`backup-v2-raw.mjs`](./backup-v2-raw.mjs). It is plain JavaScript using Node's ES module format; there is no build step and no npm package install.

## What It Does

- decrypts and summarizes a local backup snapshot using its passphrase
- validates that all media listed in a snapshot exists under the archive `files/` directory
- validates basic recipient/chat/media references after decrypting `main`
- optionally validates frames with Signal's native `libsignal-client` validator
- merges an older snapshot into a newer snapshot and writes a new snapshot encrypted with the newer backup passphrase

The merge keeps the newer backup's account/metadata identity, remaps old recipients and chats into the newer ID space, deduplicates exact chat items, skips references to missing media files, and copies referenced media from both inputs.

## Requirements

- Node.js 22 or newer
- for `official-validate`, an installed Signal Desktop copy is needed unless you provide a path to a compatible native `@signalapp+libsignal-client.node`

## Commands

```text
node backup-v2-raw.mjs summary <snapshotDir> <passphraseFile>
node backup-v2-raw.mjs check-files <snapshotDir>
node backup-v2-raw.mjs check-refs <snapshotDir> <passphraseFile>
node backup-v2-raw.mjs check-media-refs <snapshotDir> <passphraseFile>
node backup-v2-raw.mjs official-validate <snapshotDir> <passphraseFile> [nativeLibsignalNodePath]
node backup-v2-raw.mjs merge <oldSnapshotDir> <oldPassphraseFile> <newSnapshotDir> <newPassphraseFile> <outBaseDir>
```

All input and output paths are command-line arguments. The only built-in path is the default lookup used by `official-validate` on Windows:

```text
%LOCALAPPDATA%\Programs\signal-desktop\resources\app.asar.unpacked\node_modules\@signalapp\libsignal-client\prebuilds\win32-x64\@signalapp+libsignal-client.node
```

You can override that by passing `[nativeLibsignalNodePath]`.

## Example Merge

PowerShell:

```powershell
node backup-v2-raw.mjs merge `
  backups\old\signal-backup-2026-05-19-17-04-43 old-passphrase.txt `
  backups\new\signal-backup-2026-05-19-17-30-38 new-passphrase.txt `
  merged\SignalBackups
```

Bash:

```bash
node backup-v2-raw.mjs merge \
  backups/old/signal-backup-2026-05-19-17-04-43 old-passphrase.txt \
  backups/new/signal-backup-2026-05-19-17-30-38 new-passphrase.txt \
  merged/SignalBackups
```

The output directory should then contain:

```text
merged/
  SignalBackups/
    files/
    signal-backup-yyyy-mm-dd-hh-mm-ss/
      main
      metadata
      files
```

The generated backup uses the newer backup's passphrase, so restore it with `<newPassphraseFile>`.

## Validation

After merging, validate the generated snapshot path printed by the merge command:

```bash
node backup-v2-raw.mjs summary merged/SignalBackups/signal-backup-yyyy-mm-dd-hh-mm-ss backups/new/passphrase.txt
node backup-v2-raw.mjs check-files merged/SignalBackups/signal-backup-yyyy-mm-dd-hh-mm-ss
node backup-v2-raw.mjs check-refs merged/SignalBackups/signal-backup-yyyy-mm-dd-hh-mm-ss backups/new/passphrase.txt
node backup-v2-raw.mjs check-media-refs merged/SignalBackups/signal-backup-yyyy-mm-dd-hh-mm-ss backups/new/passphrase.txt
node backup-v2-raw.mjs official-validate merged/SignalBackups/signal-backup-yyyy-mm-dd-hh-mm-ss backups/new/passphrase.txt
```

`official-validate` prints the native library path it used and exits non-zero if Signal's validator reports frame errors.

## Android Restore Layout

When restoring on Android, make sure `files` and `signal-backup-yyyy-mm-dd-hh-mm-ss` folders are inside a folder named `SignalBackups`.

Example:

```text
Documents/
  SignalBackups/
    files/
    signal-backup-yyyy-mm-dd-hh-mm-ss/
```

Signal Android rejects the backup if the parent folder is not named `SignalBackups`.

## Current Limitations

- This is a recovery tool, not a polished CLI.
- It assumes the current Signal backup-v2 protobuf field layout.
- It does not fetch dependencies or install anything.
- It does not modify the original input backups.
- Future Signal versions may change the backup schema, so always run the validation commands before relying on output. Tested 19th of May 2026
- Could work with group chats, but it is not tested.

## Restoring on Android, step by step

Observed with Signal Android 8.20.5 (July 2026). A factory reset is not needed: clearing Signal's app data
(Android Settings, Apps, Signal, Storage, Clear storage) returns the app to its first-run state.

1. Place the archive where the phone can read it. Internal storage, an SD card and USB storage all work; the
   restore flow uses the Android folder picker and does not care which volume the backup lives on.
2. Start Signal. The first screen offers `Continue` and `Restore or transfer`. Choose `Restore or transfer`.
3. Of the two options offered, choose the one that restores from a backup. (The other transfers from an
   existing Android device using a QR code and is unrelated to local archives.)
4. Enter your phone number when prompted. This comes *before* the folder step.
5. Pick the folder that *contains* `SignalBackups`, in the regular Android folder picker.
6. Signal displays the date and time of the backup it found, and nothing else. Check it against the snapshot
   directory name you expect; note the name is UTC while the phone displays local time.
7. Enter the 64 character backup key of that snapshot. Three outcomes:
   - wrong key: `incorrect password` appears inline under the text field, nothing else happens;
   - key decrypts the backup but is not the account's current key: the `Restore to new account?` dialog
     appears. **Stop** and read the next section;
   - correct key: a brief progress display, then the app opens on the normal chat list.

Restore is much faster than the archive size suggests: only `main` is imported frame by frame, while media are
content addressed and already in place.

Two notes on folder selection:

- At 8.20.5 the directory must be named exactly `SignalBackups`. A relaxed check that also accepts a renamed
  directory containing `files` plus a `signal-backup-*` snapshot exists in Signal's `main` branch but has not
  been released.
- The picker's willingness to accept a removable volume's root is not symmetric: selecting the SD card root
  worked for restore, but was refused later when choosing a destination for ongoing local backups. In that
  case pick the `SignalBackups` directory itself; Signal then creates its own `SignalBackups` inside it. The
  resulting `SignalBackups/SignalBackups/` nesting is expected, and is what gives Signal the parent directory
  access it needs to keep writing backups.

## "Restore to new account?" — stop, do not confirm

This dialog means the key you entered decrypts the backup, but it is **not** the key currently associated with
your phone number. Signal offers to register a *new* account and restore the archive into it. Its own wording:

> The backup you are restoring was created using a different Signal account. You can restore this backup to a
> new account, but you will no longer be a member of any groups that were restored.

Confirming gives you a new account identity, so besides losing every group membership, your safety numbers
change for every contact. Nothing has been registered at the point the dialog appears — Signal tried to
register using the recovery password derived from the key you typed, the server rejected it, and that
rejection is what produced the dialog. Cancelling leaves your account untouched on whichever device holds it.

### Why merged backups run into this

`merge` writes its output encrypted with `<newPassphraseFile>` and keeps the *new* snapshot's account
identity. Registering a device rotates the account's key, so a very common sequence goes wrong:

1. you temporarily register an old phone in order to back it up, which rotates the account key to that
   phone's key;
2. you merge with an older snapshot as the new side, so the output is keyed to the account's *previous* key;
3. restoring that output shows this dialog, because the key no longer matches the account.

### What to do

1. Cancel the dialog and leave registration alone.
2. Work out which device is currently registered. Its snapshot is the one whose key is live; `summary`
   succeeding on a snapshot proves that key decrypts it, since `main` is HMAC verified.
3. Re-run `merge` with **that device's snapshot as `<newSnapshotDir>`** and its key as `<newPassphraseFile>`,
   so the output carries the live account identity and is encrypted with the live key.
4. Merge every source exactly once. Do not merge an existing merge output against one of its own inputs: ids
   were remapped by the first merge, so the byte-identical chat item de-duplication no longer recognises them
   and every message would be duplicated. Rebuild from the earlier intermediate result instead.
5. Validate the new output, then restore using the live key. The dialog should not appear.

Replacing an already copied archive is cheap: media names are content addressed, so merges over the same
inputs produce byte-identical `files/` pools, and only the snapshot directory (`main`, `metadata`, `files`,
a couple of MB) has to be copied again.
