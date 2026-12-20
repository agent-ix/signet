---
type: guide
description: Manual qualification of an installed Signet registration package and local terminal.
---

# Qualify integrated registration with a spare security key

Use this procedure on a host and installation whose package owner has qualified
the worker, linked OpenSSH FIDO provider, libfido2, loader and process supervision
together. The integrated route invokes the linked provider in its scoped worker.
Use a spare device and a disposable Signet home throughout. A registration can change
device state even when no local policy is published. Obtain the qualification
descriptor and expected artifact identities from the package owner. Record the
Signet revision, package identity, OpenSSH release and path, host OS and build,
terminal and version, and device model and firmware.

Create a private disposable directory and run the qualified Signet executable
with explicit `--home`, `--policy` and `--keygen` paths. Use a fresh policy path
inside the disposable directory. Keep the test home, verifier directory,
requests, responses and public evidence local. Record public screen observations
and fingerprints only. Keep the file passphrases and device PIN out of captures,
command lines and notes.

After setting `qualified_signet` and `qualified_keygen` to the absolute paths
from the installed package, start the walkthrough with:

```sh
signet_qualification_root="$(mktemp -d)"
"$qualified_signet" --home "$signet_qualification_root/home" \
  --policy "$signet_qualification_root/policy" --keygen "$qualified_keygen"
```

## Register and publish

For a macOS software-only smoke check, mount the reviewed package at
`/Volumes/Signet-Registration`. The terminal test uses the executables on that
volume and creates its own scratch home. It exercises software registration,
leaving before publication, resuming from **Saved sessions**, publishing, and
adding a set without switching the active selection.

```sh
CARGO_TARGET_DIR="$PWD/target" ix-build run --class point --ticket EA-273 -- \
  cargo test -j 4 --locked \
  --test pty_contract -- --exact macos_qualified_software_registration_tui \
  --ignored --test-threads=4
```

1. Open **Set up signing**, choose **YubiKey · touch** with the software
   companion, and enter the principal `attest` for the EA-244 walkthrough.
   At review, check that Companion precedes Primary and that the listed policy
   destination is fresh. Check **F3 Details** and scroll the public details.
   Press **Esc** and check that the home has no saved registration and no
   published signer. Repeat setup and confirm.
2. At both **100×32** and **48×12**, verify that the two rows stay at the same
   screen positions, the action stays in one region, and the help has padding.
   Repeat a rendering check with `NO_COLOR=1`. Verify that the focused field
   uses steady cursor styling and that the bar and keycaps have readable
   contrast. At **File passphrase**, submit empty input once. Enter a nonempty
   file passphrase and deliberately mismatch it once. Each correction returns
   to a fresh first field. Then enter and confirm a matching file passphrase.
   Expect **Checking key…** before the Companion row gains its tick.
3. Enter and confirm a nonempty file passphrase for the Primary handle. During
   each security-key call, the terminal must show **Touch your YubiKey if it
   flashes**, with the entry field and cursor hidden. Type a disposable marker,
   press Enter and try bracketed paste during this wait. Contents must never
   appear in the screen or in a later field. Touch when the device flashes.
4. On a device configuration that requests a PIN, check that the initial PIN
   screen shows **F2 Enter PIN** and no editor. Press Enter and send paste before
   activation. Press F2 separately and check that the field appears empty.
   Submit a freshly typed correct device PIN with Enter. The next provider call
   again hides the editor and cursor. Touch if the device flashes. Check the
   touch guidance for a no-touch signing configuration on a separate disposable
   registration as well.
5. After both ticks, inspect the fingerprints, exact public identities and
   destination. Ensure the destination still has no published signer. Confirm
   **Publish signer**, then compare the **Registered** fingerprints, in plan
   order, against the published enrollment and allowed-signers file. Inspect
   process and filesystem observations from the qualified test package to
   verify workers exited before publication and only protected candidates
   reached disk. Record outcomes without copying private key files.
6. From the configured dashboard open **Manage keys** and register a software
   signer into a fresh key set. After **Registered**, confirm the original
   signer stays active. Explicitly switch to the new set, then back to `attest`
   before the signing walkthrough.

## Check cancellation and recovery

1. Use a fresh home and cancel once from passphrase entry and once from the
   hardware wait. Look for stopping before recovery controls. Confirm the
   checklist keeps any recorded Companion, the unverified Primary has no
   tick, and the policy stays unpublished. Where the package supports it, end
   the TUI and its supervisor during a bound worker or verifier call in a
   disposable environment. Record the original scope observations and
   independently check that every worker, verifier, helper and channel writer
   is absent before recovery enables archive.
2. Reopen **Saved sessions** from the same home. Continue the first unstarted
   role only after confirmation. For an interrupted attempt, use **R Inspect**
   to reconcile durable evidence. A missing or invalid role seal must leave
   that role unrecorded. If the scope is still uncertain, check that archive
   and another attempt remain unavailable.
3. Exercise publication recovery with the qualification package's
   failure-injection facility. Interrupt between the two policy writes and
   reopen the registration. Verify the display reports the allowed-signers
   and Enrollment observations separately. Inspection alone may mark
   publication recorded when both files match. Confirm continuation to
   write an intended missing file. With a conflicting file, confirm the
   operation refuses and preserves the conflicting bytes. Archive a stopped
   registration and verify published key paths remain usable.
4. On an unqualified tool selection, the plan review should show the
   unavailable reason before a registration session or worker is created.

## EA-244 request and evidence walkthrough

With `attest` active, choose **Create request**, select **Manual attestation**,
and fill in a local criterion and record ID. Review the exact statement and
write the request to a fresh local path. Select **Sign request**, import that
request, and review it before each key. The software companion signs first
with its file passphrase. The YubiKey primary signs second. Enter the
**nonempty file passphrase** for the local handle at the OpenSSH prompt and
follow the device guidance. If the device independently asks for a PIN during
signing, use the device PIN. Registration's masked editor and provider wait are
separate from the OpenSSH signing handoff.

Use **Export results** to save the signed response and public evidence to
distinct fresh paths. Use **Share signer** to export public enrollment and
open a separate disposable verifier home. Use **Trust a signer** after checking
the fingerprints independently. In **Verify response**, check the exact
request, both signatures and the verifier's disposition. Keep all artifacts
local.

Record each exercised path, observed result, and any unavailable case.
Hardware behavior, abrupt process loss and provider PIN semantics need
evidence from the selected installed package and terminal.
