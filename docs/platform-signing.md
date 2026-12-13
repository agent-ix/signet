# Platform signing

Select **Set up signing** and choose the local method. The second row shows
the required ML-DSA-44 + Ed25519 companion. Enter the public name your
verifier expects and review both keys. OpenSSH asks you to protect the
companion with a passphrase. Then approve the primary key with the OS.
Signing repeats that order for the same reviewed request.

The OpenSSH installation selected for Signet must support
`mldsa44-ed25519` and recognize the primary type. Check the selected path and
version in **Check OpenSSH**. A built-in OpenSSH FIDO provider is unnecessary
for these two routes. A supported key type alone cannot establish that a
credential exists or that the next OS interaction will succeed.

## Windows Hello

Use a local interactive Windows console with a configured Hello account,
the Windows WebAuthn API and private state on a local drive with Windows
ACLs. The OS selects the available gesture. Enter a Hello PIN only in the
Windows dialog. The separate OpenSSH declaration is for an OpenSSH
security key and cannot enroll a platform WebAuthn credential.

```text
signet enroll --mode windows-hello --principal alice
```

Signet requests platform attachment, ES256 and required user verification.
The receiver checks signed presence and verification flags. A valid signature
does not identify a PIN, face, fingerprint or TPM. Synced or backup-eligible
credentials and unsupported extensions fail this profile.

## Linux fingerprint

Use a local active logind session, a finger enrolled through system settings,
fprintd on the system bus, a TPM 2.0 resource manager at `/dev/tpmrm0` and
OpenSSL 3 at `/usr/bin/openssl` with the TPM2 provider. The broker uses the
default reader. Signet never receives a fingerprint image or template.

Build both programs from the same source revision on Linux.

```text
cargo build -j 4 --release --locked --features fingerprint-broker --bin signet --bin signet-fingerprint-broker
```

An administrator installs the root-owned service. Create a local `signet`
group and grant membership only to approved operators. Confirm the TPM
device group is `tss` or adjust `SupplementaryGroups` in the unit to the local
TPM group. Install the following files from the repository root.

```text
sudo install -D -m 0755 target/release/signet-fingerprint-broker /usr/local/libexec/signet-fingerprint-broker
sudo install -m 0644 helpers/linux/signet-fingerprint.socket /etc/systemd/system/
sudo install -m 0644 helpers/linux/signet-fingerprint@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now signet-fingerprint.socket
```

After group membership takes effect, run Signet as the local operator.

```text
signet enroll --mode linux-fingerprint --principal alice
```

The system socket accepts a single request per connection. A short-lived
root service checks the peer's active local account, claims the reader
through fprintd and requires a fresh match. It uses the TPM2 provider with
a wrapped key under `/var/lib/signet-fingerprint`. Login users must never have
access to this directory. The broker and host permissions enforce the scan.
There is no TPM PolicySigned enforcement, trusted display or defense against
a compromised broker or administrator. The verifier receives ordinary P-256
ECDSA evidence. Policies requiring remote UP or UV evidence must refuse it.

## Recovery and qualification

A saved operation reconciles existing artifacts. It never silently replaces
a credential. After a TPM reset or Hello credential loss, retain the original
records, enroll a replacement under a fresh identity store and have verifiers
check **both** replacement fingerprints independently. Archiving does not
delete OS credentials. To stop Linux enrollment and signing, disable the
socket and stop outstanding broker instances. Retain the protected store for
recovery until the old credentials are retired.

The Docker suite substitutes software credentials in the test executable.
Native Windows console, ACL and WebAuthn execution, and live systemd, logind,
fprintd and TPM integration still need platform qualification before a
production rollout.
