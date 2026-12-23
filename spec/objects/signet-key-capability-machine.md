---
id: signet_key_capability_machine
title: SignetKeyCapability
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_keycapability', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_typerecognition', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# SignetKeyCapability

What one selected OpenSSH build can do with one signer route. An enrollment plan or signing session asks it once per key, for the key of the current step, with that key's type and mode; a companion is a software route and needs no provider. Every operation that needs an answer observes it afresh; no state is persisted or cached. `available`, `no_fido_provider`, `unsupported` and `undetermined` are the answers of the `KeyCapability` enumeration. `unobserved` and `recognized` exist only inside one observation.

The key type answer comes from the selected `ssh-keygen` refusing or accepting an explicit `-t` type in a run that cannot write a key or load a provider. The provider answer for a security-key type comes from the effective `SecurityKeyProvider` value that the sibling `ssh` prints for `-G -F none localhost`, a run that reads no configuration file, resolves no name, opens no connection, loads no identity and loads no provider. `ssh` and `ssh-keygen` of one directory are taken to be one build. The sibling is looked for beside the resolved `ssh-keygen` only. Without it the answer is `undetermined`: no `ssh` from `PATH`, no version string and no installation path substitutes, and the refusal says to select a complete OpenSSH installation. The installation's provider helper is looked for under its prefix, the parent of the tool's directory, at `libexec/ssh-sk-helper`, `libexec/openssh/ssh-sk-helper`, `libexec/ssh/ssh-sk-helper`, `lib/openssh/ssh-sk-helper`, `lib/ssh/ssh-sk-helper`, `lib/misc/ssh-sk-helper` and `lib64/misc/ssh-sk-helper`, in that order. The found helper is run once with an option it does not have: the usage answer with exit 1 shows that the program and its libraries load, and the run ends before any request is read or provider opened. Any other result is a broken helper, except on Windows, where the system can refuse to start the program because its libraries are missing or do not load. That helper has not answered, so the answer is `undetermined`. A helper found at none of these makes the answer `undetermined`. A security-key child is given that same helper in `SSH_SK_HELPER`, so the program checked is the program that runs. The macOS native route uses `/usr/lib/ssh-keychain.dylib` and asks neither program about a built-in provider. That library serves only Secure Enclave `sk-ecdsa-sha2-nistp256@openssh.com` identities: it is passed to OpenSSH for `macos_native` and for no other mode, and it never makes a USB-authenticator route available.

`available` establishes that the build recognizes the type and names a provider for it. It does not establish that a device is connected, unlocked, or holds the key or supports the algorithm. Those are observed only by an attempted operation of the session lifecycle. Device facts are advisory: none is part of `KeyCapability` or of the signer capability, none gates an operation, and Signet queries no device.

Verification does not consume `KeyCapability`. Its input is the `TypeRecognition` value that the tool layer alone yields; it never asks the provider question. The capability is observed again in the commit that uses it. Every path is listed in the [path matrix](../assurance/path-matrix.md).

For Windows executable layouts, check `ssh-sk-helper.exe` beside the resolved
`ssh-keygen.exe` first. Only a `bin` directory permits the prefix-relative
search above. The helper usage line must name the exact program, optionally
with the Windows suffix. Neither a Windows Hello account nor a fingerprint
reader changes this machine's result.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| native_route | Boolean | 1..1 | |
| security_key_type | Boolean | 1..1 | |
| type_recognized | Boolean | 1..1 | |
| type_refused | Boolean | 1..1 | |
| provider_builtin | Boolean | 1..1 | |
| provider_external_only | Boolean | 1..1 | |
| helper_found | Boolean | 1..1 | |
| helper_broken | Boolean | 1..1 | |
| helper_not_started | Boolean | 1..1 | |
| native_library_present | Boolean | 1..1 | |

## Invariants

### TypeRefused

```quire
not self.native_route and self.type_refused
```

### TypeUnanswered

```quire
not self.native_route and not self.type_refused and not self.type_recognized
```

### SoftwareTypeRecognized

```quire
not self.native_route and self.type_recognized and not self.security_key_type
```

### SecurityKeyTypeRecognized

```quire
not self.native_route and self.type_recognized and self.security_key_type
```

### ProviderBuiltIn

```quire
self.provider_builtin and self.helper_found and not self.helper_broken and not self.helper_not_started
```

### HelperBroken

```quire
self.provider_builtin and self.helper_found and self.helper_broken
```

### HelperNotStarted

```quire
self.provider_builtin and self.helper_found and self.helper_not_started and not self.helper_broken
```

### HelperNotFound

```quire
self.provider_builtin and not self.helper_found
```

### ProviderExternalOnly

```quire
self.provider_external_only
```

### ProviderUnanswered

```quire
not self.provider_builtin and not self.provider_external_only
```

### NativeLibraryPresent

```quire
self.native_route and self.native_library_present and self.helper_found and not self.helper_broken
```

### NativeLibraryAbsent

```quire
self.native_route and (not self.native_library_present or (self.helper_found and self.helper_broken))
```

### NativeHelperNotFound

```quire
self.native_route and self.native_library_present and not self.helper_found
```

## Operations

### observe_key_type

### observe_provider

### observe_native_library

## States

| State | Description |
|---|---|
| unobserved | Nothing has been asked |
| recognized | A security-key type is recognized and its provider is not yet asked |
| unsupported | The tool refused the key type by name |
| undetermined | A question got neither accepted answer |
| no_fido_provider | The key type is usable by the build but no FIDO security key provider is available to Signet |
| available | The type is recognized and, where one is needed, a provider is named |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| unobserved | unsupported | observe_key_type | TypeRefused | |
| unobserved | undetermined | observe_key_type | TypeUnanswered | |
| unobserved | available | observe_key_type | SoftwareTypeRecognized | |
| unobserved | recognized | observe_key_type | SecurityKeyTypeRecognized | |
| recognized | available | observe_provider | ProviderBuiltIn | |
| recognized | no_fido_provider | observe_provider | ProviderExternalOnly | |
| recognized | no_fido_provider | observe_provider | HelperBroken | |
| recognized | undetermined | observe_provider | ProviderUnanswered | |
| recognized | undetermined | observe_provider | HelperNotFound | |
| recognized | undetermined | observe_provider | HelperNotStarted | |
| unobserved | available | observe_native_library | NativeLibraryPresent | |
| unobserved | no_fido_provider | observe_native_library | NativeLibraryAbsent | |
| unobserved | undetermined | observe_native_library | NativeHelperNotFound | |

## Layers

Each layer asks one question and yields one closed fact. A layer is asked only after the layers before it pass. One function composes the facts into a `KeyCapability`; consumers receive only that value or the signer capability built from `available`, so a further layer changes the composition and no consumer.

| Layer | Question | Source | Present |
|---|---|---|---|
| tool | Does the selected build recognize the key type | ssh-keygen refusal or acceptance of the type | yes |
| provider | Does Signet have a FIDO provider that loads for this build | sibling ssh effective setting and the helper load check, or the macOS native library file and the helper load check | yes |
| platform | May the route run on this operating system | compile target | native route only |
| device | Is an authenticator present and able to perform the route | advisory only, never gating; established by an attempted operation | no |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> unobserved
  unobserved --> unsupported: tool layer refuses
  unobserved --> undetermined: tool layer unanswered
  unobserved --> available: software type
  unobserved --> recognized: security-key type
  recognized --> available: provider layer passes
  recognized --> no_fido_provider: provider layer refuses
  recognized --> undetermined: provider layer unanswered
  unobserved --> available: native library and helper
  unobserved --> no_fido_provider: native library absent or helper broken
  unobserved --> undetermined: native helper not found
```
