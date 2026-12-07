---
id: signet_key_capability_machine
title: SignetKeyCapability
type: state_machine
object: state_machine
---
# SignetKeyCapability

What one selected OpenSSH build can do with one signer route. Every operation that needs an answer observes it afresh; no state is persisted or cached. `available`, `no_fido_provider`, `unsupported` and `undetermined` are the answers of the `KeyCapability` enumeration. `unobserved` and `recognized` exist only inside one observation.

The key type answer comes from the selected `ssh-keygen` refusing or accepting an explicit `-t` type in a run that cannot write a key or load a provider. The provider answer for a security-key type comes from the effective `SecurityKeyProvider` value that the sibling `ssh` prints with `-G -F none`, a run that reads no configuration file, opens no connection, loads no identity and loads no provider. `ssh` and `ssh-keygen` of one directory are taken to be one build. The sibling is looked for beside the resolved `ssh-keygen` only. Without it the answer is `undetermined`: no `ssh` from `PATH`, no version string and no installation path substitutes, and the refusal says to select a complete OpenSSH installation. Where the build's provider helper is found beside that installation (`../libexec/ssh-sk-helper` or `../lib/openssh/ssh-sk-helper` from the tool's directory), it is run once with an option it does not have: the usage answer with exit 1 shows that the program and its libraries load, and the run ends before any request is read or provider opened. Any other result is a broken helper. A helper that is not found there is reported as unchecked and decides nothing. The macOS native route uses `/usr/lib/ssh-keychain.dylib` and asks neither program about a built-in provider. That library serves only Secure Enclave `sk-ecdsa-sha2-nistp256@openssh.com` identities: it is passed to OpenSSH for `macos_native` and for no other mode, and it never makes a USB-authenticator route available.

`available` establishes that the build recognizes the type and names a provider for it. It does not establish that a device is connected, unlocked, or holds the key or supports the algorithm. Those are observed only by an attempted operation of the session lifecycle. Device facts are advisory: none is part of `KeyCapability` or of the signer capability, and none gates an operation. This change adds no device query.

Verification needs the key type answer only: it is admitted from `recognized` and never asks the provider question. The capability is observed again in the commit that uses it. Every path is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| native_route | Boolean | 1..1 | |
| security_key_type | Boolean | 1..1 | |
| type_recognized | Boolean | 1..1 | |
| type_refused | Boolean | 1..1 | |
| provider_builtin | Boolean | 1..1 | |
| provider_external_only | Boolean | 1..1 | |
| helper_broken | Boolean | 1..1 | |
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
self.provider_builtin and not self.helper_broken
```

### HelperBroken

```quire
self.provider_builtin and self.helper_broken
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
self.native_route and self.native_library_present
```

### NativeLibraryAbsent

```quire
self.native_route and not self.native_library_present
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
| unobserved | available | observe_native_library | NativeLibraryPresent | |
| unobserved | no_fido_provider | observe_native_library | NativeLibraryAbsent | |

## Layers

Each layer asks one question and yields one closed fact. A layer is asked only after the layers before it pass. One function composes the facts into a `KeyCapability`; consumers receive only that value or the signer capability built from `available`, so a further layer changes the composition and no consumer.

| Layer | Question | Source | Present |
|---|---|---|---|
| tool | Does the selected build recognize the key type | ssh-keygen refusal or acceptance of the type | yes |
| provider | Does Signet have a FIDO provider that loads for this build | sibling ssh effective setting and the helper load check, or the macOS native library file | yes |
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
```
