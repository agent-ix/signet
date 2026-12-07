---
id: signet_type_errorlayer
title: ErrorLayer
type: enumeration
object: enumeration
---
# ErrorLayer

Which part failed. Every refusal names exactly one, chosen at the site that raises it.

## Values

| Value | Description |
|---|---|
| request | The statement, request or response given |
| policy | The local trust policy or a receiver expectation |
| identity | The key, principal or fingerprint |
| session | A saved session or its lock |
| replay | The nonce store or receiver clock |
| tool | The selected OpenSSH programs |
| provider | The FIDO provider or its helper |
| device | The authenticator |
| output | A destination the caller selected |
| terminal | The local terminal |
