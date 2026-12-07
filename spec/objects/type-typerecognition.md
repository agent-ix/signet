---
id: signet_type_typerecognition
title: TypeRecognition
type: enumeration
object: enumeration
---
# TypeRecognition

The tool layer's answer about one key type, from the selected `ssh-keygen` alone. It is what verification and raw observation consume; no provider or helper question is part of it.

## Values

| Value | Description |
|---|---|
| recognized | The tool accepts the type by name; admits verification |
| refused | The tool refused the type by name; admits nothing |
| unanswered | Neither answer; verification with an expected key type refuses as unavailable |
