---
id: signet_type_organisationpolicy
title: OrganisationPolicy
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/FR-019', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keyrole', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signermode', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorclass', type: references}
---
# OrganisationPolicy

One immutable revision of whom a receiver trusts, and through what. The receiver writes it by hand as strict JSON of at most 256 KiB. Unknown and repeated fields refuse. Its digest is the SHA-256 of its RFC 8785 bytes and stands for the revision in every record.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| organisation | String | 1..1 | nonEmpty |
| revision | Integer | 1..1 | min: 1 |
| providers | ProviderPolicy | 0..* | |
| authorities | CertificateAuthority | 0..* | |
| subjects | SubjectPolicy | 1..* | |

## Field Rules

- `providers`: each has `issuer`, `audience` (the login client), `algorithms`, `acr` (never `0`), `freshness_seconds` and `capabilities`, a nonempty set of `ownership` and `approval`. One entry per issuer.
- `authorities`: each has `name` (lower-case letters, digits and `-`), `issuer` (the login whose subjects it certifies), `public_key` (one line, no comment) and `maximum_life_seconds`, at most 366 days. One entry per name and per key.
- `subjects`: each has `issuer`, `subject`, `principal`, `account_kind` (`human`, `nonhuman` or `unknown`), `classified_by` (who decided that), `purposes` and `keys`. One entry per issuer and subject. A principal has at most one human per purpose.
- `purposes`: purpose kinds of the verifier policy. A denial of a command is judged as `cli_approval`.
- `keys`: allowed combinations of `role`, `mode` and `declared_class`. A combination that FR-015 admits for no key type refuses.
