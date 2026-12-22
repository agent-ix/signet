// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

import "@typespec/json-schema";
import "@agent-ix/semantic-core";

using TypeSpec.JsonSchema;

namespace AgentIx.Signet;

/** Signet's existing literal wire identity accepts non-Quire identifiers, including SSH principals. */
@pattern("^[A-Za-z0-9@._:/+-]{1,256}$")
scalar LiteralIdentity extends string;

@pattern("^[!-~](?:[ -~]{0,254}[!-~])?$")
scalar DisplayText extends string;

@pattern("^sha256:[a-f0-9]{64}$")
scalar Sha256Digest extends string;

@pattern("^SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$")
scalar SshFingerprint extends string;

@minValue(0)
@maxValue(9007199254740991)
scalar UnixSeconds extends uint64;

@minLength(1)
@maxLength(65536)
@pattern("^[ -~\\r\\n]+$")
scalar SshSignature extends string;

union KeyRole { "companion", "primary" }
union KeyType { "mldsa44_ed25519", "ed25519_sk", "ecdsa_sk", "ecdsa384_sk" }

@extension("additionalProperties", false)
model SignerKey {
  role: KeyRole;
  key_type: KeyType;
  fingerprint: SshFingerprint;
}

@extension("additionalProperties", false)
model ArtifactSubject {
  name: DisplayText;
  digest: Sha256Digest;
}

@extension("additionalProperties", false)
model ApprovalPurpose {
  kind: "ea_approval";
  repository: LiteralIdentity;
  record_id: DisplayText;
}

/** Release ref grammar and unique subject names are also checked by the Signet reader. */
@extension("additionalProperties", false)
model ReleasePurpose {
  kind: "release";
  @minLength(11)
  @maxLength(256)
  @pattern("^refs/tags/[!-~]+$")
  tag: string;
  manifest_digest: Sha256Digest;
  @minItems(2)
  @maxItems(4)
  subjects: ArtifactSubject[];
}

/** Bridge specialization of the existing Signet Statement v2. The decoder
 * additionally checks the relative time window and the exact rendered binding. */
@extension("additionalProperties", false)
model Statement {
  version: 2;
  purpose: ApprovalPurpose | ReleasePurpose;
  audience: LiteralIdentity;
  subject_digest: Sha256Digest;
  principal: LiteralIdentity;
  @minItems(2)
  @maxItems(2)
  @extension("allOf", #[#{prefixItems: #[
    #{properties: #{role: #{`const`: "companion"}, key_type: #{`const`: "mldsa44_ed25519"}}},
    #{properties: #{role: #{`const`: "primary"}, key_type: #{`enum`: #["ed25519_sk", "ecdsa_sk", "ecdsa384_sk"]}}},
  ]}])
  signers: SignerKey[];
  request_id: LiteralIdentity;
  nonce: LiteralIdentity;
  issued_at: UnixSeconds;
  expires_at: UnixSeconds;
}

@extension("additionalProperties", false)
model DisplayBinding {
  renderer_version: 2;
  profile: "full_v2";
  text_digest: Sha256Digest;
}

@extension("additionalProperties", false)
model Request {
  version: 2;
  statement: Statement;
  binding: DisplayBinding;
}

@extension("additionalProperties", false)
model SignatureEntry {
  role: KeyRole;
  signature: SshSignature;
}

@extension("additionalProperties", false)
model Response {
  version: 2;
  request: Request;
  @minItems(2)
  @maxItems(2)
  @extension("allOf", #[#{prefixItems: #[
    #{properties: #{role: #{`const`: "companion"}}},
    #{properties: #{role: #{`const`: "primary"}}},
  ]}])
  signatures: SignatureEntry[];
}

@jsonSchema
@id("urn:agent-ix:signet:git-tag-purpose-proof:v1")
@extension("additionalProperties", false)
model GitTagPurposeProof {
  protocol: "signet.git-tag-purpose-proof/v1";
  response: Response;
}
