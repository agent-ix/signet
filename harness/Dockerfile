# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Agent-IX
#
# Test image for Signet's authenticator paths. Build and run it with
# `make fido-harness` from the repository root; it is never published.

ARG SIGNET_REGISTRATION_PROVIDER=registration-provider-real
FROM rust:1.98.1-bookworm AS base
RUN apt-get update \
 && apt-get install -y --no-install-recommends libfido2-dev libcbor-dev libssl-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

FROM base AS openssh
# SHA256 published for this tarball in the OpenSSH 10.6p2 release notes
# (https://www.openssh.org/releasenotes.html), there in base64:
# muRIcgkM8vBrPPn/FH5/FvMJZxNAdj7S+ZJIOYrinVs=
# BuildKit fails the build when the download differs.
ADD --checksum=sha256:9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b \
    https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.6p2.tar.gz /usr/src/openssh.tar.gz
RUN mkdir /usr/src/openssh \
 && tar -xzf /usr/src/openssh.tar.gz -C /usr/src/openssh --strip-components=1
WORKDIR /usr/src/openssh
RUN ./configure --prefix=/opt/signet-harness/openssh --with-security-key-builtin \
 && make -j4 ssh ssh-keygen ssh-sk-helper ssh-agent ssh-add sshd sshd-session sshd-auth \
 && install -D -m 0755 -t /opt/signet-harness/openssh/sbin sshd \
 && install -D -m 0755 -t /opt/signet-harness/openssh/libexec sshd-session sshd-auth \
 && install -D -m 0755 -t /opt/signet-harness/openssh/bin ssh-agent ssh-add \
 && install -D -m 0755 ssh /opt/signet-harness/openssh/bin/ssh \
 && install -D -m 0755 ssh-keygen /opt/signet-harness/openssh/bin/ssh-keygen \
 && install -D -m 0755 ssh-sk-helper /opt/signet-harness/openssh/libexec/ssh-sk-helper

FROM openssh AS registration-provider-build
RUN make clean \
 && ./configure --prefix=/opt/signet-registration/openssh --with-security-key-builtin \
 && make -j4 ssh ssh-keygen ssh-sk-helper \
 && install -D -m 0755 ssh /opt/signet-registration/openssh/bin/ssh \
 && install -D -m 0755 ssh-keygen /opt/signet-registration/openssh/bin/ssh-keygen \
 && install -D -m 0755 ssh-sk-helper /opt/signet-registration/openssh/libexec/ssh-sk-helper

FROM registration-provider-build AS registration-provider-real
RUN make -j4 -B sk-usbhid.o 'CC=cc -Dfido_dev_make_cred=signet_fido_dev_make_cred'
ENV SIGNET_REGISTRATION_PACKAGE_POLICY=linux-readonly-v1

FROM registration-provider-build AS registration-provider-fixture
COPY harness/tests/fixtures/registration_provider.rs /usr/src/registration_provider.rs
RUN rustc --edition=2021 --crate-type=lib --emit=obj -C panic=abort -C opt-level=2 \
    /usr/src/registration_provider.rs -o /usr/src/openssh/sk-usbhid.o
ENV SIGNET_REGISTRATION_PACKAGE_POLICY=linux-fixture-readonly-v1

FROM ${SIGNET_REGISTRATION_PROVIDER} AS registration-package
ENV CARGO_HOME=/registration-cargo CARGO_TARGET_DIR=/registration-target \
    SIGNET_REGISTRATION_OPENSSH_BUILD=/usr/src/openssh \
    SIGNET_REGISTRATION_PACKAGE_ROOT=/opt/signet-registration
COPY Cargo.toml Cargo.lock build.rs /src/
COPY src /src/src
COPY helpers/windows /src/helpers/windows
COPY helpers/linux /src/helpers/linux
COPY assets /src/assets
COPY spec/assurance/golden-vectors-v2.json /src/spec/assurance/
COPY spec/objects /src/spec/objects
COPY tests /src/tests
WORKDIR /src
RUN cargo build -j 4 --locked --features registration-worker --bin signet \
 && install -D -m 0755 /registration-target/debug/signet /opt/signet-registration/signet
RUN cargo test -j 4 --locked --features registration-worker --test pty_contract --no-run
RUN useradd --create-home harness
USER harness
ENTRYPOINT ["/opt/signet-registration/signet"]

FROM base
COPY --from=openssh /opt/signet-harness /opt/signet-harness
# The scenarios run unprivileged. This user owns the harness files so a test can
# hard link the stand-in into its own installation.
RUN useradd --create-home harness \
 && mkdir -p /opt/signet-harness/bin /opt/signet-harness/lib /src \
 && chown harness /opt/signet-harness/bin /opt/signet-harness/lib /src
RUN apt-get update \
 && apt-get install -y --no-install-recommends swtpm tpm2-openssl libtss2-tcti-swtpm0 openssl \
 && rm -rf /var/lib/apt/lists/*
USER harness
ENV CARGO_HOME=/home/harness/cargo CARGO_TARGET_DIR=/home/harness/target
COPY --chown=harness Cargo.toml Cargo.lock build.rs /src/
COPY --chown=harness src /src/src
COPY --chown=harness helpers/windows /src/helpers/windows
COPY --chown=harness helpers/linux /src/helpers/linux
COPY --chown=harness assets /src/assets
# The scenarios read the golden vectors.
COPY --chown=harness spec/assurance/golden-vectors-v2.json /src/spec/assurance/
# The unit tests read the object types and the Git tag proof schema.
COPY --chown=harness spec/objects /src/spec/objects
COPY --chown=harness schemas /src/schemas
# Signet's manifest names its test targets, so cargo needs them present.
COPY --chown=harness tests /src/tests
# The helper boundary's ABI tests; its Swift tests need macOS.
COPY --chown=harness helpers/macos/bridge /src/helpers/macos/bridge
WORKDIR /src
RUN cargo test -j 4 --locked --release --features fingerprint-broker --lib -- native::tests:: native::linux:: --test-threads=4
RUN --network=none cargo test -j 4 --locked --release --features fingerprint-broker --lib -- software_tpm_generates_and_signs_without_a_device --ignored --test-threads=4
RUN cargo build -j 4 --locked --release --features fingerprint-broker --bin signet-fingerprint-broker
# Signet is built on its own, from its own manifest and lockfile.
RUN cargo build -j 4 --release --locked --bin signet \
 && cp /home/harness/target/release/signet /opt/signet-harness/bin/signet
# Build the ordinary Signet suite and the image-only tests for offline execution.
RUN cargo test -j 4 --release --locked --no-run
RUN cargo test -j 4 --release --locked --manifest-path helpers/macos/bridge/Cargo.toml \
     --test abi_contract --no-run
COPY --chown=harness harness /src/harness
# The routing scenario runs the ssh line this page documents.
COPY --chown=harness docs/approval-routing.md /src/docs/
RUN cargo build -j 4 --release --locked --manifest-path harness/Cargo.toml \
 && cargo test -j 4 --release --locked --manifest-path harness/Cargo.toml --features image-tests --no-run \
 && cp /home/harness/target/release/ssh-keygen-stand-in /opt/signet-harness/bin/ \
 && cp /home/harness/target/release/libsignet_fido_harness.so /opt/signet-harness/lib/
CMD ["cargo", "test", "-j", "4", "--release", "--frozen", "--manifest-path", "harness/Cargo.toml", \
     "--features", "image-tests", "--", "--test-threads=4"]
