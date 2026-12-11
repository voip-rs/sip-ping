FROM docker.io/library/debian:bookworm AS build

RUN --mount=type=cache,target=/var/cache/apt,id=apt-cache-bookworm \
    --mount=type=cache,target=/var/lib/apt/lists,id=apt-lists-bookworm \
    apt-get update && apt-get install -y \
    ca-certificates \
    curl \
    clang \
    llvm \
    binutils

ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
ENV PATH="/usr/local/cargo/bin:${PATH}"

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path

RUN rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl

# ring's C and assembly are freestanding, so clang targets either arch without
# a musl sysroot; linking goes through rust-lld against rustup's musl.
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld" \
    CC_x86_64_unknown_linux_musl=clang \
    CC_aarch64_unknown_linux_musl=clang \
    AR_x86_64_unknown_linux_musl=llvm-ar \
    AR_aarch64_unknown_linux_musl=llvm-ar

WORKDIR /app

# Cargo.lock is only committed on release commits, hence the glob
COPY Cargo.toml Cargo.lock* ./
COPY src ./src

# A dependency pulling in a C library would silently bring back a shared libc.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=cargo-registry \
    --mount=type=cache,target=/usr/local/cargo/git,id=cargo-git \
    --mount=type=cache,target=/app/target,id=cargo-target-sip-ping \
    set -eu; \
    for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do \
        cargo build --release --target "$target" --bin sip-ping; \
    done; \
    mkdir /out; \
    cp target/x86_64-unknown-linux-musl/release/sip-ping /out/sip-ping.amd64; \
    cp target/aarch64-unknown-linux-musl/release/sip-ping /out/sip-ping.arm64; \
    for arch in amd64 arm64; do \
        if readelf -d "/out/sip-ping.$arch" | grep -q NEEDED; then \
            echo "ERROR: sip-ping.$arch links a shared library" >&2; \
            readelf -d "/out/sip-ping.$arch" | grep NEEDED >&2; \
            exit 1; \
        fi; \
    done

FROM scratch
COPY --from=build /out/ /
