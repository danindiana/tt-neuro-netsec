#!/usr/bin/env sh
# ============================================================================
# Single-line curl installer for tt-neuro-netsec
#   https://github.com/danindiana/tt-neuro-netsec
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/danindiana/tt-neuro-netsec/main/install.sh | sh
#
# Optional environment variables:
#   TT_NEURO_VERSION        Release tag to install (default: latest)
#   TT_NEURO_INSTALL_DIR    Destination bin dir (default: /usr/local/bin if writable, else ~/.local/bin)
#   TT_NEURO_FROM_SOURCE    Set to 1 to force building from source
#   TT_NEURO_WITH_TT_METAL  Set to 1 (or auto-detect TT_METAL_HOME) to also build tt-neuro-netsec-tt
# ============================================================================

set -eu

REPO="danindiana/tt-neuro-netsec"
BIN_NAME="tt-neuro-netsec"
CTL_NAME="tt-neuro-ctl"
TUI_NAME="tt-neuro-tui"
VERSION="${TT_NEURO_VERSION:-latest}"
FROM_SOURCE="${TT_NEURO_FROM_SOURCE:-0}"
WITH_TT="${TT_NEURO_WITH_TT_METAL:-auto}"

log() {
    printf '[tt-neuro-netsec] %s\n' "$*"
}

err() {
    printf '[tt-neuro-netsec] ERROR: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "Required command '$1' not found in PATH."
}

detect_os() {
    os="$(uname -s 2>/dev/null || echo unknown)"
    case "$os" in
        Linux) echo "linux" ;;
        *) err "Unsupported OS '$os'. tt-neuro-netsec targets Linux x86_64/aarch64." ;;
    esac
}

detect_arch() {
    arch="$(uname -m 2>/dev/null || echo unknown)"
    case "$arch" in
        x86_64|amd64) echo "x86_64" ;;
        aarch64|arm64) echo "aarch64" ;;
        *) err "Unsupported architecture '$arch'." ;;
    esac
}

choose_install_dir() {
    if [ -n "${TT_NEURO_INSTALL_DIR:-}" ]; then
        echo "$TT_NEURO_INSTALL_DIR"
        return
    fi
    if [ -w "/usr/local/bin" ]; then
        echo "/usr/local/bin"
    else
        echo "${HOME}/.local/bin"
    fi
}

verify_sha256() {
    file="$1"
    sums="$2"
    base="$(basename "$file")"
    if command -v sha256sum >/dev/null 2>&1; then
        expected="$(grep " ${base}\$" "$sums" | awk '{print $1}' | head -n 1 || true)"
        if [ -n "$expected" ]; then
            actual="$(sha256sum "$file" | awk '{print $1}')"
            [ "$expected" = "$actual" ] || err "SHA256 mismatch for ${base} (expected ${expected}, got ${actual})"
            log "Verified SHA256 checksum for ${base}"
        fi
    fi
}

install_from_release() {
    os="$1"
    arch="$2"
    install_dir="$3"
    lib_dir="$4"
    share_dir="$5"
    tmpdir="$6"

    if [ "$VERSION" = "latest" ]; then
        tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
            | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
    else
        tag="$VERSION"
    fi

    [ -n "$tag" ] || return 1
    asset="tt-neuro-netsec-${tag}-${os}-${arch}.tar.gz"
    url="https://github.com/${REPO}/releases/download/${tag}/${asset}"
    sums_url="https://github.com/${REPO}/releases/download/${tag}/SHA256SUMS"

    log "Downloading prebuilt release ${tag} (${os}/${arch})..."
    curl -fsSL "$url" -o "${tmpdir}/${asset}" || return 1
    if curl -fsSL "$sums_url" -o "${tmpdir}/SHA256SUMS" 2>/dev/null; then
        verify_sha256 "${tmpdir}/${asset}" "${tmpdir}/SHA256SUMS"
    fi

    mkdir -p "${tmpdir}/extract"
    tar -xzf "${tmpdir}/${asset}" -C "${tmpdir}/extract"

    mkdir -p "$install_dir" "$lib_dir" "$share_dir"
    cp -f "${tmpdir}/extract/bin/${BIN_NAME}" "${install_dir}/${BIN_NAME}"
    chmod 755 "${install_dir}/${BIN_NAME}"

    if [ -f "${tmpdir}/extract/lib/libtt_neuro_capi.so" ]; then
        cp -f "${tmpdir}/extract/lib/libtt_neuro_capi.so" "${lib_dir}/libtt_neuro_capi.so"
        chmod 755 "${lib_dir}/libtt_neuro_capi.so"
    fi
    if [ -f "${tmpdir}/extract/bin/${CTL_NAME}" ]; then
        cp -f "${tmpdir}/extract/bin/${CTL_NAME}" "${install_dir}/${CTL_NAME}"
        chmod 755 "${install_dir}/${CTL_NAME}"
    fi
    if [ -f "${tmpdir}/extract/bin/${TUI_NAME}" ]; then
        cp -f "${tmpdir}/extract/bin/${TUI_NAME}" "${install_dir}/${TUI_NAME}"
        chmod 755 "${install_dir}/${TUI_NAME}"
    fi
    if [ -d "${tmpdir}/extract/kernels" ]; then
        cp -rf "${tmpdir}/extract/kernels" "${share_dir}/"
    fi
    log "Installed ${BIN_NAME}, ${CTL_NAME}, and ${TUI_NAME} (${tag}) into ${install_dir}"
    return 0
}

install_from_source() {
    install_dir="$1"
    lib_dir="$2"
    share_dir="$3"
    tmpdir="$4"

    need_cmd g++
    need_cmd make
    log "Building tt-neuro-netsec from source (https://github.com/${REPO})..."
    curl -fsSL "https://github.com/${REPO}/archive/refs/heads/main.tar.gz" -o "${tmpdir}/src.tar.gz"
    tar -xzf "${tmpdir}/src.tar.gz" -C "${tmpdir}"
    srcdir="$(find "${tmpdir}" -maxdepth 1 -type d -name 'tt-neuro-netsec-*' | head -n 1)"
    [ -n "$srcdir" ] || err "Failed to locate extracted source directory."

    (
        cd "$srcdir"
        make libs cpu
        if command -v cargo >/dev/null 2>&1; then
            log "Cargo detected — compiling Rust workspace (tt-neuro-dpi + tt-neuro-ctl + Ratatui tt-neuro-tui)..."
            make rust || log "Rust build skipped (non-fatal; C++20 engine ready)."
        fi
        if [ "$WITH_TT" = "1" ] || { [ "$WITH_TT" = "auto" ] && [ -n "${TT_METAL_HOME:-}" ] && [ -x "/usr/bin/clang++-17" ]; }; then
            log "Tenstorrent tt-metal detected — building Grayskull hardware binaries..."
            make tt || log "tt-metal C++ build skipped; portable CPU binary ready."
            if command -v cargo >/dev/null 2>&1; then
                make rust-tt || log "tt-metal Rust build skipped; portable CPU TUI/CTL ready."
            fi
        fi
    )

    mkdir -p "$install_dir" "$lib_dir" "$share_dir"
    cp -f "${srcdir}/bin/${BIN_NAME}" "${install_dir}/${BIN_NAME}"
    chmod 755 "${install_dir}/${BIN_NAME}"
    if [ -f "${srcdir}/lib/libtt_neuro_capi.so" ]; then
        cp -f "${srcdir}/lib/libtt_neuro_capi.so" "${lib_dir}/libtt_neuro_capi.so"
    fi
    if [ -f "${srcdir}/lib/libtt_neuro_capi_tt.so" ]; then
        cp -f "${srcdir}/lib/libtt_neuro_capi_tt.so" "${lib_dir}/libtt_neuro_capi_tt.so"
    fi
    if [ -f "${srcdir}/bin/${CTL_NAME}" ]; then
        cp -f "${srcdir}/bin/${CTL_NAME}" "${install_dir}/${CTL_NAME}"
        chmod 755 "${install_dir}/${CTL_NAME}"
    fi
    if [ -f "${srcdir}/bin/${TUI_NAME}" ]; then
        cp -f "${srcdir}/bin/${TUI_NAME}" "${install_dir}/${TUI_NAME}"
        chmod 755 "${install_dir}/${TUI_NAME}"
    fi
    if [ -f "${srcdir}/bin/tt-neuro-netsec-tt" ]; then
        cp -f "${srcdir}/bin/tt-neuro-netsec-tt" "${install_dir}/tt-neuro-netsec-tt"
        chmod 755 "${install_dir}/tt-neuro-netsec-tt"
    fi
    if [ -f "${srcdir}/bin/tt-neuro-ctl-tt" ]; then
        cp -f "${srcdir}/bin/tt-neuro-ctl-tt" "${install_dir}/tt-neuro-ctl-tt"
        chmod 755 "${install_dir}/tt-neuro-ctl-tt"
    fi
    if [ -f "${srcdir}/bin/tt-neuro-tui-tt" ]; then
        cp -f "${srcdir}/bin/tt-neuro-tui-tt" "${install_dir}/tt-neuro-tui-tt"
        chmod 755 "${install_dir}/tt-neuro-tui-tt"
    fi
    cp -rf "${srcdir}/kernels" "${share_dir}/"
    log "Built and installed from source into ${install_dir}"
}

main() {
    need_cmd curl
    need_cmd tar

    os="$(detect_os)"
    arch="$(detect_arch)"
    install_dir="$(choose_install_dir)"
    parent_dir="$(dirname "$install_dir")"
    lib_dir="${parent_dir}/lib"
    share_dir="${parent_dir}/share/tt-neuro-netsec"

    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT INT TERM

    installed=0
    if [ "$FROM_SOURCE" != "1" ]; then
        if install_from_release "$os" "$arch" "$install_dir" "$lib_dir" "$share_dir" "$tmpdir"; then
            installed=1
        else
            log "Prebuilt release unavailable for ${os}/${arch}; falling back to source build..."
        fi
    fi

    if [ "$installed" -ne 1 ]; then
        install_from_source "$install_dir" "$lib_dir" "$share_dir" "$tmpdir"
    fi

    # Post-install smoke verification
    log "Running post-install self-verification..."
    "${install_dir}/${BIN_NAME}" --version
    "${install_dir}/${BIN_NAME}" audit | tail -n 3
    if [ -x "${install_dir}/${TUI_NAME}" ]; then
        "${install_dir}/${TUI_NAME}" --check-render
    fi

    case ":${PATH}:" in
        *":${install_dir}:"*) ;;
        *)
            log "NOTE: Add ${install_dir} to your PATH:"
            printf '  export PATH="%s:$PATH"\n' "$install_dir"
            ;;
    esac

    log "Installation complete! Try:"
    printf '  %s\n' "${install_dir}/${TUI_NAME}"
    printf '  %s hw-info\n' "${install_dir}/${BIN_NAME}"
    printf '  %s inspect --demo\n' "${install_dir}/${BIN_NAME}"
    printf '  %s benchmark --backend auto\n' "${install_dir}/${BIN_NAME}"
}

main "$@"
