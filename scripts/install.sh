#!/usr/bin/env bash
# ssconv install / upgrade / uninstall script for Linux servers.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/waterlens/ssconv/main/scripts/install.sh | sudo bash
#   bash install.sh [action] [options]
#
# Actions:
#   install   (default) Install or reinstall ssconv
#   upgrade   Upgrade to the latest (or specified) version
#   uninstall Remove ssconv, its service, user, and data (including short links)
#   check     Show installed vs latest version
#   help      Print this help message
#
# Options:
#   -v, --version VERSION   Install a specific version (e.g. v0.2.1)
#   -f, --file PATH         Install from a local archive (.tar.gz) or binary
#   -r, --repo OWNER/REPO   GitHub repository (default: waterlens/ssconv)
#   -y, --yes               Skip confirmation prompts
#   --no-systemd            Skip systemd service installation
#   -h, --help              Print help

set -euo pipefail

# -- Defaults ------------------------------------------------------------------

REPO="waterlens/ssconv"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/ssconv"
DATA_DIR="/var/lib/ssconv"
SERVICE_NAME="ssconv"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
ENV_FILE="${CONFIG_DIR}/ssconv.env"
BINARY="${INSTALL_DIR}/ssconv"

ACTION="install"
VERSION=""
LOCAL_FILE=""
YES=false
NO_SYSTEMD=false

CLEANUP_DIRS=()
DOWNLOAD_DIR=""
PREPARED_BINARY=""

cleanup() {
    local dir
    for dir in "${CLEANUP_DIRS[@]:-}"; do
        [[ -n "$dir" && -d "$dir" ]] && rm -rf "$dir"
    done
}
trap cleanup EXIT

# -- Color helpers -------------------------------------------------------------

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }
die()   { error "$@"; exit 1; }

# -- Argument parsing ----------------------------------------------------------

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            install|upgrade|uninstall|check|help)
                ACTION="$1"; shift ;;
            -v|--version)
                [[ $# -ge 2 ]] || die "Option '$1' requires a value."
                VERSION="$2"; shift 2 ;;
            -f|--file)
                [[ $# -ge 2 ]] || die "Option '$1' requires a value."
                LOCAL_FILE="$2"; shift 2 ;;
            -r|--repo)
                [[ $# -ge 2 ]] || die "Option '$1' requires a value."
                REPO="$2"; shift 2 ;;
            -y|--yes)
                YES=true; shift ;;
            --no-systemd)
                NO_SYSTEMD=true; shift ;;
            -h|--help)
                ACTION="help"; shift ;;
            *)
                die "Unknown argument: $1. Run with 'help' for usage." ;;
        esac
    done
}

# -- Help ----------------------------------------------------------------------

show_help() {
    cat <<'EOF'
ssconv installer

Usage:
  install.sh [action] [options]

Actions:
  install   (default) Install or reinstall ssconv
  upgrade   Upgrade to the latest (or specified) version
  uninstall Remove ssconv, its service, user, and data (including short links)
  check     Show installed vs latest version
  help      Print this help message

Options:
  -v, --version VERSION   Install a specific version (e.g. v0.2.1)
  -f, --file PATH         Install from a local archive (.tar.gz) or binary
  -r, --repo OWNER/REPO   GitHub repository (default: waterlens/ssconv)
  -y, --yes               Skip confirmation prompts
  --no-systemd            Skip systemd service installation
  -h, --help              Print help

Installed layout:
  Binary:   /usr/local/bin/ssconv
  Config:   /etc/ssconv/ssconv.env
  Data:     /var/lib/ssconv/
    cache/    Downloaded rule sets
    profiles/ Hosted short links (back these up; they cannot be recreated)
  Service:  /etc/systemd/system/ssconv.service

Examples:
  # Install latest
  bash install.sh

  # Install specific version
  bash install.sh install -v v0.2.1

  # Install from local archive
  bash install.sh install -f ./ssconv-linux-amd64.tar.gz

  # Upgrade to latest
  bash install.sh upgrade

  # Check for updates
  bash install.sh check

  # Uninstall everything
  bash install.sh uninstall
EOF
}

# -- Platform detection --------------------------------------------------------

detect_platform() {
    local os arch

    os="$(uname -s)"
    case "$os" in
        Linux) os="linux" ;;
        *)     die "Unsupported OS: $os. This script supports Linux only." ;;
    esac

    arch="$(uname -m)"
    case "$arch" in
        x86_64|amd64)   arch="amd64" ;;
        aarch64|arm64)  arch="arm64" ;;
        *)              die "Unsupported architecture: $arch" ;;
    esac

    PLATFORM="${os}"
    ARCH="${arch}"
    ARTIFACT_NAME="ssconv-${PLATFORM}-${ARCH}.tar.gz"
}

# -- Version helpers -----------------------------------------------------------

installed_version() {
    if [[ -x "$BINARY" ]]; then
        "$BINARY" --version 2>/dev/null | awk '{print $2}' || echo ""
    else
        echo ""
    fi
}

latest_version() {
    local url="https://api.github.com/repos/${REPO}/releases/latest"
    local tag
    tag=$(curl -fsSL "$url" 2>/dev/null | grep '"tag_name"' | head -1 | sed 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
    echo "$tag"
}

# Normalize: strip leading 'v' for comparison
normalize_version() {
    echo "${1#v}"
}

# -- Checksum verification -----------------------------------------------------

compute_sha256() {
    local file="$1"
    if command -v sha256sum &>/dev/null; then
        sha256sum "$file" | awk '{print tolower($1)}'
    elif command -v shasum &>/dev/null; then
        shasum -a 256 "$file" | awk '{print tolower($1)}'
    else
        die "Neither sha256sum nor shasum is installed; cannot verify artifact checksum."
    fi
}

verify_checksum() {
    local archive="$1"
    local checksums_file="$2"
    local artifact_name="$3"

    local expected actual
    expected="$(awk -v name="$artifact_name" '
        {
            f = $2
            sub(/^\*/, "", f)
            sub(/^\.\//, "", f)
            if (f == name) {
                print tolower($1)
                exit
            }
        }
    ' "$checksums_file")"

    if [[ -z "$expected" || ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
        die "Could not find a valid SHA-256 entry for '${artifact_name}' in checksums.txt."
    fi

    actual="$(compute_sha256 "$archive")"
    if [[ "$actual" != "$expected" ]]; then
        die "Checksum mismatch for ${artifact_name}! Expected ${expected}, got ${actual}."
    fi

    info "Checksum verified (${artifact_name})."
}

# -- Download ------------------------------------------------------------------

download_artifact() {
    local version="$1"
    local base_url="https://github.com/${REPO}/releases/download/${version}"
    local artifact_url="${base_url}/${ARTIFACT_NAME}"
    local checksums_url="${base_url}/checksums.txt"
    local tmpdir
    tmpdir="$(mktemp -d)"
    CLEANUP_DIRS+=("$tmpdir")

    info "Downloading ${ARTIFACT_NAME} (${version})..."
    if ! curl -fSL -o "${tmpdir}/${ARTIFACT_NAME}" "$artifact_url"; then
        die "Download failed. Check that version '${version}' exists and has artifact '${ARTIFACT_NAME}'."
    fi

    info "Downloading checksums.txt (${version})..."
    if ! curl -fSL -o "${tmpdir}/checksums.txt" "$checksums_url"; then
        die "Failed to download checksums.txt for version '${version}'. Refusing to install unverified artifact."
    fi

    verify_checksum "${tmpdir}/${ARTIFACT_NAME}" "${tmpdir}/checksums.txt" "${ARTIFACT_NAME}"

    DOWNLOAD_DIR="$tmpdir"
}

# -- Extract / prepare binary --------------------------------------------------

prepare_binary() {
    local source="$1"
    local tmpdir
    tmpdir="$(mktemp -d)"
    CLEANUP_DIRS+=("$tmpdir")

    if [[ "$source" == *.tar.gz || "$source" == *.tgz ]]; then
        local entry
        while IFS= read -r entry; do
            case "$entry" in
                ssconv|./ssconv) ;;
                *) die "Unexpected entry '${entry}' in archive '${source}'; refusing to extract." ;;
            esac
        done < <(tar -tzf "$source")

        tar xzf "$source" -C "$tmpdir"
        if [[ ! -f "${tmpdir}/ssconv" || -L "${tmpdir}/ssconv" ]]; then
            die "Archive does not contain a valid regular 'ssconv' binary."
        fi
        PREPARED_BINARY="${tmpdir}/ssconv"
    elif [[ -f "$source" ]]; then
        # Assume it's the binary itself
        cp "$source" "${tmpdir}/ssconv"
        PREPARED_BINARY="${tmpdir}/ssconv"
    else
        die "File not found: $source"
    fi

    chmod 0755 "$PREPARED_BINARY"
}

# -- Install binary ------------------------------------------------------------

install_binary() {
    local src="$1"
    local staging="${BINARY}.tmp.$$"
    info "Installing binary to ${BINARY}..."
    install -m 0755 "$src" "$staging"
    mv -f "$staging" "$BINARY"
}

# -- systemd setup -------------------------------------------------------------

create_user() {
    if ! id "$SERVICE_NAME" &>/dev/null; then
        info "Creating system user '${SERVICE_NAME}'..."
        useradd --system --no-create-home --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_NAME"
    fi
}

install_systemd() {
    if [[ "$NO_SYSTEMD" == true ]]; then
        return
    fi

    if ! command -v systemctl &>/dev/null; then
        warn "systemctl not found -- skipping systemd setup."
        return
    fi

    create_user

    # Config directory
    mkdir -p "$CONFIG_DIR"

    # Data directory
    mkdir -p "$DATA_DIR/cache"
    chown -R "${SERVICE_NAME}:${SERVICE_NAME}" "$DATA_DIR"

    # Environment file -- only create if absent (preserve user edits)
    if [[ ! -f "$ENV_FILE" ]]; then
        info "Installing default config to ${ENV_FILE}..."
        cat > "$ENV_FILE" <<'ENVEOF'
# ssconv service configuration
# Edit this file then run: systemctl restart ssconv

# Arguments passed to `ssconv serve`.
# See `ssconv serve --help` for all options.
SSCONV_SERVE_ARGS="--listen 0.0.0.0:7694 --cache-dir /var/lib/ssconv/cache --with-frontend 7695"
ENVEOF
        chown root:root "$ENV_FILE"
        chmod 644 "$ENV_FILE"
    else
        info "Config ${ENV_FILE} already exists -- not overwriting."
    fi

    # Service unit -- always overwrite (ships with binary)
    info "Installing systemd service..."
    cat > "$SERVICE_FILE" <<'UNITEOF'
[Unit]
Description=ssconv subscription converter
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ssconv
Group=ssconv
EnvironmentFile=/etc/ssconv/ssconv.env
ExecStart=/usr/local/bin/ssconv serve $SSCONV_SERVE_ARGS
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

WorkingDirectory=/var/lib/ssconv
CacheDirectory=ssconv
StateDirectory=ssconv

NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ssconv
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNITEOF

    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" 2>/dev/null || true
    info "Service installed and enabled. Start with: systemctl start ${SERVICE_NAME}"
}

# -- Confirm prompt ------------------------------------------------------------

confirm() {
    if [[ "$YES" == true ]]; then
        return 0
    fi
    local msg="${1:-Continue?}"
    local answer=""
    if [[ -t 0 ]]; then
        read -rp "$(echo -e "${CYAN}${msg} [y/N]${NC} ")" answer || return 1
    elif [[ -r /dev/tty ]]; then
        read -rp "$(echo -e "${CYAN}${msg} [y/N]${NC} ")" answer </dev/tty || return 1
    else
        die "Cannot prompt for confirmation without a TTY. Re-run with -y / --yes to proceed non-interactively."
    fi
    [[ "$answer" =~ ^[Yy]$ ]]
}

# -- Actions -------------------------------------------------------------------

do_install() {
    detect_platform
    info "Platform: ${PLATFORM}/${ARCH}"

    local current
    current="$(installed_version)"
    if [[ -n "$current" ]]; then
        warn "ssconv ${current} is already installed. This will overwrite it."
        if ! confirm "Proceed with install?"; then
            die "Aborted."
        fi
    fi

    if [[ -n "$LOCAL_FILE" ]]; then
        info "Installing from local file: ${LOCAL_FILE}"
        prepare_binary "$LOCAL_FILE"
    else
        if [[ -z "$VERSION" ]]; then
            VERSION="$(latest_version)"
            if [[ -z "$VERSION" ]]; then
                die "Could not determine latest version. Specify one with -v."
            fi
        fi
        # Ensure version has 'v' prefix for GitHub release tag
        [[ "$VERSION" == v* ]] || VERSION="v${VERSION}"

        download_artifact "$VERSION"
        prepare_binary "${DOWNLOAD_DIR}/${ARTIFACT_NAME}"
    fi

    install_binary "$PREPARED_BINARY"
    install_systemd

    echo ""
    info "ssconv installed successfully!"
    local ver
    ver="$(installed_version)"
    [[ -n "$ver" ]] && info "Version: ${ver}"
    echo ""
    echo "  Configure:  ${ENV_FILE}"
    echo "  Start:      systemctl start ${SERVICE_NAME}"
    echo "  Status:     systemctl status ${SERVICE_NAME}"
    echo "  Logs:       journalctl -u ${SERVICE_NAME} -f"
    echo ""
}

do_upgrade() {
    detect_platform

    local current
    current="$(installed_version)"
    if [[ -z "$current" ]]; then
        die "ssconv is not installed. Run 'install' first."
    fi

    if [[ -n "$LOCAL_FILE" ]]; then
        info "Upgrading from local file: ${LOCAL_FILE}"
        prepare_binary "$LOCAL_FILE"
        install_binary "$PREPARED_BINARY"
    else
        if [[ -z "$VERSION" ]]; then
            VERSION="$(latest_version)"
            if [[ -z "$VERSION" ]]; then
                die "Could not determine latest version."
            fi
        fi
        [[ "$VERSION" == v* ]] || VERSION="v${VERSION}"

        local target_norm current_norm
        target_norm="$(normalize_version "$VERSION")"
        current_norm="$(normalize_version "$current")"
        if [[ "$target_norm" == "$current_norm" ]]; then
            info "Already at version ${current}. Nothing to do."
            return
        fi

        info "Upgrading: ${current} -> ${VERSION}"
        download_artifact "$VERSION"
        prepare_binary "${DOWNLOAD_DIR}/${ARTIFACT_NAME}"
        install_binary "$PREPARED_BINARY"
    fi

    # Reinstall unit file (may have changed between versions)
    install_systemd

    # Restart if running
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        info "Restarting service..."
        systemctl restart "$SERVICE_NAME"
    fi

    info "Upgrade complete! Version: $(installed_version)"
}

do_uninstall() {
    info "This will remove the ssconv binary and service, and, if you agree, its config, data and user."
    if ! confirm "Are you sure?"; then
        die "Aborted."
    fi

    # Stop and disable service
    if command -v systemctl &>/dev/null; then
        if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
            info "Stopping service..."
            systemctl stop "$SERVICE_NAME"
        fi
        if systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; then
            systemctl disable "$SERVICE_NAME" 2>/dev/null || true
        fi
        if [[ -f "$SERVICE_FILE" ]]; then
            info "Removing service file..."
            rm -f "$SERVICE_FILE"
            systemctl daemon-reload
        fi
    fi

    # Remove binary
    if [[ -f "$BINARY" ]]; then
        info "Removing binary..."
        rm -f "$BINARY"
    fi

    # Remove config and data
    if confirm "Remove config (${CONFIG_DIR}) and data (${DATA_DIR}), including all stored short links?"; then
        rm -rf "$CONFIG_DIR" "$DATA_DIR"
        info "Config and data removed."
    else
        info "Config and data preserved."
    fi

    # Remove user
    if id "$SERVICE_NAME" &>/dev/null; then
        if confirm "Remove system user '${SERVICE_NAME}'?"; then
            userdel "$SERVICE_NAME" 2>/dev/null || true
            info "User removed."
        fi
    fi

    info "ssconv uninstalled."
}

do_check() {
    local current latest
    current="$(installed_version)"
    latest="$(latest_version)"

    if [[ -z "$current" ]]; then
        echo "Installed: (not installed)"
    else
        echo "Installed: ${current}"
    fi

    if [[ -z "$latest" ]]; then
        echo "Latest:    (could not determine)"
    else
        echo "Latest:    ${latest}"
    fi

    if [[ -n "$current" && -n "$latest" ]]; then
        local cn ln
        cn="$(normalize_version "$current")"
        ln="$(normalize_version "$latest")"
        if [[ "$cn" == "$ln" ]]; then
            info "Up to date."
        else
            warn "Update available. Run: install.sh upgrade"
        fi
    fi
}

# -- Main ----------------------------------------------------------------------

main() {
    parse_args "$@"

    case "$ACTION" in
        help)
            show_help
            exit 0
            ;;
        check)
            do_check
            ;;
        install)
            if [[ "$(id -u)" -ne 0 ]]; then
                die "This script must be run as root (or via sudo)."
            fi
            do_install
            ;;
        upgrade)
            if [[ "$(id -u)" -ne 0 ]]; then
                die "This script must be run as root (or via sudo)."
            fi
            do_upgrade
            ;;
        uninstall)
            if [[ "$(id -u)" -ne 0 ]]; then
                die "This script must be run as root (or via sudo)."
            fi
            do_uninstall
            ;;
        *)
            die "Unknown action: ${ACTION}"
            ;;
    esac
}

main "$@"
