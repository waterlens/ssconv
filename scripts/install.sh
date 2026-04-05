#!/usr/bin/env bash
# ssconv install / upgrade / uninstall script for Linux servers.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/waterlens/ssconv/main/scripts/install.sh | bash
#   bash install.sh [action] [options]
#
# Actions:
#   install   (default) Install or reinstall ssconv
#   upgrade   Upgrade to the latest (or specified) version
#   uninstall Remove ssconv, its service, user, and data
#   check     Show installed vs latest version
#   help      Print this help message
#
# Options:
#   -v, --version VERSION   Install a specific version (e.g. v0.1.0)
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
                VERSION="$2"; shift 2 ;;
            -f|--file)
                LOCAL_FILE="$2"; shift 2 ;;
            -r|--repo)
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
  uninstall Remove ssconv, its service, user, and data
  check     Show installed vs latest version
  help      Print this help message

Options:
  -v, --version VERSION   Install a specific version (e.g. v0.1.0)
  -f, --file PATH         Install from a local archive (.tar.gz) or binary
  -r, --repo OWNER/REPO   GitHub repository (default: waterlens/ssconv)
  -y, --yes               Skip confirmation prompts
  --no-systemd            Skip systemd service installation
  -h, --help              Print help

Installed layout:
  Binary:   /usr/local/bin/ssconv
  Config:   /etc/ssconv/ssconv.env
  Data:     /var/lib/ssconv/
  Service:  /etc/systemd/system/ssconv.service

Examples:
  # Install latest
  bash install.sh

  # Install specific version
  bash install.sh install -v v0.2.0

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
        aarch64|arm64)   arch="arm64" ;;
        *)               die "Unsupported architecture: $arch" ;;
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

# -- Download ------------------------------------------------------------------

download_artifact() {
    local version="$1"
    local url="https://github.com/${REPO}/releases/download/${version}/${ARTIFACT_NAME}"
    local tmpdir
    tmpdir="$(mktemp -d)"

    info "Downloading ${ARTIFACT_NAME} (${version})..."
    if ! curl -fSL -o "${tmpdir}/${ARTIFACT_NAME}" "$url"; then
        rm -rf "$tmpdir"
        die "Download failed. Check that version '${version}' exists and has artifact '${ARTIFACT_NAME}'."
    fi

    DOWNLOAD_DIR="$tmpdir"
}

# -- Extract / prepare binary --------------------------------------------------

prepare_binary() {
    local source="$1"
    local tmpdir
    tmpdir="$(mktemp -d)"

    if [[ "$source" == *.tar.gz || "$source" == *.tgz ]]; then
        tar xzf "$source" -C "$tmpdir"
        if [[ ! -f "${tmpdir}/ssconv" ]]; then
            rm -rf "$tmpdir"
            die "Archive does not contain an 'ssconv' binary."
        fi
        PREPARED_BINARY="${tmpdir}/ssconv"
    elif [[ -f "$source" ]]; then
        # Assume it's the binary itself
        cp "$source" "${tmpdir}/ssconv"
        PREPARED_BINARY="${tmpdir}/ssconv"
    else
        die "File not found: $source"
    fi

    chmod +x "$PREPARED_BINARY"
}

# -- Install binary ------------------------------------------------------------

install_binary() {
    local src="$1"
    info "Installing binary to ${BINARY}..."
    install -m 0755 "$src" "$BINARY"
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
    read -rp "$(echo -e "${CYAN}${msg} [y/N]${NC} ")" answer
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

    # Cleanup temp files
    [[ -n "${DOWNLOAD_DIR:-}" ]] && rm -rf "$DOWNLOAD_DIR"
    [[ -n "${PREPARED_BINARY:-}" ]] && rm -f "$PREPARED_BINARY"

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
        [[ -n "${PREPARED_BINARY:-}" ]] && rm -f "$PREPARED_BINARY"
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
        [[ -n "${DOWNLOAD_DIR:-}" ]] && rm -rf "$DOWNLOAD_DIR"
        [[ -n "${PREPARED_BINARY:-}" ]] && rm -f "$PREPARED_BINARY"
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
    info "This will remove ssconv binary, service, user, and data."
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
    if confirm "Remove config (${CONFIG_DIR}) and data (${DATA_DIR})?"; then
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
