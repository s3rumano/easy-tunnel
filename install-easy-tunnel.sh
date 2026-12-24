#!/usr/bin/env bash
# install-easy-tunnel.sh — v1.5, Easy Tunnel
# WireGuard em network namespace: Discord, qBittorrent e outros
# programas escolhidos na GUI (atalhos "Programa (VPN)") usam o
# mesmo túnel. Nomes internos (serviço/namespace/helper) continuam os
# mesmos das versões anteriores, para não quebrar a instalação existente.
# CachyOS / Arch Linux + KDE Plasma
#
# Uso:
#   sudo bash install-easy-tunnel.sh
#   sudo bash install-easy-tunnel.sh --yes   # instala dependências sem perguntar
#
# O instalador NÃO exige um .conf em caminho fixo. Depois de instalar,
# abra "Easy Tunnel" no menu e escolha qualquer .conf.

set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
GUI_SOURCE="${SCRIPT_DIR}/easy-tunnel.py"
ICON_SOURCE="${SCRIPT_DIR}/easy-tunnel.svg"
ICON_DEST="/usr/share/icons/hicolor/scalable/apps/easy-tunnel.svg"

HELPER="/usr/local/sbin/discord-vpn"
LAUNCHER="/usr/local/bin/discord-vpn-launcher"
VPN_LAUNCHER="/usr/local/bin/vpn-launcher"
GUI_DEST="/usr/local/bin/easy-tunnel"
SERVICE="/etc/systemd/system/discord-vpn.service"
DESKTOP_DISCORD="/usr/share/applications/discord-vpn.desktop"
DESKTOP_GUI="/usr/share/applications/easy-tunnel.desktop"
INSTALLED_CONF="/etc/wireguard/wg-discord.conf"

ASSUME_YES=0
for arg in "$@"; do
    case "$arg" in
        --yes|-y) ASSUME_YES=1 ;;
        --help|-h)
            printf 'Uso: sudo bash %s [--yes]\n' "$0"
            exit 0
            ;;
        *) printf 'Argumento desconhecido: %s\n' "$arg" >&2; exit 2 ;;
    esac
done

say() { printf '\n[Túnel VPN] %s\n' "$*"; }
die() { printf '\n[ERRO] %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Execute com sudo: sudo bash $0"
[[ -f "$GUI_SOURCE" ]] || die "Não encontrei easy-tunnel.py ao lado do instalador."
[[ -f "$ICON_SOURCE" ]] || die "Não encontrei easy-tunnel.svg ao lado do instalador."
command -v pacman >/dev/null 2>&1 || die "Este instalador foi feito para CachyOS/Arch Linux (pacman não encontrado)."

packages=(wireguard-tools iproute2 python-pyqt6 polkit curl)
missing=()
for package in "${packages[@]}"; do
    pacman -Qq "$package" >/dev/null 2>&1 || missing+=("$package")
done

if ((${#missing[@]})); then
    say "Dependências ausentes: ${missing[*]}"
    if (( ! ASSUME_YES )); then
        if [[ ! -t 0 ]]; then
            die "Execute novamente com --yes para instalar as dependências."
        fi
        read -r -p "Instalar com 'pacman -Syu --needed ${missing[*]}'? [s/N] " answer
        case "${answer,,}" in
            s|sim|y|yes) ;;
            *) die "Instalação cancelada." ;;
        esac
    fi
    # -Syu evita partial upgrade, que não é suportado no Arch/CachyOS.
    pacman -Syu --needed --noconfirm "${missing[@]}"
fi

TMPDIR_INSTALL="$(mktemp -d)"
cleanup_installer() { rm -rf "$TMPDIR_INSTALL"; }
trap cleanup_installer EXIT

install -d -o root -g root -m 711 /etc/wireguard
# Cofre de perfis: só root entra (700); cada .conf guardado fica 600.
install -d -o root -g root -m 700 /etc/wireguard/profiles
install -d -o root -g root -m 755 /usr/local/bin /usr/local/sbin /usr/share/applications /usr/share/icons/hicolor/scalable/apps
install -o root -g root -m 755 "$GUI_SOURCE" "$GUI_DEST"
install -o root -g root -m 644 "$ICON_SOURCE" "$ICON_DEST"
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------------------
# Helper root: sobe/derruba o namespace e instala perfis escolhidos na GUI.
# ---------------------------------------------------------------------------
cat > "${TMPDIR_INSTALL}/discord-vpn" <<'HELPER_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

NS="discord-vpn"
IF="wg-discord"
CONF="/etc/wireguard/wg-discord.conf"
DNS_DIR="/etc/netns/${NS}"
# Escolha de DNS feita na GUI (um servidor por linha). Ausente/vazio =
# usar o DNS do próprio perfil .conf.
DNS_CHOICE="/etc/wireguard/wg-discord.dns"
# Escolha de IPv6 feita na GUI: "on" ou "off" (600 root). Ausente ou
# inválido = off, o padrão seguro: namespace só IPv4. Lido pelo up,
# para o serviço subir no boot do mesmo jeito que foi ativado.
IPV6_CHOICE="/etc/wireguard/wg-discord.ipv6"
# Registro público do perfil ativo: nome de origem + SHA-256 do conteúdo
# instalado, sem nenhum segredo. A GUI lê para marcar o perfil com ✓.
ACTIVE_RECORD="/etc/wireguard/wg-discord.active"
# Cofre de perfis importados: pasta 700 root, arquivos 600 root.
# A GUI nunca lê esses arquivos; só pede metadados sem chaves ao helper.
VAULT_DIR="/etc/wireguard/profiles"
TMP_FILE=""

log() { printf '[discord-vpn] %s\n' "$*"; }
fail() { log "ERRO: $*"; exit 1; }

# Imprime todos os valores de uma chave dentro de uma seção.
# Uso: get_values interface Address | get_values peer AllowedIPs
get_values() {
    local wanted_section="$1"
    local wanted_key="$2"
    awk -F= -v wanted_section="$wanted_section" -v wanted_key="$wanted_key" '
      function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
      /^[[:space:]]*[#;]/ { next }
      /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
        section = $0
        gsub(/^[[:space:]]*\[|\][[:space:]]*$/, "", section)
        section = tolower(trim(section))
        next
      }
      {
        if (section != tolower(wanted_section)) next
        eq = index($0, "=")
        if (!eq) next
        key = tolower(trim(substr($0, 1, eq - 1)))
        if (key == tolower(wanted_key)) {
          print trim(substr($0, eq + 1))
        }
      }' "$CONF"
}

validate_profile_file() {
    local file="$1"
    [[ -f "$file" ]] || fail "Arquivo não encontrado: $file"
    [[ ! -L "$file" ]] || fail "Por segurança, o perfil instalado não pode ser um link simbólico: $file"

    local size
    size="$(stat -c '%s' "$file")"
    (( size > 0 && size <= 65536 )) || fail "Tamanho inesperado para um .conf WireGuard: ${size} bytes"

    grep -Eiq '^[[:space:]]*\[Interface\][[:space:]]*$' "$file" || fail "Seção [Interface] ausente."
    grep -Eiq '^[[:space:]]*\[Peer\][[:space:]]*$' "$file" || fail "Seção [Peer] ausente."
    grep -Eiq '^[[:space:]]*PrivateKey[[:space:]]*=' "$file" || fail "PrivateKey ausente."
    grep -Eiq '^[[:space:]]*Address[[:space:]]*=' "$file" || fail "Address ausente."
    grep -Eiq '^[[:space:]]*PublicKey[[:space:]]*=' "$file" || fail "PublicKey ausente."
    grep -Eiq '^[[:space:]]*Endpoint[[:space:]]*=' "$file" || fail "Endpoint ausente."
    grep -Eiq '^[[:space:]]*AllowedIPs[[:space:]]*=' "$file" || fail "AllowedIPs ausente."
}

# Valida uma lista "ip1,ip2,..." de servidores DNS (IPv4/IPv6, 1 a 4).
# Imprime os servidores normalizados, um por linha. Nunca confia só na GUI.
validate_dns_list() {
    local list="$1"
    python3 - "$list" <<'PYEOF'
import ipaddress
import sys

parts = [p.strip() for p in sys.argv[1].split(",") if p.strip()]
if not 1 <= len(parts) <= 4:
    sys.exit(1)
seen = []
for part in parts:
    try:
        normalized = str(ipaddress.ip_address(part))
    except ValueError:
        sys.exit(1)
    if normalized not in seen:
        seen.append(normalized)
print("\n".join(seen))
PYEOF
}

install_profile() {
    local source="${1:-}"
    [[ -n "$source" ]] || fail "Uso: $0 install-profile /caminho/perfil.conf [--dns ip1,ip2 | --dns-profile] [--ipv6 on|off]"
    shift || true

    # DNS escolhido na GUI: "" = manter o que já estava, "profile" =
    # voltar ao DNS do .conf, senão lista validada de servidores.
    local dns_choice="" dns_servers=""
    # IPv6: "" = manter a escolha anterior guardada; "on"/"off" grava.
    # Qualquer outro valor é recusado antes de tocar em qualquer arquivo.
    local ipv6_choice=""
    while (($#)); do
        case "$1" in
            --ipv6)
                case "${2:-}" in
                    on|off) ipv6_choice="$2" ;;
                    *) fail "--ipv6 aceita só 'on' ou 'off' (recebido: ${2:-vazio}); perfil atual não foi alterado." ;;
                esac
                shift 2
                ;;
            --dns)
                [[ -n "${2:-}" ]] || fail "--dns precisa de uma lista de servidores."
                dns_servers="$(validate_dns_list "$2")" \
                    || fail "Servidor DNS inválido: $2 (perfil atual não foi alterado)."
                dns_choice="custom"
                shift 2
                ;;
            --dns-profile)
                dns_choice="profile"
                shift
                ;;
            *) fail "Argumento desconhecido para install-profile: $1" ;;
        esac
    done

    validate_profile_file "$source"

    if pgrep -ix discord >/dev/null 2>&1; then
        fail "Feche o Discord antes de trocar o perfil VPN."
    fi

    install -d -o root -g root -m 711 /etc/wireguard
    local tmp
    tmp="$(mktemp /etc/wireguard/.wg-discord.conf.XXXXXX)"
    # shellcheck disable=SC2064
    trap "rm -f '$tmp'" EXIT
    install -o root -g root -m 600 "$source" "$tmp"
    mv -f "$tmp" "$CONF"
    chown root:root "$CONF"
    chmod 600 "$CONF"
    trap - EXIT

    case "$dns_choice" in
        custom)
            local dns_tmp
            dns_tmp="$(mktemp /etc/wireguard/.wg-discord.dns.XXXXXX)"
            printf '%s\n' "$dns_servers" > "$dns_tmp"
            chmod 600 "$dns_tmp"
            chown root:root "$dns_tmp"
            mv -f "$dns_tmp" "$DNS_CHOICE"
            log "DNS do túnel definido para: $(printf '%s' "$dns_servers" | paste -sd, -)"
            ;;
        profile)
            rm -f "$DNS_CHOICE"
            log "DNS do túnel: usando o DNS do próprio perfil."
            ;;
    esac

    if [[ -n "$ipv6_choice" ]]; then
        local ipv6_tmp
        ipv6_tmp="$(mktemp /etc/wireguard/.wg-discord.ipv6.XXXXXX)"
        printf '%s\n' "$ipv6_choice" > "$ipv6_tmp"
        chmod 600 "$ipv6_tmp"
        chown root:root "$ipv6_tmp"
        mv -f "$ipv6_tmp" "$IPV6_CHOICE"
        if [[ "$ipv6_choice" == "on" ]]; then
            log "IPv6 no túnel: ligado (só faz efeito se o perfil tiver Address IPv6)."
        else
            log "IPv6 no túnel: desligado (namespace só IPv4)."
        fi
    fi

    systemctl daemon-reload
    systemctl restart discord-vpn.service

    # Registro do perfil ativo, sem segredo: nome de origem + hash.
    local active_tmp active_hash active_name
    active_hash="$(sha256sum "$CONF" | awk '{print $1}')"
    active_name="$(basename "$source" | tr '\n\r' '  ')"
    active_tmp="$(mktemp /etc/wireguard/.wg-discord.active.XXXXXX)"
    printf 'name=%s\nsha256=%s\n' "$active_name" "$active_hash" > "$active_tmp"
    chmod 644 "$active_tmp"
    chown root:root "$active_tmp"
    mv -f "$active_tmp" "$ACTIVE_RECORD"
    log "Perfil instalado em $CONF e serviço reiniciado."
}

# --- Cofre de perfis -------------------------------------------------------
# Nome seguro dentro do cofre: só [A-Za-z0-9._-], sem começar com ponto,
# sem "..", sempre terminando em .conf. Qualquer outra coisa é recusada,
# o que elimina path traversal por construção.
validate_vault_name() {
    local name="$1"
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*\.conf$ ]] || return 1
    [[ "$name" != *".."* ]] || return 1
    (( ${#name} <= 128 )) || return 1
    return 0
}

# Transforma o nome de um arquivo importado em nome seguro do cofre.
# Imprime o nome sanitizado ou nada, se não sobrar nome aproveitável.
sanitize_profile_name() {
    local base sanitized
    base="$(basename -- "$1")"
    sanitized="$(printf '%s' "$base" | tr -c 'A-Za-z0-9._-' '_')"
    # Remove pontos iniciais (arquivo oculto / "." / "..").
    while [[ "$sanitized" == .* ]]; do sanitized="${sanitized#.}"; done
    [[ -n "$sanitized" ]] || return 1
    if [[ "$sanitized" != *.conf ]]; then
        sanitized="${sanitized}.conf"
    fi
    [[ "$sanitized" != ".conf" ]] || return 1
    validate_vault_name "$sanitized" || return 1
    printf '%s' "$sanitized"
}

ensure_vault_dir() {
    install -d -o root -g root -m 700 "$VAULT_DIR"
    # Confere de verdade: pasta do cofre tem que ser 700 root:root.
    local perms owner
    perms="$(stat -c '%a' "$VAULT_DIR")"
    owner="$(stat -c '%U:%G' "$VAULT_DIR")"
    [[ "$perms" == "700" && "$owner" == "root:root" ]] \
        || fail "Permissões inesperadas em $VAULT_DIR ($perms $owner); importação cancelada."
}

# Importa um .conf para o cofre. Recusa symlink e arquivo não regular.
# Se já existir perfil com o mesmo nome: conteúdo igual = já importado
# (sucesso, sem tocar); conteúdo diferente = erro pedindo renomear,
# nunca sobrescreve em silêncio. Escrita atômica via arquivo temporário
# dentro do próprio cofre, permissões conferidas após copiar.
import_profile() {
    local source="${1:-}"
    [[ -n "$source" && $# -eq 1 ]] || fail "Uso: $0 import-profile /caminho/perfil.conf"
    [[ ! -L "$source" ]] || fail "Por segurança, não importo link simbólico: $source"
    [[ -f "$source" ]] || fail "Arquivo regular não encontrado: $source"
    validate_profile_file "$source"

    local name dest
    name="$(sanitize_profile_name "$source")" \
        || fail "Nome de arquivo não aproveitável para o cofre: $(basename -- "$source")"
    ensure_vault_dir
    dest="${VAULT_DIR}/${name}"

    local source_hash
    source_hash="$(sha256sum "$source" | awk '{print $1}')"
    if [[ -e "$dest" || -L "$dest" ]]; then
        if [[ -f "$dest" && ! -L "$dest" ]] \
            && [[ "$(sha256sum "$dest" | awk '{print $1}')" == "$source_hash" ]]; then
            log "Perfil já estava no cofre: $name"
            return 0
        fi
        fail "Já existe um perfil diferente chamado '$name' no cofre. Renomeie o arquivo e importe de novo."
    fi

    local tmp
    tmp="$(mktemp "${VAULT_DIR}/.import.XXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -f '$tmp'" EXIT
    install -o root -g root -m 600 "$source" "$tmp"
    # Confere conteúdo e permissões antes de o perfil existir no cofre.
    [[ "$(sha256sum "$tmp" | awk '{print $1}')" == "$source_hash" ]] \
        || fail "Cópia para o cofre não conferiu (hash diferente); nada foi importado."
    local perms owner
    perms="$(stat -c '%a' "$tmp")"
    owner="$(stat -c '%U:%G' "$tmp")"
    [[ "$perms" == "600" && "$owner" == "root:root" ]] \
        || fail "Permissões inesperadas na cópia ($perms $owner); nada foi importado."
    mv -f "$tmp" "$dest"
    trap - EXIT
    chmod 600 "$dest"
    chown root:root "$dest"
    log "Perfil guardado no cofre: $name"
}

# Importa vários .conf numa chamada só (uma senha para a leva inteira).
# Continua nos demais se um falhar; sai com código 1 se algum falhou.
import_profiles() {
    (( $# >= 1 )) || fail "Uso: $0 import-profiles /caminho/a.conf [/caminho/b.conf ...]"
    local failures=0 file
    for file in "$@"; do
        if ! ( import_profile "$file" ); then
            failures=$((failures + 1))
        fi
    done
    if (( failures )); then
        fail "$failures arquivo(s) não foram importados (veja as mensagens acima)."
    fi
}

# Metadados de todos os perfis do cofre em JSON, SEM chaves: nunca lê
# PrivateKey/PresharedKey para a saída — só registra se estão presentes.
list_profiles() {
    ensure_vault_dir
    VAULT_DIR="$VAULT_DIR" python3 <<'PYEOF'
import hashlib
import ipaddress
import json
import os
from datetime import datetime
from pathlib import Path

vault = Path(os.environ["VAULT_DIR"])
records = []
for entry in sorted(vault.iterdir(), key=lambda p: p.name):
    if entry.is_symlink() or not entry.is_file() or entry.suffix != ".conf":
        continue
    record = {
        "name": entry.name,
        "path": str(entry),
        "endpoint": "",
        "addresses": [],
        "dns": [],
        "allowed_ips": [],
        "mtu": "",
        "persistent_keepalive": "",
        "peer_count": 0,
        "has_private_key": False,
        "has_preshared_key": False,
        "public_key_fingerprint": "",
        "content_sha256": "",
        "modified": "",
        "valid": False,
        "errors": [],
        "warnings": [],
        "in_vault": True,
    }
    try:
        stat = entry.stat()
        record["modified"] = datetime.fromtimestamp(stat.st_mtime).astimezone().isoformat(timespec="seconds")
        raw = entry.read_bytes()
        record["content_sha256"] = hashlib.sha256(raw).hexdigest()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        record["errors"].append("Não foi possível ler o perfil do cofre.")
        records.append(record)
        continue

    sections = []
    current = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = {}
            sections.append((line[1:-1].strip().lower(), current))
            continue
        if current is None or "=" not in line:
            continue
        key, value = line.split("=", 1)
        current.setdefault(key.strip().lower(), []).append(value.strip())

    interfaces = [data for name, data in sections if name == "interface"]
    peers = [data for name, data in sections if name == "peer"]
    record["peer_count"] = len(peers)
    interface = interfaces[0] if interfaces else {}
    peer = peers[0] if peers else {}
    if len(interfaces) != 1:
        record["errors"].append("O arquivo deve conter exatamente uma seção [Interface].")
    if not peers:
        record["errors"].append("O arquivo não contém uma seção [Peer].")

    def split_list(values):
        result = []
        for value in values:
            result.extend(part.strip() for part in value.split(",") if part.strip())
        return result

    record["has_private_key"] = bool(interface.get("privatekey", [""])[0])
    if not record["has_private_key"]:
        record["errors"].append("PrivateKey ausente na seção [Interface].")
    record["addresses"] = split_list(interface.get("address", []))
    if not record["addresses"]:
        record["errors"].append("Address ausente na seção [Interface].")
    for address in record["addresses"]:
        try:
            ipaddress.ip_interface(address)
        except ValueError:
            record["errors"].append(f"Address inválido: {address}")
    record["dns"] = split_list(interface.get("dns", []))
    if not record["dns"]:
        record["warnings"].append("DNS ausente; o helper usará o DNS padrão do provedor.")
    for server in record["dns"]:
        try:
            ipaddress.ip_address(server)
        except ValueError:
            record["errors"].append(f"Servidor DNS inválido: {server}")
    record["mtu"] = interface.get("mtu", [""])[0]
    if record["mtu"]:
        try:
            if not 576 <= int(record["mtu"]) <= 9000:
                record["errors"].append(f"MTU fora da faixa esperada: {record['mtu']}")
        except ValueError:
            record["errors"].append(f"MTU inválido: {record['mtu']}")
    else:
        record["warnings"].append("MTU ausente; o helper usará 1420.")

    public_key = peer.get("publickey", [""])[0]
    if not public_key:
        record["errors"].append("PublicKey ausente na seção [Peer].")
    else:
        record["public_key_fingerprint"] = hashlib.sha256(public_key.encode("ascii", "replace")).hexdigest()[:16]
    record["has_preshared_key"] = bool(peer.get("presharedkey", [""])[0])
    record["endpoint"] = peer.get("endpoint", [""])[0]
    if not record["endpoint"]:
        record["errors"].append("Endpoint ausente na seção [Peer].")
    record["allowed_ips"] = split_list(peer.get("allowedips", []))
    if not record["allowed_ips"]:
        record["errors"].append("AllowedIPs ausente na seção [Peer].")
    for network in record["allowed_ips"]:
        try:
            ipaddress.ip_network(network, strict=False)
        except ValueError:
            record["errors"].append(f"AllowedIPs inválido: {network}")
    if record["allowed_ips"] and "0.0.0.0/0" not in record["allowed_ips"]:
        record["warnings"].append("AllowedIPs não contém 0.0.0.0/0; nem todo o tráfego IPv4 do túnel usará a VPN.")
    record["persistent_keepalive"] = peer.get("persistentkeepalive", [""])[0]
    if record["persistent_keepalive"]:
        try:
            if not 0 <= int(record["persistent_keepalive"]) <= 3600:
                record["errors"].append(f"PersistentKeepalive fora da faixa esperada: {record['persistent_keepalive']}")
        except ValueError:
            record["errors"].append(f"PersistentKeepalive inválido: {record['persistent_keepalive']}")

    record["valid"] = not record["errors"]
    records.append(record)

print(json.dumps(records, ensure_ascii=False))
PYEOF
}

# Ativa um perfil do cofre pelo nome (nunca por caminho arbitrário).
activate_profile() {
    local name="${1:-}"
    [[ -n "$name" ]] || fail "Uso: $0 activate-profile NOME.conf [--dns ip1,ip2 | --dns-profile] [--ipv6 on|off]"
    shift || true
    validate_vault_name "$name" || fail "Nome de perfil inválido: $name"
    local file="${VAULT_DIR}/${name}"
    [[ ! -L "$file" && -f "$file" ]] || fail "Perfil não encontrado no cofre: $name"
    install_profile "$file" "$@"
}

# Remove um perfil do cofre pelo nome. Recusa remover o perfil ativo:
# ative outro antes, para nunca ficar sem saber o que está rodando.
delete_profile() {
    local name="${1:-}"
    [[ -n "$name" && $# -eq 1 ]] || fail "Uso: $0 delete-profile NOME.conf"
    validate_vault_name "$name" || fail "Nome de perfil inválido: $name"
    local file="${VAULT_DIR}/${name}"
    [[ ! -L "$file" && -f "$file" ]] || fail "Perfil não encontrado no cofre: $name"
    if [[ -f "$ACTIVE_RECORD" ]]; then
        local active_hash file_hash
        active_hash="$(grep -E '^sha256=' "$ACTIVE_RECORD" | head -n 1 | cut -d= -f2)"
        file_hash="$(sha256sum "$file" | awk '{print $1}')"
        if [[ -n "$active_hash" && "$active_hash" == "$file_hash" ]]; then
            fail "'$name' é o perfil ativo do túnel. Ative outro perfil antes de removê-lo do cofre."
        fi
    fi
    rm -f "$file"
    log "Perfil removido do cofre: $name"
}

# Imprime o registro do perfil ativo (nome + SHA-256, sem segredo).
# Sem registro (instalação antiga) sai com código 3 e mensagem clara.
active_profile() {
    if [[ ! -f "$ACTIVE_RECORD" ]]; then
        printf 'nenhum perfil ativo registrado\n'
        exit 3
    fi
    grep -E '^(name|sha256)=' "$ACTIVE_RECORD" || {
        printf 'nenhum perfil ativo registrado\n'
        exit 3
    }
}

# IP público de saída visto de dentro do namespace. Imprime só o IP;
# com o túnel desligado imprime "túnel desligado" e sai com código 3.
exit_ip() {
    if ! namespace_exists || ! ip -n "$NS" link show "$IF" >/dev/null 2>&1; then
        printf 'túnel desligado\n'
        exit 3
    fi
    local ip
    ip="$(ip netns exec "$NS" curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null)" \
        || fail "Não consegui consultar o IP de saída do túnel."
    # Só devolve se for mesmo um IP, nada além disso.
    python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1].strip()))' "$ip" \
        || fail "Resposta inesperada da consulta de IP."
}

namespace_exists() {
    ip netns list | awk '{print $1}' | grep -qx "$NS"
}

down() {
    if namespace_exists; then
        ip netns exec "$NS" ip link del "$IF" 2>/dev/null || true
        ip netns del "$NS" 2>/dev/null || true
    fi
    rm -rf "$DNS_DIR"
    rm -f /run/wg-discord.conf
    if [[ -n "${TMP_FILE:-}" ]]; then
        rm -f "$TMP_FILE"
        TMP_FILE=""
    fi
    log "Namespace e interface removidos."
}

up() {
    [[ -f "$CONF" ]] || fail "Nenhum perfil instalado. Abra o gerenciador e escolha um .conf."
    validate_profile_file "$CONF"

    if namespace_exists && ip -n "$NS" link show "$IF" >/dev/null 2>&1; then
        log "VPN já está ativa."
        return 0
    fi

    # Limpa restos de uma inicialização anterior.
    if ip link show "$IF" >/dev/null 2>&1; then
        ip link del "$IF" || true
    fi
    if namespace_exists; then
        ip netns del "$NS" || true
    fi

    local addresses dns mtu allowed_ips
    addresses="$(get_values interface Address | paste -sd, -)"
    dns="$(get_values interface DNS | paste -sd, -)"
    # Escolha de DNS da GUI tem prioridade sobre o DNS do perfil.
    if [[ -s "$DNS_CHOICE" ]]; then
        local chosen_dns
        if chosen_dns="$(validate_dns_list "$(paste -sd, "$DNS_CHOICE")")"; then
            dns="$(printf '%s' "$chosen_dns" | paste -sd, -)"
            log "Usando DNS escolhido na GUI: $dns"
        else
            log "AVISO: $DNS_CHOICE inválido; usando o DNS do perfil."
        fi
    fi
    mtu="$(get_values interface MTU | head -n 1)"
    allowed_ips="$(get_values peer AllowedIPs | paste -sd, -)"

    [[ -n "$addresses" ]] || fail "A configuração não contém Address."
    [[ -n "$allowed_ips" ]] || fail "A configuração não contém AllowedIPs."
    if [[ ! "$mtu" =~ ^[0-9]+$ ]] || (( mtu < 576 || mtu > 9000 )); then
        mtu=1420
    fi

    local has_v4_address=0 has_v6_address=0 address
    IFS=',' read -ra address_list <<< "$addresses"
    for address in "${address_list[@]}"; do
        address="${address//[[:space:]]/}"
        [[ -n "$address" ]] || continue
        if [[ "$address" == *:* ]]; then
            has_v6_address=1
        else
            has_v4_address=1
        fi
    done

    # IPv6 só entra se o usuário ligou na GUI E o perfil tem Address
    # IPv6. Desligado (padrão) ou sem endereço: namespace só IPv4,
    # sem rota/DNS IPv6 — e sem vazamento, pois não há outra saída.
    local ipv6_enabled=0 use_v6=0 ipv6_saved=""
    if [[ -f "$IPV6_CHOICE" ]]; then
        ipv6_saved="$(head -n 1 "$IPV6_CHOICE" | tr -d '[:space:]')"
        case "$ipv6_saved" in
            on) ipv6_enabled=1 ;;
            off|"") ;;
            *) log "AVISO: $IPV6_CHOICE inválido ('$ipv6_saved'); IPv6 desligado." ;;
        esac
    fi
    if (( ipv6_enabled && has_v6_address )); then
        use_v6=1
    elif (( ipv6_enabled )); then
        log "IPv6 ligado na GUI, mas o perfil não tem Address IPv6; namespace só IPv4."
    fi

    local has_v4_route=0 has_v6_route=0 network
    IFS=',' read -ra allowed_list <<< "$allowed_ips"
    for network in "${allowed_list[@]}"; do
        network="${network//[[:space:]]/}"
        [[ -n "$network" ]] || continue
        if [[ "$network" == *:* ]]; then
            (( use_v6 )) && has_v6_route=1
        else
            (( has_v4_address )) && has_v4_route=1
        fi
    done

    install -d -o root -g root -m 755 "$DNS_DIR"
    {
        local wrote_dns=0 server
        if [[ -n "$dns" ]]; then
            IFS=',' read -ra dns_list <<< "$dns"
            for server in "${dns_list[@]}"; do
                server="${server//[[:space:]]/}"
                [[ -n "$server" ]] || continue
                if [[ "$server" == *:* && $has_v6_route -eq 0 ]]; then
                    continue
                fi
                if [[ "$server" != *:* && $has_v4_route -eq 0 ]]; then
                    continue
                fi
                printf 'nameserver %s\n' "$server"
                wrote_dns=1
            done
        fi
        if (( ! wrote_dns )); then
            if (( has_v4_route )); then
                printf 'nameserver 103.86.96.100\n'
            elif (( has_v6_route )); then
                printf 'nameserver 2606:4700:4700::1111\n'
            fi
        fi
    } > "$DNS_DIR/resolv.conf"
    chmod 644 "$DNS_DIR/resolv.conf"

    # Se algo falhar no meio, não deixa namespace/interface pela metade.
    trap 'status=$?; if (( status != 0 )); then down >/dev/null 2>&1 || true; fi; exit $status' EXIT

    ip netns add "$NS"
    ip -n "$NS" link set lo up
    # Sem IPv6 efetivo (desligado na GUI ou perfil só IPv4, caso da
    # Nord): namespace sem IPv6, para o cliente não ficar esperando
    # endereço IPv6 que nunca vai responder.
    if (( ! use_v6 )); then
        ip netns exec "$NS" sysctl -q -w \
            net.ipv6.conf.all.disable_ipv6=1 \
            net.ipv6.conf.default.disable_ipv6=1 || true
    fi

    # Criar a interface no namespace principal é importante: o socket UDP do
    # WireGuard continua usando a rede normal para alcançar o endpoint da
    # NordVPN, mesmo depois de movermos a interface para o namespace isolado.
    modprobe wireguard 2>/dev/null || true
    ip link add "$IF" type wireguard
    TMP_FILE="$(mktemp /run/wg-discord.XXXXXX)"
    chmod 600 "$TMP_FILE"
    wg-quick strip "$CONF" > "$TMP_FILE"
    wg setconf "$IF" "$TMP_FILE"
    rm -f "$TMP_FILE"
    TMP_FILE=""
    ip link set "$IF" netns "$NS"

    local address
    IFS=',' read -ra address_list <<< "$addresses"
    for address in "${address_list[@]}"; do
        address="${address//[[:space:]]/}"
        [[ -n "$address" ]] || continue
        if [[ "$address" == *:* ]] && (( ! use_v6 )); then
            log "Ignorando Address IPv6 $address: IPv6 desligado no túnel."
            continue
        fi
        ip -n "$NS" address add "$address" dev "$IF"
    done

    ip -n "$NS" link set "$IF" mtu "$mtu"
    ip -n "$NS" link set "$IF" up

    # Respeita AllowedIPs: rota padrão só quando o .conf realmente pede /0.
    # Como o namespace não tem outra saída, tráfego fora dessas rotas não vaza
    # pela conexão normal; simplesmente não tem rota.
    for network in "${allowed_list[@]}"; do
        network="${network//[[:space:]]/}"
        [[ -n "$network" ]] || continue
        case "$network" in
            0.0.0.0/0)
                if (( has_v4_address )); then
                    ip -n "$NS" route replace default dev "$IF"
                else
                    log "Ignorando rota IPv4 padrão: o perfil não tem Address IPv4."
                fi
                ;;
            ::/0)
                if (( use_v6 )); then
                    ip -n "$NS" -6 route replace default dev "$IF"
                else
                    # Sem IPv6 efetivo, não criar a rota evita esperas
                    # inúteis. Não há vazamento: o namespace não tem
                    # outra saída IPv6.
                    log "Ignorando rota IPv6 padrão: IPv6 desligado ou perfil sem Address IPv6."
                fi
                ;;
            *:*)
                if (( use_v6 )); then
                    ip -n "$NS" -6 route replace "$network" dev "$IF"
                fi
                ;;
            *)
                if (( has_v4_address )); then
                    ip -n "$NS" route replace "$network" dev "$IF"
                fi
                ;;
        esac
    done

    trap - EXIT
    log "WireGuard iniciado no namespace $NS."
}

case "${1:-}" in
    up) up ;;
    down) down ;;
    restart) down; up ;;
    install-profile) shift; install_profile "$@" ;;
    import-profile) shift; import_profile "$@" ;;
    import-profiles) shift; import_profiles "$@" ;;
    list-profiles) list_profiles ;;
    activate-profile) shift; activate_profile "$@" ;;
    delete-profile) shift; delete_profile "$@" ;;
    exit-ip) exit_ip ;;
    active-profile) active_profile ;;
    status)
        if namespace_exists && ip netns exec "$NS" wg show "$IF" >/dev/null 2>&1; then
            ip netns exec "$NS" wg show "$IF"
        else
            log "VPN inativa."
            exit 1
        fi
        ;;
    *) echo "Uso: $0 {up|down|restart|status|exit-ip|active-profile|install-profile ARQUIVO.conf [--dns ip1,ip2|--dns-profile] [--ipv6 on|off]|import-profile ARQUIVO.conf|import-profiles ARQUIVO.conf...|list-profiles|activate-profile NOME.conf [--dns ip1,ip2|--dns-profile] [--ipv6 on|off]|delete-profile NOME.conf}"; exit 2 ;;
esac
HELPER_EOF
install -o root -g root -m 755 "${TMPDIR_INSTALL}/discord-vpn" "$HELPER"

# ---------------------------------------------------------------------------
# Launcher: pede autorização para entrar no namespace, mas executa o Discord
# com o usuário normal (nunca como root).
# ---------------------------------------------------------------------------
cat > "${TMPDIR_INSTALL}/discord-vpn-launcher" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

show_error() {
    local message="$1"
    if command -v kdialog >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
        kdialog --title "Discord (VPN)" --error "$message" >/dev/null 2>&1 || true
    else
        printf '%s\n' "$message" >&2
    fi
}

# Só aceita URLs do Discord vindas do arquivo .desktop (%U).
for arg in "$@"; do
    case "$arg" in
        discord://*|https://discord.com/*|https://discordapp.com/*) ;;
        *)
            show_error "Argumento não permitido para o launcher do Discord: $arg"
            exit 2
            ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    # Se o Discord já estiver aberto fora do namespace, uma segunda chamada
    # pode ser entregue à instância existente e escapar da VPN.
    if pgrep -ix discord >/dev/null 2>&1; then
        show_error "O Discord já está aberto. Feche-o completamente e abra pelo atalho 'Discord (VPN)'."
        exit 1
    fi

    exec pkexec env \
        "DISPLAY=${DISPLAY:-}" \
        "WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-}" \
        "XAUTHORITY=${XAUTHORITY:-}" \
        "XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-}" \
        "DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-}" \
        "XDG_SESSION_TYPE=${XDG_SESSION_TYPE:-}" \
        "XDG_CURRENT_DESKTOP=${XDG_CURRENT_DESKTOP:-}" \
        "DESKTOP_SESSION=${DESKTOP_SESSION:-}" \
        "QT_QPA_PLATFORMTHEME=${QT_QPA_PLATFORMTHEME:-}" \
        "LANG=${LANG:-C.UTF-8}" \
        "LC_ALL=${LC_ALL:-}" \
        /usr/local/bin/discord-vpn-launcher "$@"
fi

TARGET_UID="${PKEXEC_UID:-}"
[[ "$TARGET_UID" =~ ^[0-9]+$ ]] || { echo "Não foi possível identificar o usuário da sessão." >&2; exit 1; }

TARGET_USER="$(getent passwd "$TARGET_UID" | cut -d: -f1)"
TARGET_HOME="$(getent passwd "$TARGET_UID" | cut -d: -f6)"
[[ -n "$TARGET_USER" && -n "$TARGET_HOME" ]] || { echo "Usuário da sessão não encontrado." >&2; exit 1; }
[[ -x /usr/bin/discord ]] || { echo "Discord não encontrado em /usr/bin/discord." >&2; exit 1; }

systemctl start discord-vpn.service

exec ip netns exec discord-vpn runuser -u "$TARGET_USER" -- \
    env \
    HOME="$TARGET_HOME" USER="$TARGET_USER" LOGNAME="$TARGET_USER" \
    DISPLAY="${DISPLAY:-}" \
    WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" \
    XAUTHORITY="${XAUTHORITY:-}" \
    XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-}" \
    DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-}" \
    XDG_SESSION_TYPE="${XDG_SESSION_TYPE:-}" \
    XDG_CURRENT_DESKTOP="${XDG_CURRENT_DESKTOP:-}" \
    DESKTOP_SESSION="${DESKTOP_SESSION:-}" \
    QT_QPA_PLATFORMTHEME="${QT_QPA_PLATFORMTHEME:-}" \
    LANG="${LANG:-C.UTF-8}" \
    LC_ALL="${LC_ALL:-}" \
    /usr/bin/discord "$@"
LAUNCHER_EOF
install -o root -g root -m 755 "${TMPDIR_INSTALL}/discord-vpn-launcher" "$LAUNCHER"

# ---------------------------------------------------------------------------
# Launcher genérico: qualquer programa dentro do mesmo namespace/VPN.
# Uso: vpn-launcher /caminho/absoluto/do/programa [argumentos...]
# Pede autorização via pkexec para entrar no namespace, mas o programa
# roda como o usuário normal (nunca como root) e sem shell interpretando
# os argumentos.
# ---------------------------------------------------------------------------
cat > "${TMPDIR_INSTALL}/vpn-launcher" <<'VPN_LAUNCHER_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

NS="discord-vpn"

show_error() {
    local message="$1"
    if command -v kdialog >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
        kdialog --title "Programa (VPN)" --error "$message" >/dev/null 2>&1 || true
    else
        printf '%s\n' "$message" >&2
    fi
}

if (($# < 1)); then
    show_error "Uso: vpn-launcher /caminho/absoluto/do/programa [argumentos...]"
    exit 2
fi

PROGRAM="$1"
shift

# Validação: caminho absoluto, arquivo executável, sem recursão.
case "$PROGRAM" in
    /usr/local/bin/vpn-launcher|/usr/local/bin/discord-vpn-launcher)
        show_error "Esse launcher não pode abrir ele mesmo."
        exit 2
        ;;
    /*) ;;
    *)
        show_error "O programa precisa ser um caminho absoluto: $PROGRAM"
        exit 2
        ;;
esac
if [[ ! -f "$PROGRAM" || ! -x "$PROGRAM" ]]; then
    show_error "Programa não encontrado ou sem permissão de execução: $PROGRAM"
    exit 2
fi

PROGRAM_NAME="$(basename -- "$PROGRAM")"

if [[ $EUID -ne 0 ]]; then
    # Se o programa já estiver aberto FORA do namespace, uma segunda
    # chamada pode ser entregue à instância existente e escapar da VPN.
    # Instância já dentro do namespace não bloqueia (a chamada continua
    # dentro do túnel).
    escaped_name="$(printf '%s' "$PROGRAM_NAME" | sed -e 's/[][\\.^$*+?(){}|]/\\&/g')"
    while read -r pid; do
        [[ -n "$pid" ]] || continue
        pid_ns="$(ip netns identify "$pid" 2>/dev/null || true)"
        if [[ "$pid_ns" != "$NS" ]]; then
            show_error "O $PROGRAM_NAME já está aberto fora da VPN. Feche-o completamente e abra pelo atalho '$PROGRAM_NAME (VPN)'."
            exit 1
        fi
    done < <(pgrep -ix -- "$escaped_name" 2>/dev/null || true)

    exec pkexec env \
        "DISPLAY=${DISPLAY:-}" \
        "WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-}" \
        "XAUTHORITY=${XAUTHORITY:-}" \
        "XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-}" \
        "DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-}" \
        "XDG_SESSION_TYPE=${XDG_SESSION_TYPE:-}" \
        "XDG_CURRENT_DESKTOP=${XDG_CURRENT_DESKTOP:-}" \
        "DESKTOP_SESSION=${DESKTOP_SESSION:-}" \
        "QT_QPA_PLATFORMTHEME=${QT_QPA_PLATFORMTHEME:-}" \
        "LANG=${LANG:-C.UTF-8}" \
        "LC_ALL=${LC_ALL:-}" \
        /usr/local/bin/vpn-launcher "$PROGRAM" "$@"
fi

TARGET_UID="${PKEXEC_UID:-}"
[[ "$TARGET_UID" =~ ^[0-9]+$ ]] || { echo "Não foi possível identificar o usuário da sessão." >&2; exit 1; }

TARGET_USER="$(getent passwd "$TARGET_UID" | cut -d: -f1)"
TARGET_HOME="$(getent passwd "$TARGET_UID" | cut -d: -f6)"
[[ -n "$TARGET_USER" && -n "$TARGET_HOME" ]] || { echo "Usuário da sessão não encontrado." >&2; exit 1; }

systemctl start discord-vpn.service

exec ip netns exec "$NS" runuser -u "$TARGET_USER" -- \
    env \
    HOME="$TARGET_HOME" USER="$TARGET_USER" LOGNAME="$TARGET_USER" \
    DISPLAY="${DISPLAY:-}" \
    WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" \
    XAUTHORITY="${XAUTHORITY:-}" \
    XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-}" \
    DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-}" \
    XDG_SESSION_TYPE="${XDG_SESSION_TYPE:-}" \
    XDG_CURRENT_DESKTOP="${XDG_CURRENT_DESKTOP:-}" \
    DESKTOP_SESSION="${DESKTOP_SESSION:-}" \
    QT_QPA_PLATFORMTHEME="${QT_QPA_PLATFORMTHEME:-}" \
    LANG="${LANG:-C.UTF-8}" \
    LC_ALL="${LC_ALL:-}" \
    "$PROGRAM" "$@"
VPN_LAUNCHER_EOF
install -o root -g root -m 755 "${TMPDIR_INSTALL}/vpn-launcher" "$VPN_LAUNCHER"

# ---------------------------------------------------------------------------
# Serviço systemd. Sem RequiresMountsFor: depois que a GUI copia o perfil
# para /etc/wireguard, o .conf original pode ficar em qualquer lugar.
# ---------------------------------------------------------------------------
cat > "${TMPDIR_INSTALL}/discord-vpn.service" <<'UNIT_EOF'
[Unit]
Description=WireGuard isolada (túnel de programas)
Wants=network-online.target
After=network-online.target
ConditionPathExists=/etc/wireguard/wg-discord.conf

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/discord-vpn up
ExecStop=/usr/local/sbin/discord-vpn down
TimeoutStartSec=60
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
UNIT_EOF
install -o root -g root -m 644 "${TMPDIR_INSTALL}/discord-vpn.service" "$SERVICE"

cat > "${TMPDIR_INSTALL}/discord-vpn.desktop" <<'DESKTOP_EOF'
[Desktop Entry]
Name=Discord (VPN)
Comment=Abre o Discord pelo túnel VPN
Exec=/usr/local/bin/discord-vpn-launcher %U
Icon=discord
Terminal=false
Type=Application
Categories=Network;InstantMessaging;
StartupNotify=true
DESKTOP_EOF
install -o root -g root -m 644 "${TMPDIR_INSTALL}/discord-vpn.desktop" "$DESKTOP_DISCORD"

cat > "${TMPDIR_INSTALL}/easy-tunnel.desktop" <<'DESKTOP_EOF'
[Desktop Entry]
Name=Easy Tunnel
Comment=Controlar o túnel WireGuard: perfis, DNS, IPs e programas
Exec=/usr/local/bin/easy-tunnel %F
Icon=easy-tunnel
Terminal=false
Type=Application
Categories=Network;Settings;
MimeType=application/x-wireguard-profile;
StartupNotify=true
StartupWMClass=easy-tunnel
DESKTOP_EOF
install -o root -g root -m 644 "${TMPDIR_INSTALL}/easy-tunnel.desktop" "$DESKTOP_GUI"
# Remove os nomes antigos (pré Easy Tunnel) para não sobrar atalho velho
# no menu abrindo a GUI antiga em português.
rm -f /usr/share/applications/discord-vpn-gui.desktop \
      /usr/local/bin/discord-vpn-gui \
      /usr/share/icons/hicolor/scalable/apps/discord-vpn-gui.svg

systemctl daemon-reload
systemctl enable discord-vpn.service >/dev/null

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi

say "Instalação concluída."
# Perfil instalado por versão antiga não tem registro de ativo: cria um
# só com o hash do conteúdo já instalado, para a GUI marcar o ✓ certo
# sem precisar reativar o perfil.
if [[ -f "$INSTALLED_CONF" && ! -f /etc/wireguard/wg-discord.active ]]; then
    printf 'sha256=%s\n' "$(sha256sum "$INSTALLED_CONF" | awk '{print $1}')" \
        > /etc/wireguard/wg-discord.active
    chmod 644 /etc/wireguard/wg-discord.active
    chown root:root /etc/wireguard/wg-discord.active
fi
if [[ -f "$INSTALLED_CONF" ]]; then
    if pgrep -ix discord >/dev/null 2>&1; then
        say "Já existe um perfil instalado, mas o Discord está aberto; não reiniciei o serviço."
        say "Feche o Discord e rode: sudo systemctl restart discord-vpn.service"
    else
        systemctl restart discord-vpn.service
        say "Perfil existente reaplicado com o helper novo."
    fi
else
    say "Nenhum perfil foi instalado ainda — isso agora é feito pela GUI, sem caminho fixo."
fi

say "Abra 'Easy Tunnel' no menu do KDE, adicione um ou vários .conf e instale o perfil escolhido."
say "Os .conf importados ficam guardados no cofre /etc/wireguard/profiles (só root); depois de importar, o arquivo original pode ser apagado."
say "Depois abra os programas pelos atalhos 'Programa (VPN)' (o do Discord continua existindo)."
say "Na área 'Programas no túnel' da GUI dá para adicionar outros programas (ex.: qBittorrent) e criar atalhos 'Programa (VPN)' no menu."
say "Status: sudo /usr/local/sbin/discord-vpn status"
