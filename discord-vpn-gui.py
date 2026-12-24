#!/usr/bin/env python3
"""Controlador do túnel VPN (WireGuard/NordVPN em namespace isolado).

A GUI roda como usuário comum. Ela lê arquivos .conf escolhidos pelo usuário,
mostra somente metadados seguros e pede autorização via pkexec apenas na hora
de instalar o perfil selecionado em /etc/wireguard/wg-discord.conf e de
consultar o IP de saída dentro do namespace. Discord, qBittorrent e outros
programas entram na mesma lista "Programas no túnel".

Nunca exibe nem exporta PrivateKey/PresharedKey.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import unicodedata
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from PyQt6.QtCore import QProcess, QSettings, Qt
    from PyQt6.QtGui import QAction, QDragEnterEvent, QDropEvent, QIcon
    from PyQt6.QtWidgets import (
        QApplication,
        QComboBox,
        QFileDialog,
        QGroupBox,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMainWindow,
        QMessageBox,
        QPlainTextEdit,
        QPushButton,
        QRadioButton,
        QSplitter,
        QTableWidget,
        QTableWidgetItem,
        QVBoxLayout,
        QWidget,
    )

    QT_AVAILABLE = True
except ImportError:  # Permite testar o parser sem PyQt6 instalado.
    QT_AVAILABLE = False


HELPER = "/usr/local/sbin/discord-vpn"
VPN_LAUNCHER = "/usr/local/bin/vpn-launcher"
FALLBACK_ICON = "discord-vpn-gui"
SERVICE = "discord-vpn.service"
# Registro público (644) do perfil ativo: só nome do arquivo de origem e
# SHA-256 do conteúdo instalado. Nunca contém chave.
ACTIVE_RECORD = Path("/etc/wireguard/wg-discord.active")


@dataclass
class ProfileInfo:
    path: str
    name: str
    endpoint: str = ""
    addresses: list[str] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)
    allowed_ips: list[str] = field(default_factory=list)
    mtu: str = ""
    persistent_keepalive: str = ""
    peer_count: int = 0
    has_private_key: bool = False
    has_preshared_key: bool = False
    public_key_fingerprint: str = ""
    content_sha256: str = ""
    modified: str = ""
    valid: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def metadata(self) -> dict[str, Any]:
        """Metadados seguros para exportação (sem chaves secretas)."""
        data = asdict(self)
        return data


@dataclass
class TunnelProgram:
    """Programa que deve rodar dentro do namespace da VPN."""

    name: str
    path: str
    icon: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "TunnelProgram | None":
        if not isinstance(data, dict):
            return None
        name = str(data.get("name", "")).strip()
        path = str(data.get("path", "")).strip()
        icon = str(data.get("icon", "")).strip()
        if not name or not path:
            return None
        return cls(name=name, path=path, icon=icon)


# DNS públicos confiáveis oferecidos na GUI (nome -> servidores).
PUBLIC_DNS: dict[str, list[str]] = {
    "Cloudflare (1.1.1.1)": ["1.1.1.1", "1.0.0.1"],
    "Quad9 (9.9.9.9)": ["9.9.9.9", "149.112.112.112"],
    "Google (8.8.8.8)": ["8.8.8.8", "8.8.4.4"],
}

DISCORD_PATH = "/usr/bin/discord"
IP_ECHO_URL = "https://api.ipify.org"


def parse_manual_dns(text: str) -> tuple[list[str], str]:
    """Valida o DNS manual digitado. Devolve (servidores, erro).

    Aceita um ou mais IPs separados por vírgula, espaço ou ponto e
    vírgula. Erro é "" quando está tudo certo.
    """
    parts = [part for part in re.split(r"[\s,;]+", text.strip()) if part]
    if not parts:
        return [], "Digite pelo menos um servidor DNS (ex.: 1.1.1.1)."
    if len(parts) > 4:
        return [], "No máximo 4 servidores DNS, tá? Mais que isso é exagero."
    servers: list[str] = []
    for part in parts:
        try:
            address = ipaddress.ip_address(part)
        except ValueError:
            return [], f"'{part}' não é um IP válido de servidor DNS."
        normalized = str(address)
        if normalized not in servers:
            servers.append(normalized)
    return servers, ""


def dns_servers_for_choice(
    mode: str, public_name: str = "", manual_text: str = ""
) -> tuple[list[str], str]:
    """Servidores DNS da escolha da GUI. Lista vazia = DNS do perfil."""
    if mode == "profile":
        return [], ""
    if mode == "public":
        servers = PUBLIC_DNS.get(public_name)
        if not servers:
            return [], "Escolha um DNS público da lista."
        return list(servers), ""
    if mode == "manual":
        return parse_manual_dns(manual_text)
    return [], f"Opção de DNS desconhecida: {mode}"


def build_install_arguments(
    profile_path: str,
    mode: str = "profile",
    public_name: str = "",
    manual_text: str = "",
    helper: str = HELPER,
) -> list[str]:
    """Argumentos do pkexec para instalar o perfil com o DNS escolhido.

    Levanta ValueError se o DNS manual/público estiver inválido, antes
    de qualquer chamada ao helper.
    """
    servers, error = dns_servers_for_choice(mode, public_name, manual_text)
    if error:
        raise ValueError(error)
    arguments = [helper, "install-profile", profile_path]
    if servers:
        arguments += ["--dns", ",".join(servers)]
    else:
        arguments += ["--dns-profile"]
    return arguments


def parse_ip_response(text: str) -> str:
    """Extrai um IP válido da resposta de um serviço de eco de IP."""
    candidate = text.strip().split()[0] if text.strip() else ""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return ""



def active_record_content(name: str, sha256: str) -> str:
    """Conteúdo do registro do perfil ativo, sem nenhum segredo.

    Só o nome do arquivo de origem e o SHA-256 do conteúdo instalado.
    Levanta ValueError se o hash não for um SHA-256 hexadecimal válido.
    """
    clean_name = Path(str(name)).name.replace("\n", " ").replace("\r", " ").strip()
    clean_hash = str(sha256).strip().lower()
    if not clean_name:
        raise ValueError("Nome do perfil ativo vazio.")
    if not re.fullmatch(r"[0-9a-f]{64}", clean_hash):
        raise ValueError("SHA-256 do perfil ativo inválido.")
    return f"name={clean_name}\nsha256={clean_hash}\n"


def parse_active_profile_output(text: str) -> dict[str, str] | None:
    """Parse do registro/subcomando active-profile. None se ausente/inválido."""
    record: dict[str, str] = {}
    for line in str(text).splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key in {"name", "sha256"} and value:
            record[key] = value
    if not record:
        return None
    sha256 = record.get("sha256", "").lower()
    if sha256 and not re.fullmatch(r"[0-9a-f]{64}", sha256):
        return None
    if sha256:
        record["sha256"] = sha256
    if not record.get("name") and not sha256:
        return None
    return record


def read_active_record(path: str | Path = ACTIVE_RECORD) -> dict[str, str] | None:
    """Lê o registro público do perfil ativo; None em instalação antiga."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return parse_active_profile_output(text)


def is_active_profile(
    profile: ProfileInfo, active: dict[str, str] | None
) -> bool:
    """True se o perfil é o ativo: hash manda; nome é a segunda chance."""
    if not active:
        return False
    active_hash = str(active.get("sha256", "")).strip().lower()
    if active_hash and profile.content_sha256:
        return profile.content_sha256.lower() == active_hash
    active_name = str(active.get("name", "")).strip()
    return bool(active_name) and profile.name == active_name


def activate_button_state(
    selected: ProfileInfo | None, active: dict[str, str] | None
) -> tuple[bool, str]:
    """(habilitado, texto) do botão de ativar para a seleção atual."""
    if selected is not None and is_active_profile(selected, active):
        return False, "Perfil já ativo ✓"
    if selected is None:
        return False, "Ativar perfil selecionado"
    return True, "Ativar perfil selecionado"


def ensure_discord_program(
    programs: list[TunnelProgram],
    discord_path: str = DISCORD_PATH,
    exists: Any = None,
    icon_finder: Any = None,
) -> list[TunnelProgram]:
    """Pré-adiciona o Discord à lista do túnel, sem duplicar.

    Só adiciona se o executável existir e nenhum programa da lista já
    apontar para o mesmo caminho.
    """
    check = exists if exists is not None else (lambda p: Path(p).is_file())
    if not check(discord_path):
        return list(programs)
    if any(program.path == discord_path for program in programs):
        return list(programs)
    finder = icon_finder if icon_finder is not None else find_program_icon
    discord = TunnelProgram(
        name="Discord", path=discord_path, icon=finder(discord_path) or "discord"
    )
    return [discord, *programs]


def slugify_program_name(name: str) -> str:
    """Slug seguro para nome de arquivo .desktop (sem acentos/espaços)."""
    normalized = unicodedata.normalize("NFKD", name)
    ascii_name = normalized.encode("ascii", "ignore").decode("ascii").lower()
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_name).strip("-")
    return slug or "programa"


# Códigos de campo do freedesktop.org que não fazem sentido repassar crus
# ao launcher genérico; o atalho gerado usa %U no lugar.
_DESKTOP_FIELD_CODES = {"%u", "%U", "%f", "%F", "%d", "%D", "%n", "%N", "%i", "%c", "%k", "%v", "%m"}


def _program_from_exec(exec_value: str) -> str:
    """Extrai o binário de um Exec= de .desktop, sem códigos de campo."""
    try:
        tokens = shlex.split(exec_value)
    except ValueError:
        return ""
    tokens = [token for token in tokens if token not in _DESKTOP_FIELD_CODES]
    # Pula "env VAR=valor ..." até chegar no programa de verdade.
    index = 0
    if tokens and Path(tokens[0]).name == "env":
        index = 1
        while index < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[index]):
            index += 1
    if index >= len(tokens):
        return ""
    program = tokens[index].replace("%%", "%")
    if not Path(program).is_absolute():
        resolved = shutil.which(program)
        if resolved:
            program = resolved
    return program


def parse_desktop_file(path: str | Path) -> TunnelProgram | None:
    """Lê Name/Icon/Exec de um .desktop e devolve o programa do túnel."""
    desktop_path = Path(path).expanduser()
    try:
        text = desktop_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    values: dict[str, str] = {}
    in_entry = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("[") and line.endswith("]"):
            in_entry = line[1:-1].strip() == "Desktop Entry"
            continue
        if not in_entry or "=" not in line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        # Ignora variantes localizadas (Name[pt_BR]) se já houver a base;
        # se só houver localizada, usa ela.
        base_key = key.split("[", 1)[0]
        if base_key in {"Name", "Icon", "Exec"} and base_key not in values:
            values[base_key] = value.strip()

    program_path = _program_from_exec(values.get("Exec", ""))
    if not program_path:
        return None
    name = values.get("Name") or Path(program_path).stem
    return TunnelProgram(name=name, path=program_path, icon=values.get("Icon", ""))


def find_program_icon(
    program_path: str | Path,
    search_dirs: list[str | Path] | None = None,
) -> str:
    """Procura o Icon= do programa nos .desktop instalados.

    Compara o caminho resolvido do Exec com o binário e, como segunda
    chance, o basename. Ignora os atalhos que nós mesmos criamos
    (*-nordvpn.desktop) para não herdar o ícone de fallback deles.
    Devolve "" se não encontrar.
    """
    target = Path(program_path).expanduser()
    try:
        target_resolved = str(target.resolve())
    except OSError:
        target_resolved = str(target)
    target_name = target.name
    if search_dirs is None:
        search_dirs = [
            Path.home() / ".local" / "share" / "applications",
            Path("/usr/share/applications"),
        ]
    basename_match = ""
    for directory in search_dirs:
        folder = Path(directory).expanduser()
        if not folder.is_dir():
            continue
        for desktop_file in sorted(folder.glob("*.desktop")):
            if desktop_file.name.endswith("-nordvpn.desktop"):
                continue
            parsed = parse_desktop_file(desktop_file)
            if parsed is None or not parsed.icon:
                continue
            exec_path = Path(parsed.path).expanduser()
            try:
                exec_resolved = str(exec_path.resolve())
            except OSError:
                exec_resolved = str(exec_path)
            if exec_resolved == target_resolved or str(exec_path) == str(target):
                return parsed.icon
            if exec_path.name == target_name and not basename_match:
                basename_match = parsed.icon
    return basename_match


def program_from_path(path: str | Path) -> TunnelProgram | None:
    """Aceita um executável qualquer ou um atalho .desktop."""
    candidate = Path(path).expanduser()
    if candidate.suffix.lower() == ".desktop":
        return parse_desktop_file(candidate)
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return TunnelProgram(
            name=candidate.stem or candidate.name,
            path=str(candidate),
            icon=find_program_icon(candidate),
        )
    return None


def _desktop_exec_quote(value: str) -> str:
    if re.search(r'[\s"\'\\$`]', value):
        escaped = (
            value.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("$", "\\$")
            .replace("`", "\\`")
        )
        return f'"{escaped}"'
    return value


def desktop_entry_content(program: TunnelProgram, launcher: str = VPN_LAUNCHER) -> str:
    lines = [
        "[Desktop Entry]",
        f"Name={program.name} (NordVPN)",
        f"Comment=Abre o {program.name} pelo túnel NordVPN",
        f"Exec={_desktop_exec_quote(launcher)} {_desktop_exec_quote(program.path)} %U",
    ]
    # Nunca deixar o atalho sem ícone: sem ícone próprio, usa a
    # estrada em Y da GUI.
    lines.append(f"Icon={program.icon or FALLBACK_ICON}")
    lines.extend(
        [
            "Terminal=false",
            "Type=Application",
            "Categories=Network;",
            "StartupNotify=true",
            "",
        ]
    )
    return "\n".join(lines)


def write_program_shortcut(
    program: TunnelProgram,
    applications_dir: str | Path | None = None,
    launcher: str = VPN_LAUNCHER,
) -> Path:
    """Grava ~/.local/share/applications/<slug>-nordvpn.desktop."""
    directory = (
        Path(applications_dir).expanduser()
        if applications_dir is not None
        else Path.home() / ".local" / "share" / "applications"
    )
    if not program.icon:
        # Programa salvo de versão antiga ou adicionado por executável:
        # procura o ícone dele agora; se não achar, o conteúdo do
        # atalho cai no ícone da estrada (FALLBACK_ICON).
        program.icon = find_program_icon(program.path)
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / f"{slugify_program_name(program.name)}-nordvpn.desktop"
    destination.write_text(desktop_entry_content(program, launcher), encoding="utf-8")
    destination.chmod(0o644)
    return destination


def _split_list(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _valid_wireguard_key(value: str) -> bool:
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except Exception:
        return False


def _parse_endpoint(endpoint: str) -> tuple[str, int] | None:
    endpoint = endpoint.strip()
    if endpoint.startswith("["):
        closing = endpoint.find("]")
        if closing < 0 or closing + 1 >= len(endpoint) or endpoint[closing + 1] != ":":
            return None
        host = endpoint[1:closing]
        port_text = endpoint[closing + 2 :]
    else:
        if ":" not in endpoint:
            return None
        host, port_text = endpoint.rsplit(":", 1)
    if not host:
        return None
    try:
        port = int(port_text)
    except ValueError:
        return None
    if not 1 <= port <= 65535:
        return None
    return host, port


def parse_profile(path: str | Path) -> ProfileInfo:
    profile_path = Path(path).expanduser()
    info = ProfileInfo(path=str(profile_path), name=profile_path.name)

    try:
        stat = profile_path.stat()
        info.modified = datetime.fromtimestamp(stat.st_mtime).astimezone().isoformat(
            timespec="seconds"
        )
        if stat.st_size > 64 * 1024:
            info.errors.append("Arquivo maior que 64 KiB; não parece um .conf WireGuard comum.")
    except OSError as exc:
        info.errors.append(f"Não foi possível acessar o arquivo: {exc}")
        return info

    sections: list[tuple[str, dict[str, list[str]]]] = []
    current: dict[str, list[str]] | None = None

    try:
        raw = profile_path.read_bytes()
        info.content_sha256 = hashlib.sha256(raw).hexdigest()
        text = raw.decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        info.errors.append(f"Não foi possível ler o arquivo como texto UTF-8: {exc}")
        return info

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section_name = line[1:-1].strip().lower()
            current = {}
            sections.append((section_name, current))
            continue
        if current is None:
            info.errors.append(f"Linha {line_number}: valor fora de uma seção.")
            continue
        if "=" not in line:
            info.errors.append(f"Linha {line_number}: esperado 'chave = valor'.")
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        current.setdefault(key, []).append(value)

    interfaces = [data for name, data in sections if name == "interface"]
    peers = [data for name, data in sections if name == "peer"]
    info.peer_count = len(peers)

    if len(interfaces) != 1:
        info.errors.append("O arquivo deve conter exatamente uma seção [Interface].")
        interface: dict[str, list[str]] = interfaces[0] if interfaces else {}
    else:
        interface = interfaces[0]

    if not peers:
        info.errors.append("O arquivo não contém uma seção [Peer].")
        peer: dict[str, list[str]] = {}
    else:
        peer = peers[0]
        if len(peers) > 1:
            info.warnings.append(
                f"O arquivo contém {len(peers)} peers; a tabela mostra o primeiro, "
                "mas as rotas de todos serão consideradas pelo helper."
            )

    private_keys = interface.get("privatekey", [])
    info.has_private_key = bool(private_keys and private_keys[0])
    if not info.has_private_key:
        info.errors.append("PrivateKey ausente na seção [Interface].")
    elif not _valid_wireguard_key(private_keys[0]):
        info.errors.append("PrivateKey não parece uma chave WireGuard válida de 32 bytes.")

    for value in interface.get("address", []):
        info.addresses.extend(_split_list(value))
    if not info.addresses:
        info.errors.append("Address ausente na seção [Interface].")
    for address in info.addresses:
        try:
            ipaddress.ip_interface(address)
        except ValueError:
            info.errors.append(f"Address inválido: {address}")

    for value in interface.get("dns", []):
        info.dns.extend(_split_list(value))
    if not info.dns:
        info.warnings.append("DNS ausente; o helper usará o DNS padrão da NordVPN.")
    for server in info.dns:
        try:
            ipaddress.ip_address(server)
        except ValueError:
            info.errors.append(f"Servidor DNS inválido: {server}")

    mtu_values = interface.get("mtu", [])
    info.mtu = mtu_values[0] if mtu_values else ""
    if info.mtu:
        try:
            mtu = int(info.mtu)
            if not 576 <= mtu <= 9000:
                info.errors.append(f"MTU fora da faixa esperada: {info.mtu}")
        except ValueError:
            info.errors.append(f"MTU inválido: {info.mtu}")
    else:
        info.warnings.append("MTU ausente; o helper usará 1420.")

    public_keys = peer.get("publickey", [])
    if not public_keys or not public_keys[0]:
        info.errors.append("PublicKey ausente na seção [Peer].")
    elif not _valid_wireguard_key(public_keys[0]):
        info.errors.append("PublicKey não parece uma chave WireGuard válida de 32 bytes.")
    else:
        digest = hashlib.sha256(public_keys[0].encode("ascii")).hexdigest()
        info.public_key_fingerprint = digest[:16]

    preshared_keys = peer.get("presharedkey", [])
    info.has_preshared_key = bool(preshared_keys and preshared_keys[0])
    if info.has_preshared_key and not _valid_wireguard_key(preshared_keys[0]):
        info.errors.append("PresharedKey não parece uma chave WireGuard válida de 32 bytes.")

    endpoints = peer.get("endpoint", [])
    info.endpoint = endpoints[0] if endpoints else ""
    if not info.endpoint:
        info.errors.append("Endpoint ausente na seção [Peer].")
    elif _parse_endpoint(info.endpoint) is None:
        info.errors.append(f"Endpoint inválido: {info.endpoint}")

    # Para a tabela, mostra AllowedIPs do primeiro peer. O helper lê todos.
    for value in peer.get("allowedips", []):
        info.allowed_ips.extend(_split_list(value))
    if not info.allowed_ips:
        info.errors.append("AllowedIPs ausente na seção [Peer].")
    for network in info.allowed_ips:
        try:
            ipaddress.ip_network(network, strict=False)
        except ValueError:
            info.errors.append(f"AllowedIPs inválido: {network}")

    if info.allowed_ips and "0.0.0.0/0" not in info.allowed_ips:
        info.warnings.append(
            "AllowedIPs não contém 0.0.0.0/0; nem todo o tráfego IPv4 do túnel usará a VPN."
        )
    if "::/0" in info.allowed_ips and not any(":" in address for address in info.addresses):
        info.warnings.append(
            "AllowedIPs contém ::/0, mas Address não tem IPv6; o IPv6 provavelmente não funcionará."
        )

    keepalive_values = peer.get("persistentkeepalive", [])
    info.persistent_keepalive = keepalive_values[0] if keepalive_values else ""
    if info.persistent_keepalive:
        try:
            keepalive = int(info.persistent_keepalive)
            if not 0 <= keepalive <= 3600:
                info.errors.append(
                    f"PersistentKeepalive fora da faixa esperada: {info.persistent_keepalive}"
                )
        except ValueError:
            info.errors.append(
                f"PersistentKeepalive inválido: {info.persistent_keepalive}"
            )

    info.valid = not info.errors
    return info


def export_metadata(profiles: list[ProfileInfo], destination: str | Path) -> None:
    """Exporta somente metadados; nunca inclui chaves privadas/preshared."""
    output = Path(destination).expanduser()
    suffix = output.suffix.lower()
    records = [profile.metadata() for profile in profiles]

    if suffix == ".json":
        output.write_text(
            json.dumps(records, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        return

    if suffix == ".csv":
        fields = [
            "name",
            "path",
            "endpoint",
            "addresses",
            "dns",
            "allowed_ips",
            "mtu",
            "persistent_keepalive",
            "peer_count",
            "has_private_key",
            "has_preshared_key",
            "public_key_fingerprint",
            "modified",
            "valid",
            "errors",
            "warnings",
        ]
        with output.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for record in records:
                row = {}
                for field_name in fields:
                    value = record[field_name]
                    if isinstance(value, list):
                        row[field_name] = "; ".join(str(item) for item in value)
                    else:
                        row[field_name] = value
                writer.writerow(row)
        return

    # TXT é o padrão para qualquer outra extensão.
    blocks: list[str] = []
    for profile in profiles:
        lines = [
            f"Arquivo: {profile.name}",
            f"Caminho: {profile.path}",
            f"Endpoint: {profile.endpoint or '-'}",
            f"Address: {', '.join(profile.addresses) or '-'}",
            f"DNS: {', '.join(profile.dns) or '-'}",
            f"AllowedIPs: {', '.join(profile.allowed_ips) or '-'}",
            f"MTU: {profile.mtu or '1420 (padrão do helper)'}",
            f"PersistentKeepalive: {profile.persistent_keepalive or '-'}",
            f"Peers: {profile.peer_count}",
            f"PrivateKey presente: {'sim' if profile.has_private_key else 'não'}",
            f"PresharedKey presente: {'sim' if profile.has_preshared_key else 'não'}",
            f"Fingerprint da PublicKey: {profile.public_key_fingerprint or '-'}",
            f"Modificado: {profile.modified or '-'}",
            f"Válido: {'sim' if profile.valid else 'não'}",
        ]
        if profile.errors:
            lines.append("Erros:")
            lines.extend(f"  - {error}" for error in profile.errors)
        if profile.warnings:
            lines.append("Avisos:")
            lines.extend(f"  - {warning}" for warning in profile.warnings)
        blocks.append("\n".join(lines))
    output.write_text("\n\n".join(blocks) + "\n", encoding="utf-8")


if QT_AVAILABLE:

    class MainWindow(QMainWindow):
        def __init__(self) -> None:
            super().__init__()
            self.setWindowTitle("Túnel VPN — Controlador")
            self.resize(1180, 980)
            self.setAcceptDrops(True)

            self.settings = QSettings("DiscordVPN", "Gerenciador")
            self.profiles: list[ProfileInfo] = []
            self.programs: list[TunnelProgram] = []
            self.install_process: QProcess | None = None
            self.ip_processes: list[QProcess] = []
            self.active_profile: dict[str, str] | None = None

            self.table = QTableWidget(0, 9)
            self.table.setHorizontalHeaderLabels(
                [
                    "Ativo",
                    "Arquivo",
                    "Endpoint",
                    "Address",
                    "DNS",
                    "AllowedIPs",
                    "MTU",
                    "Keepalive",
                    "Válido",
                ]
            )
            self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
            self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            self.table.setAlternatingRowColors(True)
            self.table.verticalHeader().setVisible(False)
            header = self.table.horizontalHeader()
            header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
            self.table.itemSelectionChanged.connect(self._show_selected_details)
            self.table.itemSelectionChanged.connect(self._update_activate_button)

            self.details = QPlainTextEdit()
            self.details.setReadOnly(True)
            self.details.setPlaceholderText(
                "Adicione arquivos .conf para ver as informações de cada perfil.\n\n"
                "Você também pode arrastar arquivos .conf para esta janela."
            )

            self.status_label = QLabel()
            self.status_label.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
            )

            add_files_button = QPushButton("Adicionar .conf…")
            add_files_button.clicked.connect(self.add_files)
            add_folder_button = QPushButton("Adicionar pasta…")
            add_folder_button.clicked.connect(self.add_folder)
            remove_button = QPushButton("Remover selecionado")
            remove_button.clicked.connect(self.remove_selected)
            export_button = QPushButton("Exportar informações…")
            export_button.clicked.connect(self.export_selected_or_all)
            self.install_button = QPushButton("Ativar perfil selecionado")
            self.install_button.clicked.connect(self.install_selected)
            refresh_button = QPushButton("Atualizar status")
            refresh_button.clicked.connect(self.refresh_status)

            buttons = QHBoxLayout()
            for button in (
                add_files_button,
                add_folder_button,
                remove_button,
                export_button,
                self.install_button,
                refresh_button,
            ):
                buttons.addWidget(button)
            buttons.addStretch(1)

            splitter = QSplitter(Qt.Orientation.Vertical)
            splitter.addWidget(self.table)
            splitter.addWidget(self.details)
            splitter.setStretchFactor(0, 3)
            splitter.setStretchFactor(1, 2)

            # --- Programas no túnel -------------------------------------
            self.program_list = QListWidget()
            self.program_list.setSelectionMode(
                QListWidget.SelectionMode.SingleSelection
            )
            self.program_list.setMaximumHeight(110)
            add_program_button = QPushButton("Adicionar programa…")
            add_program_button.clicked.connect(self.add_program)
            remove_program_button = QPushButton("Remover programa")
            remove_program_button.clicked.connect(self.remove_program)
            shortcut_button = QPushButton("Criar atalho (NordVPN)")
            shortcut_button.clicked.connect(self.create_program_shortcut)
            open_program_button = QPushButton("Abrir agora")
            open_program_button.clicked.connect(self.open_program_now)

            program_buttons = QHBoxLayout()
            for button in (
                add_program_button,
                remove_program_button,
                shortcut_button,
                open_program_button,
            ):
                program_buttons.addWidget(button)
            program_buttons.addStretch(1)

            program_layout = QVBoxLayout()
            program_layout.addWidget(
                QLabel(
                    "Programas que rodam dentro do mesmo túnel da VPN "
                    "(Discord, qBittorrent, o que você quiser). Escolha o "
                    "executável em /usr/bin ou um atalho .desktop."
                )
            )
            program_layout.addWidget(self.program_list)
            program_layout.addLayout(program_buttons)
            program_group = QGroupBox("Programas no túnel")
            program_group.setLayout(program_layout)

            # --- DNS dentro do túnel ------------------------------------
            self.dns_profile_radio = QRadioButton("DNS do perfil .conf (padrão)")
            self.dns_public_radio = QRadioButton("DNS público confiável:")
            self.dns_manual_radio = QRadioButton("DNS manual:")
            self.dns_public_combo = QComboBox()
            self.dns_public_combo.addItems(list(PUBLIC_DNS.keys()))
            self.dns_manual_edit = QLineEdit()
            self.dns_manual_edit.setPlaceholderText(
                "Ex.: 1.1.1.1, 9.9.9.9 (um ou mais IPs, separados por vírgula)"
            )
            dns_warning = QLabel(
                "Antes de ativar, confira se o servidor DNS informado está "
                "respondendo. Se ele não responder, os programas dentro do "
                "túnel não conseguirão abrir sites nem serviços."
            )
            dns_warning.setWordWrap(True)

            dns_public_row = QHBoxLayout()
            dns_public_row.addWidget(self.dns_public_radio)
            dns_public_row.addWidget(self.dns_public_combo)
            dns_public_row.addStretch(1)
            dns_manual_row = QHBoxLayout()
            dns_manual_row.addWidget(self.dns_manual_radio)
            dns_manual_row.addWidget(self.dns_manual_edit, 1)

            dns_layout = QVBoxLayout()
            dns_layout.addWidget(
                QLabel(
                    "Qual DNS os programas do túnel usam. Vale na próxima "
                    "instalação de perfil."
                )
            )
            dns_layout.addWidget(self.dns_profile_radio)
            dns_layout.addLayout(dns_public_row)
            dns_layout.addLayout(dns_manual_row)
            dns_layout.addWidget(dns_warning)
            dns_group = QGroupBox("DNS dentro do túnel")
            dns_group.setLayout(dns_layout)

            for radio in (
                self.dns_profile_radio,
                self.dns_public_radio,
                self.dns_manual_radio,
            ):
                radio.toggled.connect(self._dns_choice_changed)
            self.dns_public_combo.currentTextChanged.connect(
                lambda _text: self._save_dns_choice()
            )
            self.dns_manual_edit.textChanged.connect(
                lambda _text: self._save_dns_choice()
            )
            self._restore_dns_choice()

            # --- IP com VPN x IP sem VPN --------------------------------
            self.ip_outside_label = QLabel("Seu IP sem VPN: —")
            self.ip_tunnel_label = QLabel("IP de saída do túnel: —")
            for label in (self.ip_outside_label, self.ip_tunnel_label):
                label.setTextInteractionFlags(
                    Qt.TextInteractionFlag.TextSelectableByMouse
                )
            self.ip_button = QPushButton("Atualizar IPs")
            self.ip_button.clicked.connect(self.refresh_ips)
            ip_row = QHBoxLayout()
            ip_row.addWidget(self.ip_outside_label, 1)
            ip_row.addWidget(self.ip_tunnel_label, 1)
            ip_row.addWidget(self.ip_button)
            ip_layout = QVBoxLayout()
            ip_layout.addLayout(ip_row)
            ip_layout.addWidget(
                QLabel(
                    "O IP de saída só aparece depois que o perfil está "
                    "instalado e o túnel de pé — importar o .conf sozinho "
                    "não conecta."
                )
            )
            ip_group = QGroupBox("IP com VPN x IP sem VPN")
            ip_group.setLayout(ip_layout)

            layout = QVBoxLayout()
            layout.addLayout(buttons)
            layout.addWidget(splitter)
            layout.addWidget(dns_group)
            layout.addWidget(ip_group)
            layout.addWidget(program_group)
            layout.addWidget(self.status_label)

            container = QWidget()
            container.setLayout(layout)
            self.setCentralWidget(container)

            add_action = QAction("Adicionar arquivos .conf…", self)
            add_action.setShortcut("Ctrl+O")
            add_action.triggered.connect(self.add_files)
            self.addAction(add_action)

            self._restore_profiles()
            self._restore_programs()
            self._refresh_active_profile()
            self.refresh_status()

        def _save_profile_paths(self) -> None:
            self.settings.setValue(
                "profile_paths", [profile.path for profile in self.profiles]
            )
            self.settings.sync()

        def _restore_profiles(self) -> None:
            saved = self.settings.value("profile_paths", [])
            if isinstance(saved, str):
                saved = [saved]
            paths = [str(path) for path in (saved or []) if Path(str(path)).is_file()]
            if paths:
                self.add_paths(paths)

        def _last_folder(self) -> str:
            value = self.settings.value("last_folder", str(Path.home()))
            return str(value) if value else str(Path.home())

        def _remember_folder(self, path: str | Path) -> None:
            folder = Path(path).expanduser()
            if folder.is_file():
                folder = folder.parent
            self.settings.setValue("last_folder", str(folder))

        def add_files(self) -> None:
            filenames, _ = QFileDialog.getOpenFileNames(
                self,
                "Selecionar configurações WireGuard",
                self._last_folder(),
                "Configurações WireGuard (*.conf);;Todos os arquivos (*)",
            )
            if filenames:
                self._remember_folder(filenames[0])
                self.add_paths(filenames)

        def add_folder(self) -> None:
            folder = QFileDialog.getExistingDirectory(
                self, "Selecionar pasta com arquivos .conf", self._last_folder()
            )
            if not folder:
                return
            self._remember_folder(folder)
            paths = sorted(Path(folder).glob("*.conf"))
            if not paths:
                QMessageBox.information(
                    self,
                    "Nenhum perfil encontrado",
                    "Não encontrei arquivos .conf diretamente nessa pasta.",
                )
                return
            self.add_paths([str(path) for path in paths])

        def add_paths(self, paths: list[str]) -> None:
            known = {str(Path(profile.path).resolve()) for profile in self.profiles}
            added = 0
            for path in paths:
                resolved = str(Path(path).expanduser().resolve())
                if resolved in known:
                    continue
                self.profiles.append(parse_profile(resolved))
                known.add(resolved)
                added += 1
            self._refresh_table()
            self._save_profile_paths()
            if added and self.profiles:
                self.table.selectRow(len(self.profiles) - 1)
            self.status_label.setText(
                f"{len(self.profiles)} perfil(is) carregado(s). "
                "Chaves privadas nunca são exibidas ou exportadas."
            )
            self._update_activate_button()

        def _refresh_active_profile(self) -> None:
            """Consulta o registro do perfil ativo e atualiza o ✓."""
            self.active_profile = read_active_record()
            selected = self._selected_index()
            self._refresh_table()
            if selected is not None and self.profiles:
                self.table.selectRow(min(selected, len(self.profiles) - 1))
            self._update_activate_button()

        def _update_activate_button(self) -> None:
            if self.install_process is not None:
                return
            enabled, text = activate_button_state(
                self._selected_profile(), self.active_profile
            )
            self.install_button.setEnabled(enabled)
            self.install_button.setText(text)

        def _refresh_table(self) -> None:
            self.table.setRowCount(len(self.profiles))
            for row, profile in enumerate(self.profiles):
                values = [
                    "✓" if is_active_profile(profile, self.active_profile) else "",
                    profile.name,
                    profile.endpoint or "-",
                    ", ".join(profile.addresses) or "-",
                    ", ".join(profile.dns) or "-",
                    ", ".join(profile.allowed_ips) or "-",
                    profile.mtu or "1420*",
                    profile.persistent_keepalive or "-",
                    "Sim" if profile.valid else "Não",
                ]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(value)
                    if column == 0:
                        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                        if value:
                            item.setToolTip("Este é o perfil ativo do túnel.")
                    if column == 1:
                        item.setToolTip(profile.path)
                    self.table.setItem(row, column, item)

        def _selected_index(self) -> int | None:
            selected = self.table.selectionModel().selectedRows()
            if not selected:
                return None
            row = selected[0].row()
            return row if 0 <= row < len(self.profiles) else None

        def _selected_profile(self) -> ProfileInfo | None:
            index = self._selected_index()
            return self.profiles[index] if index is not None else None

        def _show_selected_details(self) -> None:
            profile = self._selected_profile()
            if profile is None:
                return
            lines = [
                f"Arquivo: {profile.name}",
                f"Caminho: {profile.path}",
                f"Endpoint: {profile.endpoint or '-'}",
                f"Address: {', '.join(profile.addresses) or '-'}",
                f"DNS: {', '.join(profile.dns) or '-'}",
                f"AllowedIPs: {', '.join(profile.allowed_ips) or '-'}",
                f"MTU: {profile.mtu or '1420 (padrão do helper)'}",
                f"PersistentKeepalive: {profile.persistent_keepalive or '-'}",
                f"Peers: {profile.peer_count}",
                f"PrivateKey presente: {'sim' if profile.has_private_key else 'não'}",
                f"PresharedKey presente: {'sim' if profile.has_preshared_key else 'não'}",
                f"Fingerprint da PublicKey: {profile.public_key_fingerprint or '-'}",
                f"Modificado: {profile.modified or '-'}",
                f"Válido: {'sim' if profile.valid else 'não'}",
                "Ativo no túnel: "
                + ("sim ✓" if is_active_profile(profile, self.active_profile) else "não"),
            ]
            if profile.errors:
                lines.extend(["", "Erros:"])
                lines.extend(f"- {error}" for error in profile.errors)
            if profile.warnings:
                lines.extend(["", "Avisos:"])
                lines.extend(f"- {warning}" for warning in profile.warnings)
            self.details.setPlainText("\n".join(lines))

        def remove_selected(self) -> None:
            index = self._selected_index()
            if index is None:
                return
            del self.profiles[index]
            self._refresh_table()
            self._save_profile_paths()
            if self.profiles:
                self.table.selectRow(min(index, len(self.profiles) - 1))
            else:
                self.details.clear()
            self._update_activate_button()

        # --- Programas no túnel -----------------------------------------
        def _save_programs(self) -> None:
            self.settings.setValue(
                "tunnel_programs_json",
                json.dumps([program.to_dict() for program in self.programs]),
            )
            self.settings.sync()

        def _restore_programs(self) -> None:
            raw = self.settings.value("tunnel_programs_json", "")
            programs: list[TunnelProgram] = []
            if raw:
                try:
                    records = json.loads(str(raw))
                except (ValueError, TypeError):
                    records = []
                if isinstance(records, list):
                    for record in records:
                        program = TunnelProgram.from_dict(record)
                        if program is not None:
                            programs.append(program)
            # O Discord é só mais um programa do túnel agora: entra na
            # lista automaticamente se estiver instalado.
            with_discord = ensure_discord_program(programs)
            self.programs = with_discord
            if len(with_discord) != len(programs):
                self._save_programs()
            self._refresh_program_list()

        def _refresh_program_list(self) -> None:
            self.program_list.clear()
            for program in self.programs:
                item = QListWidgetItem(f"{program.name} — {program.path}")
                item.setToolTip(program.path)
                self.program_list.addItem(item)
            if self.programs and self.program_list.currentRow() < 0:
                self.program_list.setCurrentRow(0)

        def _selected_program(self) -> TunnelProgram | None:
            row = self.program_list.currentRow()
            if 0 <= row < len(self.programs):
                return self.programs[row]
            return None

        def add_program(self) -> None:
            filename, _ = QFileDialog.getOpenFileName(
                self,
                "Escolher programa para o túnel",
                "/usr/bin",
                "Todos os arquivos (*);;Atalhos (*.desktop)",
            )
            if not filename:
                return
            program = program_from_path(filename)
            if program is None:
                QMessageBox.warning(
                    self,
                    "Programa não reconhecido",
                    "Não consegui identificar um executável nesse arquivo.\n\n"
                    "Escolha um programa executável (ex.: /usr/bin/qbittorrent) "
                    "ou um atalho .desktop de /usr/share/applications.",
                )
                return
            if any(existing.path == program.path for existing in self.programs):
                QMessageBox.information(
                    self,
                    "Programa já está na lista",
                    f"{program.name} ({program.path}) já está nos programas do túnel.",
                )
                return
            self.programs.append(program)
            self._save_programs()
            self._refresh_program_list()
            self.program_list.setCurrentRow(len(self.programs) - 1)
            self.status_label.setText(
                f"{program.name} adicionado ao túnel. "
                "Crie o atalho (NordVPN) para abrir pelo menu."
            )

        def remove_program(self) -> None:
            program = self._selected_program()
            if program is None:
                return
            self.programs.remove(program)
            self._save_programs()
            self._refresh_program_list()
            self.status_label.setText(f"{program.name} removido da lista do túnel.")

        def create_program_shortcut(self) -> None:
            program = self._selected_program()
            if program is None:
                QMessageBox.information(
                    self,
                    "Selecione um programa",
                    "Adicione e selecione um programa na lista do túnel.",
                )
                return
            try:
                destination = write_program_shortcut(program)
            except OSError as exc:
                QMessageBox.critical(
                    self, "Erro ao criar atalho", f"Não consegui gravar o atalho:\n{exc}"
                )
                return
            try:
                subprocess.run(
                    ["update-desktop-database", str(destination.parent)],
                    check=False,
                    capture_output=True,
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError):
                pass
            QMessageBox.information(
                self,
                "Atalho criado",
                f"Atalho '{program.name} (NordVPN)' criado em:\n{destination}\n\n"
                "Ele já deve aparecer no menu de aplicativos.",
            )

        def open_program_now(self) -> None:
            program = self._selected_program()
            if program is None:
                QMessageBox.information(
                    self,
                    "Selecione um programa",
                    "Adicione e selecione um programa na lista do túnel.",
                )
                return
            if not Path(VPN_LAUNCHER).exists():
                QMessageBox.critical(
                    self,
                    "Launcher não instalado",
                    f"Não encontrei {VPN_LAUNCHER}. Execute primeiro o instalador.",
                )
                return
            try:
                subprocess.Popen(
                    [VPN_LAUNCHER, program.path],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            except OSError as exc:
                QMessageBox.critical(
                    self,
                    "Erro ao abrir programa",
                    f"Não consegui iniciar o launcher:\n{exc}",
                )

        # --- DNS dentro do túnel ----------------------------------------
        def _dns_mode(self) -> str:
            if self.dns_public_radio.isChecked():
                return "public"
            if self.dns_manual_radio.isChecked():
                return "manual"
            return "profile"

        def _dns_choice_changed(self, _checked: bool) -> None:
            self.dns_public_combo.setEnabled(self.dns_public_radio.isChecked())
            self.dns_manual_edit.setEnabled(self.dns_manual_radio.isChecked())
            self._save_dns_choice()

        def _save_dns_choice(self) -> None:
            self.settings.setValue("dns_mode", self._dns_mode())
            self.settings.setValue(
                "dns_public", self.dns_public_combo.currentText()
            )
            self.settings.setValue("dns_manual", self.dns_manual_edit.text())
            self.settings.sync()

        def _restore_dns_choice(self) -> None:
            mode = str(self.settings.value("dns_mode", "profile"))
            public_name = str(self.settings.value("dns_public", ""))
            if public_name in PUBLIC_DNS:
                self.dns_public_combo.setCurrentText(public_name)
            self.dns_manual_edit.setText(
                str(self.settings.value("dns_manual", ""))
            )
            if mode == "public":
                self.dns_public_radio.setChecked(True)
            elif mode == "manual":
                self.dns_manual_radio.setChecked(True)
            else:
                self.dns_profile_radio.setChecked(True)
            self._dns_choice_changed(True)

        # --- IP com VPN x IP sem VPN ------------------------------------
        def refresh_ips(self) -> None:
            if self.ip_processes:
                return
            self.ip_button.setEnabled(False)
            self.ip_outside_label.setText("Seu IP sem VPN: consultando…")
            self.ip_tunnel_label.setText("IP de saída do túnel: consultando…")
            # Fora do túnel: consulta direta, sem senha.
            self._start_ip_process(
                ["curl", "-fsS", "--max-time", "8", IP_ECHO_URL],
                self.ip_outside_label,
                "Seu IP sem VPN",
            )
            # Dentro do túnel: só pede senha se o serviço estiver de pé.
            try:
                result = subprocess.run(
                    ["systemctl", "is-active", SERVICE],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                active = result.stdout.strip() == "active"
            except (OSError, subprocess.SubprocessError):
                active = False
            if active:
                self._start_ip_process(
                    ["pkexec", HELPER, "exit-ip"],
                    self.ip_tunnel_label,
                    "IP de saída do túnel",
                )
            else:
                self.ip_tunnel_label.setText("IP de saída do túnel: túnel desligado")
                self._ip_process_done()

        def _start_ip_process(
            self, program_and_args: list[str], label: QLabel, title: str
        ) -> None:
            process = QProcess(self)
            self.ip_processes.append(process)
            process.setProgram(program_and_args[0])
            process.setArguments(program_and_args[1:])

            def finished(exit_code: int, _status: QProcess.ExitStatus) -> None:
                output = bytes(process.readAllStandardOutput()).decode(
                    "utf-8", errors="replace"
                )
                ip = parse_ip_response(output)
                if exit_code == 0 and ip:
                    label.setText(f"{title}: {ip}")
                elif "túnel desligado" in output:
                    label.setText(f"{title}: túnel desligado")
                else:
                    label.setText(f"{title}: não consegui consultar")
                if process in self.ip_processes:
                    self.ip_processes.remove(process)
                self._ip_process_done()

            def errored(_error: QProcess.ProcessError) -> None:
                label.setText(f"{title}: não consegui consultar")
                if process in self.ip_processes:
                    self.ip_processes.remove(process)
                self._ip_process_done()

            process.finished.connect(finished)
            process.errorOccurred.connect(errored)
            process.start()

        def _ip_process_done(self) -> None:
            if not self.ip_processes:
                self.ip_button.setEnabled(True)

        def export_selected_or_all(self) -> None:
            if not self.profiles:
                QMessageBox.information(
                    self, "Nada para exportar", "Adicione pelo menos um arquivo .conf."
                )
                return

            selected = self._selected_profile()
            if selected is not None and len(self.profiles) > 1:
                dialog = QMessageBox(self)
                dialog.setWindowTitle("Exportar informações")
                dialog.setText(
                    "Exportar somente o perfil selecionado ou todos os perfis carregados?"
                )
                selected_button = dialog.addButton(
                    "Somente selecionado", QMessageBox.ButtonRole.AcceptRole
                )
                all_button = dialog.addButton(
                    "Todos os perfis", QMessageBox.ButtonRole.ActionRole
                )
                dialog.addButton(QMessageBox.StandardButton.Cancel)
                dialog.setDefaultButton(all_button)
                dialog.exec()
                clicked = dialog.clickedButton()
                if clicked is selected_button:
                    profiles = [selected]
                elif clicked is all_button:
                    profiles = list(self.profiles)
                else:
                    return
            else:
                profiles = [selected] if selected is not None else list(self.profiles)
            default_name = (
                f"{Path(profiles[0].name).stem}-informacoes.json"
                if len(profiles) == 1
                else "perfis-wireguard-informacoes.json"
            )
            destination, _ = QFileDialog.getSaveFileName(
                self,
                "Exportar informações dos perfis",
                str(Path(self._last_folder()) / default_name),
                "JSON (*.json);;CSV (*.csv);;Texto (*.txt)",
            )
            if not destination:
                return
            try:
                export_metadata(profiles, destination)
            except OSError as exc:
                QMessageBox.critical(
                    self, "Erro ao exportar", f"Não consegui gravar o arquivo:\n{exc}"
                )
                return
            self._remember_folder(destination)
            QMessageBox.information(
                self,
                "Exportação concluída",
                "Informações exportadas sem PrivateKey nem PresharedKey:\n"
                f"{destination}",
            )

        def install_selected(self) -> None:
            profile = self._selected_profile()
            if profile is None:
                QMessageBox.information(
                    self, "Selecione um perfil", "Selecione um arquivo .conf na tabela."
                )
                return
            if not profile.valid:
                QMessageBox.warning(
                    self,
                    "Perfil inválido",
                    "Corrija os erros mostrados nos detalhes antes de instalar este perfil.",
                )
                return
            if not Path(HELPER).exists():
                QMessageBox.critical(
                    self,
                    "Helper não instalado",
                    f"Não encontrei {HELPER}. Execute primeiro o instalador.",
                )
                return

            try:
                arguments = build_install_arguments(
                    profile.path,
                    mode=self._dns_mode(),
                    public_name=self.dns_public_combo.currentText(),
                    manual_text=self.dns_manual_edit.text(),
                )
            except ValueError as exc:
                QMessageBox.warning(self, "DNS inválido", str(exc))
                return
            servers, _error = dns_servers_for_choice(
                self._dns_mode(),
                self.dns_public_combo.currentText(),
                self.dns_manual_edit.text(),
            )
            dns_summary = (
                ", ".join(servers) if servers else "o DNS do próprio perfil"
            )

            answer = QMessageBox.question(
                self,
                "Ativar perfil",
                f"Ativar '{profile.name}' como perfil do túnel?\n\n"
                "A conexão do túnel vai cair e voltar com o servidor novo, "
                "e os programas abertos dentro dele (Discord, qBittorrent…) "
                "vão perder a conexão — fecha eles antes, tá?\n\n"
                "O arquivo será copiado para /etc/wireguard/wg-discord.conf "
                "com permissão 600, o serviço do túnel será reiniciado e o "
                f"DNS dentro do túnel será: {dns_summary}.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return

            self._save_dns_choice()
            self.install_button.setEnabled(False)
            self.status_label.setText("Aguardando autorização e ativando perfil…")
            process = QProcess(self)
            self.install_process = process
            process.setProgram("pkexec")
            process.setArguments(arguments)
            process.finished.connect(self._install_finished)
            process.errorOccurred.connect(self._install_error)
            process.start()

        def _install_finished(
            self, exit_code: int, _exit_status: QProcess.ExitStatus
        ) -> None:
            process = self.install_process
            output = ""
            if process is not None:
                output = bytes(process.readAllStandardOutput()).decode(
                    "utf-8", errors="replace"
                ).strip()
                error_output = bytes(process.readAllStandardError()).decode(
                    "utf-8", errors="replace"
                ).strip()
                if error_output:
                    output = f"{output}\n{error_output}".strip()
            self.install_process = None
            self._refresh_active_profile()
            self.refresh_status()
            if exit_code == 0:
                QMessageBox.information(
                    self,
                    "Perfil ativo",
                    output or "Perfil ativado e serviço reiniciado.",
                )
                self.refresh_ips()
            else:
                QMessageBox.critical(
                    self,
                    "Falha ao ativar",
                    output or f"O helper terminou com código {exit_code}.",
                )

        def _install_error(self, _error: QProcess.ProcessError) -> None:
            self.status_label.setText("Não foi possível iniciar o pkexec.")
            self.install_process = None
            self._update_activate_button()

        def refresh_status(self) -> None:
            try:
                result = subprocess.run(
                    ["systemctl", "is-active", SERVICE],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                state = result.stdout.strip() or "desconhecido"
            except (OSError, subprocess.SubprocessError):
                state = "indisponível"
            self.active_profile = read_active_record()
            active_name = (self.active_profile or {}).get("name", "")
            active_text = f" · Perfil ativo: {active_name}" if active_name else ""
            self.status_label.setText(
                f"Serviço {SERVICE}: {state} · "
                f"Perfis carregados na GUI: {len(self.profiles)}{active_text}"
            )
            selected = self._selected_index()
            self._refresh_table()
            if selected is not None and self.profiles:
                self.table.selectRow(min(selected, len(self.profiles) - 1))
            self._update_activate_button()

        def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802 - Qt API
            if event.mimeData().hasUrls() and any(
                url.isLocalFile() and url.toLocalFile().lower().endswith(".conf")
                for url in event.mimeData().urls()
            ):
                event.acceptProposedAction()
            else:
                event.ignore()

        def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802 - Qt API
            paths = [
                url.toLocalFile()
                for url in event.mimeData().urls()
                if url.isLocalFile() and url.toLocalFile().lower().endswith(".conf")
            ]
            if paths:
                self.add_paths(paths)
                event.acceptProposedAction()
            else:
                event.ignore()


def main(argv: list[str]) -> int:
    if not QT_AVAILABLE:
        print(
            "PyQt6 não está instalado. No CachyOS/Arch, instale o pacote python-pyqt6.",
            file=sys.stderr,
        )
        return 1

    app = QApplication(argv)
    app.setApplicationName("Túnel VPN — Controlador")
    app.setOrganizationName("DiscordVPN")
    # Liga a janela ao atalho discord-vpn-gui.desktop: sem isso o Wayland
    # mostra o ícone genérico na barra de tarefas com o programa aberto.
    app.setDesktopFileName("discord-vpn-gui")
    icon = QIcon.fromTheme("discord-vpn-gui")
    if icon.isNull():
        icon = QIcon("/usr/share/icons/hicolor/scalable/apps/discord-vpn-gui.svg")
    if not icon.isNull():
        app.setWindowIcon(icon)
    window = MainWindow()
    window.show()

    initial_paths = [arg for arg in argv[1:] if arg.lower().endswith(".conf")]
    if initial_paths:
        window.add_paths(initial_paths)

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
