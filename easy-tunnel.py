#!/usr/bin/env python3
"""Easy Tunnel — controlador do túnel VPN (WireGuard em namespace isolado).

A GUI roda como usuário comum e nunca lê as chaves dos perfis guardados:
os .conf importados vão para o cofre só-root /etc/wireguard/profiles
(pasta 700, arquivos 600), e a GUI trabalha apenas com metadados sem
segredo devolvidos pelo helper (list-profiles) e guardados em cache
local para abrir sem pedir senha. Autorização via pkexec é pedida para
importar, listar, ativar ou remover perfis do cofre e para consultar o
IP de saída dentro do namespace. Depois de importar, o .conf original
pode ser apagado com segurança.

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
        QCheckBox,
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
FALLBACK_ICON = "easy-tunnel"
SERVICE = "discord-vpn.service"
# Registro público (644) do perfil ativo: só nome do arquivo de origem e
# SHA-256 do conteúdo instalado. Nunca contém chave.
ACTIVE_RECORD = Path("/etc/wireguard/wg-discord.active")

# --- Idioma da interface -------------------------------------------------
# Português quando o sistema está em português; inglês nos demais casos.
# EASY_TUNNEL_LANG=en|pt força o idioma. As chaves do dicionário são os
# textos originais em pt-BR (com {placeholders} nos textos dinâmicos);
# em português, tr() devolve o texto original sem alteração.


def detect_language(env: dict[str, str] | None = None) -> str:
    """Devolve "pt" ou "en" a partir do ambiente (ou do sistema)."""
    environ = os.environ if env is None else env
    override = environ.get("EASY_TUNNEL_LANG", "").strip().lower().replace("_", "-")
    if override.startswith("pt"):
        return "pt"
    if override.startswith("en"):
        return "en"
    for variable in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        value = environ.get(variable, "").strip()
        if not value:
            continue
        # LANGUAGE pode ser uma lista "pt_BR:en"; vale a primeira opção.
        first = value.split(":")[0].strip().lower().replace("_", "-")
        if first.startswith("pt"):
            return "pt"
        if first and first not in {"c", "posix"}:
            return "en"
    return "en"


UI_LANG = detect_language()

_TRANSLATIONS_EN: dict[str, str] = {
    # DNS manual / escolha de DNS
    "Digite pelo menos um servidor DNS (ex.: 1.1.1.1).": "Enter at least one DNS server (e.g. 1.1.1.1).",
    "No máximo 4 servidores DNS, tá? Mais que isso é exagero.": "At most 4 DNS servers, okay? More than that is overkill.",
    "'{part}' não é um IP válido de servidor DNS.": "'{part}' is not a valid DNS server IP.",
    "Escolha um DNS público da lista.": "Choose a public DNS from the list.",
    "Opção de DNS desconhecida: {mode}": "Unknown DNS option: {mode}",
    # Botão de ativar / registro do perfil ativo
    "Perfil já ativo ✓": "Profile already active \u2713",
    "Ativar perfil selecionado": "Activate selected profile",
    "Nome do perfil ativo vazio.": "Active profile name is empty.",
    "SHA-256 do perfil ativo inválido.": "Invalid SHA-256 for the active profile.",
    # Atalho .desktop
    "Abre o {name} pelo túnel VPN": "Opens {name} through the VPN tunnel",
    # Parser de perfil (erros e avisos)
    "Arquivo maior que 64 KiB; não parece um .conf WireGuard comum.": "File larger than 64 KiB; it does not look like a regular WireGuard .conf.",
    "Não foi possível acessar o arquivo: {error}": "Could not access the file: {error}",
    "Não foi possível ler o arquivo como texto UTF-8: {error}": "Could not read the file as UTF-8 text: {error}",
    "Linha {line}: valor fora de uma seção.": "Line {line}: value outside a section.",
    "Linha {line}: esperado 'chave = valor'.": "Line {line}: expected 'key = value'.",
    "O arquivo deve conter exatamente uma seção [Interface].": "The file must contain exactly one [Interface] section.",
    "O arquivo não contém uma seção [Peer].": "The file does not contain a [Peer] section.",
    "O arquivo contém {count} peers; a tabela mostra o primeiro, mas as rotas de todos serão consideradas pelo helper.": "The file contains {count} peers; the table shows the first one, but the helper will consider routes from all of them.",
    "PrivateKey ausente na seção [Interface].": "PrivateKey missing in the [Interface] section.",
    "PrivateKey não parece uma chave WireGuard válida de 32 bytes.": "PrivateKey does not look like a valid 32-byte WireGuard key.",
    "Address ausente na seção [Interface].": "Address missing in the [Interface] section.",
    "Address inválido: {address}": "Invalid Address: {address}",
    "DNS ausente; o helper usará o DNS padrão do provedor.": "DNS missing; the helper will use the provider's default DNS.",
    "Servidor DNS inválido: {server}": "Invalid DNS server: {server}",
    "MTU fora da faixa esperada: {mtu}": "MTU outside the expected range: {mtu}",
    "MTU inválido: {mtu}": "Invalid MTU: {mtu}",
    "MTU ausente; o helper usará 1420.": "MTU missing; the helper will use 1420.",
    "PublicKey ausente na seção [Peer].": "PublicKey missing in the [Peer] section.",
    "PublicKey não parece uma chave WireGuard válida de 32 bytes.": "PublicKey does not look like a valid 32-byte WireGuard key.",
    "PresharedKey não parece uma chave WireGuard válida de 32 bytes.": "PresharedKey does not look like a valid 32-byte WireGuard key.",
    "Endpoint ausente na seção [Peer].": "Endpoint missing in the [Peer] section.",
    "Endpoint inválido: {endpoint}": "Invalid Endpoint: {endpoint}",
    "AllowedIPs ausente na seção [Peer].": "AllowedIPs missing in the [Peer] section.",
    "AllowedIPs inválido: {network}": "Invalid AllowedIPs: {network}",
    "AllowedIPs não contém 0.0.0.0/0; nem todo o tráfego IPv4 do túnel usará a VPN.": "AllowedIPs does not contain 0.0.0.0/0; not all IPv4 tunnel traffic will use the VPN.",
    "AllowedIPs contém ::/0, mas Address não tem IPv6; o IPv6 provavelmente não funcionará.": "AllowedIPs contains ::/0, but Address has no IPv6; IPv6 probably will not work.",
    "PersistentKeepalive fora da faixa esperada: {value}": "PersistentKeepalive outside the expected range: {value}",
    "PersistentKeepalive inválido: {value}": "Invalid PersistentKeepalive: {value}",
    # Detalhes do perfil / exportação TXT
    "Arquivo: {name}": "File: {name}",
    "Caminho: {path}": "Path: {path}",
    "Endpoint: {value}": "Endpoint: {value}",
    "Address: {value}": "Address: {value}",
    "DNS: {value}": "DNS: {value}",
    "AllowedIPs: {value}": "AllowedIPs: {value}",
    "MTU: {value}": "MTU: {value}",
    "1420 (padrão do helper)": "1420 (helper default)",
    "PersistentKeepalive: {value}": "PersistentKeepalive: {value}",
    "Peers: {count}": "Peers: {count}",
    "PrivateKey presente: {value}": "PrivateKey present: {value}",
    "PresharedKey presente: {value}": "PresharedKey present: {value}",
    "Fingerprint da PublicKey: {value}": "PublicKey fingerprint: {value}",
    "Modificado: {value}": "Modified: {value}",
    "Válido: {value}": "Valid: {value}",
    "Ativo no túnel: {value}": "Active in the tunnel: {value}",
    "sim": "yes",
    "não": "no",
    "sim \u2713": "yes \u2713",
    "Erros:": "Errors:",
    "Avisos:": "Warnings:",
    # Janela principal: tabela, botões e grupos
    "Ativo": "Active",
    "Arquivo": "File",
    "Válido": "Valid",
    "Adicione arquivos .conf para ver as informações de cada perfil.\n\nVocê também pode arrastar arquivos .conf para esta janela.": "Add .conf files to see the information for each profile.\n\nYou can also drag .conf files into this window.",
    "Adicionar .conf…": "Add .conf\u2026",
    "Adicionar pasta…": "Add folder\u2026",
    "Remover selecionado": "Remove selected",
    "Exportar informações…": "Export information\u2026",
    "Atualizar status": "Refresh status",
    "Adicionar programa…": "Add program\u2026",
    "Remover programa": "Remove program",
    "Criar atalho (VPN)": "Create shortcut (VPN)",
    "Abrir agora": "Open now",
    "Programas que rodam dentro do mesmo túnel da VPN (Discord, qBittorrent, o que você quiser). Escolha o executável em /usr/bin ou um atalho .desktop.": "Programs that run inside the same VPN tunnel (Discord, qBittorrent, whatever you like). Choose the executable in /usr/bin or a .desktop shortcut.",
    "Programas no túnel": "Programs in the tunnel",
    "DNS do perfil .conf (padrão)": "DNS from the .conf profile (default)",
    "DNS público confiável:": "Trusted public DNS:",
    "DNS manual:": "Manual DNS:",
    "Ex.: 1.1.1.1, 9.9.9.9 (um ou mais IPs, separados por vírgula)": "E.g. 1.1.1.1, 9.9.9.9 (one or more IPs, separated by commas)",
    "Antes de ativar, confira se o servidor DNS informado está respondendo. Se ele não responder, os programas dentro do túnel não conseguirão abrir sites nem serviços.": "Before activating, check that the DNS server you entered is responding. If it does not respond, programs inside the tunnel will not be able to open sites or services.",
    "Qual DNS os programas do túnel usam. Vale na próxima instalação de perfil.": "Which DNS the tunnel programs use. Applies on the next profile installation.",
    "DNS dentro do túnel": "DNS inside the tunnel",
    # Botão de IPv6
    "Ativar IPv6 no túnel": "Enable IPv6 in the tunnel",
    "Só faz efeito se o perfil tiver endereço IPv6. Desligado (padrão), o túnel fica só IPv4. Vale na próxima ativação de perfil.": "Only takes effect if the profile has an IPv6 address. Off (default), the tunnel stays IPv4-only. Applies on the next profile activation.",
    "IPv6 {state}: vale na próxima ativação de perfil.": "IPv6 {state}: applies on the next profile activation.",
    "ligado": "on",
    "desligado": "off",
    "Seu IP sem VPN: —": "Your IP without VPN: \u2014",
    "IP de saída do túnel: —": "Tunnel exit IP: \u2014",
    "Atualizar IPs": "Refresh IPs",
    "O IP de saída só aparece depois que o perfil está instalado e o túnel de pé — importar o .conf sozinho não conecta.": "The exit IP only shows up after the profile is installed and the tunnel is up \u2014 importing the .conf alone does not connect.",
    "IP com VPN x IP sem VPN": "IP with VPN vs IP without VPN",
    "Adicionar arquivos .conf…": "Add .conf files\u2026",
    # Diálogos de arquivo e mensagens
    "Selecionar configurações WireGuard": "Select WireGuard configurations",
    "Configurações WireGuard (*.conf);;Todos os arquivos (*)": "WireGuard configurations (*.conf);;All files (*)",
    "Selecionar pasta com arquivos .conf": "Select folder with .conf files",
    "Nenhum perfil encontrado": "No profile found",
    "Não encontrei arquivos .conf diretamente nessa pasta.": "No .conf files found directly in that folder.",
    "{count} perfil(is) carregado(s). Chaves privadas nunca são exibidas ou exportadas.": "{count} profile(s) loaded. Private keys are never shown or exported.",
    "Sim": "Yes",
    "Não": "No",
    "Este é o perfil ativo do túnel.": "This is the tunnel's active profile.",
    "Escolher programa para o túnel": "Choose a program for the tunnel",
    "Todos os arquivos (*);;Atalhos (*.desktop)": "All files (*);;Shortcuts (*.desktop)",
    "Programa não reconhecido": "Program not recognized",
    "Não consegui identificar um executável nesse arquivo.\n\nEscolha um programa executável (ex.: /usr/bin/qbittorrent) ou um atalho .desktop de /usr/share/applications.": "Could not identify an executable in that file.\n\nChoose an executable program (e.g. /usr/bin/qbittorrent) or a .desktop shortcut from /usr/share/applications.",
    "Programa já está na lista": "Program already in the list",
    "{name} ({path}) já está nos programas do túnel.": "{name} ({path}) is already in the tunnel programs.",
    "{name} adicionado ao túnel. Crie o atalho (VPN) para abrir pelo menu.": "{name} added to the tunnel. Create the (VPN) shortcut to open it from the menu.",
    "{name} removido da lista do túnel.": "{name} removed from the tunnel list.",
    "Selecione um programa": "Select a program",
    "Adicione e selecione um programa na lista do túnel.": "Add and select a program in the tunnel list.",
    "Erro ao criar atalho": "Error creating shortcut",
    "Não consegui gravar o atalho:\n{error}": "Could not write the shortcut:\n{error}",
    "Atalho criado": "Shortcut created",
    "Atalho '{name} (VPN)' criado em:\n{destination}\n\nEle já deve aparecer no menu de aplicativos.": "Shortcut '{name} (VPN)' created at:\n{destination}\n\nIt should already appear in the application menu.",
    "Launcher não instalado": "Launcher not installed",
    "Não encontrei {path}. Execute primeiro o instalador.": "Could not find {path}. Run the installer first.",
    "Erro ao abrir programa": "Error opening program",
    "Não consegui iniciar o launcher:\n{error}": "Could not start the launcher:\n{error}",
    # IPs
    "Seu IP sem VPN: consultando…": "Your IP without VPN: checking\u2026",
    "IP de saída do túnel: consultando…": "Tunnel exit IP: checking\u2026",
    "Seu IP sem VPN": "Your IP without VPN",
    "IP de saída do túnel": "Tunnel exit IP",
    "IP de saída do túnel: túnel desligado": "Tunnel exit IP: tunnel is off",
    "{title}: túnel desligado": "{title}: tunnel is off",
    "{title}: não consegui consultar": "{title}: could not check",
    # Exportação
    "Nada para exportar": "Nothing to export",
    "Adicione pelo menos um arquivo .conf.": "Add at least one .conf file.",
    "Exportar informações": "Export information",
    "Exportar somente o perfil selecionado ou todos os perfis carregados?": "Export only the selected profile or all loaded profiles?",
    "Somente selecionado": "Selected only",
    "Todos os perfis": "All profiles",
    "-informacoes.json": "-information.json",
    "perfis-wireguard-informacoes.json": "wireguard-profiles-information.json",
    "Exportar informações dos perfis": "Export profile information",
    "JSON (*.json);;CSV (*.csv);;Texto (*.txt)": "JSON (*.json);;CSV (*.csv);;Text (*.txt)",
    "Erro ao exportar": "Error exporting",
    "Não consegui gravar o arquivo:\n{error}": "Could not write the file:\n{error}",
    "Exportação concluída": "Export complete",
    "Informações exportadas sem PrivateKey nem PresharedKey:\n{destination}": "Information exported without PrivateKey or PresharedKey:\n{destination}",
    # Ativação do perfil
    "Selecione um perfil": "Select a profile",
    "Selecione um arquivo .conf na tabela.": "Select a .conf file in the table.",
    "Perfil inválido": "Invalid profile",
    "Corrija os erros mostrados nos detalhes antes de instalar este perfil.": "Fix the errors shown in the details before installing this profile.",
    "Helper não instalado": "Helper not installed",
    "DNS inválido": "Invalid DNS",
    "o DNS do próprio perfil": "the profile's own DNS",
    "Ativar perfil": "Activate profile",
    "Ativar '{name}' como perfil do túnel?\n\nA conexão do túnel vai cair e voltar com o servidor novo, e os programas abertos dentro dele (Discord, qBittorrent…) vão perder a conexão — fecha eles antes, tá?\n\nO arquivo será copiado para /etc/wireguard/wg-discord.conf com permissão 600, o serviço do túnel será reiniciado, o DNS dentro do túnel será: {dns} e o IPv6 ficará {ipv6}.": "Activate '{name}' as the tunnel profile?\n\nThe tunnel connection will drop and come back with the new server, and programs open inside it (Discord, qBittorrent\u2026) will lose their connection \u2014 close them first, okay?\n\nThe file will be copied to /etc/wireguard/wg-discord.conf with 600 permissions, the tunnel service will be restarted, the DNS inside the tunnel will be: {dns}, and IPv6 will be {ipv6}.",
    "Aguardando autorização e ativando perfil…": "Waiting for authorization and activating profile\u2026",
    "Perfil ativo": "Profile active",
    "Perfil ativado e serviço reiniciado.": "Profile activated and service restarted.",
    "Falha ao ativar": "Activation failed",
    "O helper terminou com código {code}.": "The helper exited with code {code}.",
    "Não foi possível iniciar o pkexec.": "Could not start pkexec.",
    "desconhecido": "unknown",
    "indisponível": "unavailable",
    " · Perfil ativo: {name}": " \u00b7 Active profile: {name}",
    "Serviço {service}: {state} · Perfis carregados na GUI: {count}{active}": "Service {service}: {state} \u00b7 Profiles loaded in the GUI: {count}{active}",
    # Cofre de perfis
    "Guardado no cofre: {value}": "Stored in the vault: {value}",
    "Importando perfil(is) para o cofre…": "Importing profile(s) into the vault\u2026",
    "Atualizando a lista do cofre…": "Refreshing the vault list\u2026",
    "Removendo perfil do cofre…": "Removing profile from the vault\u2026",
    "Perfis guardados no cofre": "Profiles stored in the vault",
    "Os perfis foram guardados no cofre protegido (/etc/wireguard/profiles, só root). Você já pode apagar o(s) arquivo(s) .conf original(is) com segurança — a chave não precisa mais ficar em pasta nenhuma.": "The profiles were stored in the protected vault (/etc/wireguard/profiles, root only). You can now safely delete the original .conf file(s) \u2014 the key no longer needs to sit in any folder.",
    "Falha ao importar": "Import failed",
    "Falha ao listar o cofre": "Could not list the vault",
    "Falha ao remover": "Removal failed",
    "Remover do cofre": "Remove from vault",
    "Remover '{name}' do cofre? O perfil guardado será apagado de /etc/wireguard/profiles.": "Remove '{name}' from the vault? The stored profile will be deleted from /etc/wireguard/profiles.",
    "'{name}' é o perfil ativo do túnel. Ative outro perfil antes de removê-lo do cofre.": "'{name}' is the tunnel's active profile. Activate another profile before removing it from the vault.",
    "Guardar perfis no cofre?": "Store profiles in the vault?",
    "Encontrei {count} perfil(is) .conf guardado(s) pelo caminho antigo. Quer importar para o cofre protegido (/etc/wireguard/profiles, só root)? Depois disso você pode apagar os arquivos originais com segurança.": "Found {count} .conf profile(s) stored the old way. Import them into the protected vault (/etc/wireguard/profiles, root only)? After that you can safely delete the original files.",
    "Importar para o cofre": "Import into the vault",
    "Agora não": "Not now",
    "Aguarde a operação do cofre terminar.": "Wait for the vault operation to finish.",
    "Nenhum arquivo .conf válido para importar.": "No valid .conf file to import.",
    # Sem PyQt6
    "PyQt6 não está instalado. No CachyOS/Arch, instale o pacote python-pyqt6.": "PyQt6 is not installed. On CachyOS/Arch, install the python-pyqt6 package.",
}


def tr(text: str, **placeholders: Any) -> str:
    """Traduz um texto da interface; em pt-BR devolve o original."""
    translated = text if UI_LANG == "pt" else _TRANSLATIONS_EN.get(text, text)
    if placeholders:
        return translated.format(**placeholders)
    return translated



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
    # True quando o perfil mora no cofre só-root e a GUI só tem metadados.
    in_vault: bool = False

    def metadata(self) -> dict[str, Any]:
        """Metadados seguros para exportação (sem chaves secretas)."""
        data = asdict(self)
        return data

    @classmethod
    def from_metadata(cls, data: Any) -> "ProfileInfo | None":
        """Reconstrói um perfil a partir de metadados sem chaves.

        Usado com a saída de list-profiles do helper e com o cache local
        de metadados. Qualquer campo inesperado (inclusive uma chave que
        por engano viesse no JSON) é ignorado.
        """
        if not isinstance(data, dict):
            return None
        name = str(data.get("name", "")).strip()
        if not name:
            return None

        def text_list(key: str) -> list[str]:
            value = data.get(key, [])
            if isinstance(value, list):
                return [str(item) for item in value]
            return [str(value)] if value else []

        return cls(
            path=str(data.get("path", "")),
            name=name,
            endpoint=str(data.get("endpoint", "")),
            addresses=text_list("addresses"),
            dns=text_list("dns"),
            allowed_ips=text_list("allowed_ips"),
            mtu=str(data.get("mtu", "")),
            persistent_keepalive=str(data.get("persistent_keepalive", "")),
            peer_count=int(data.get("peer_count", 0) or 0),
            has_private_key=bool(data.get("has_private_key", False)),
            has_preshared_key=bool(data.get("has_preshared_key", False)),
            public_key_fingerprint=str(data.get("public_key_fingerprint", "")),
            content_sha256=str(data.get("content_sha256", "")),
            modified=str(data.get("modified", "")),
            valid=bool(data.get("valid", False)),
            errors=text_list("errors"),
            warnings=text_list("warnings"),
            in_vault=bool(data.get("in_vault", True)),
        )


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
        return [], tr("Digite pelo menos um servidor DNS (ex.: 1.1.1.1).")
    if len(parts) > 4:
        return [], tr("No máximo 4 servidores DNS, tá? Mais que isso é exagero.")
    servers: list[str] = []
    for part in parts:
        try:
            address = ipaddress.ip_address(part)
        except ValueError:
            return [], tr("'{part}' não é um IP válido de servidor DNS.", part=part)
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
            return [], tr("Escolha um DNS público da lista.")
        return list(servers), ""
    if mode == "manual":
        return parse_manual_dns(manual_text)
    return [], tr("Opção de DNS desconhecida: {mode}", mode=mode)


def build_install_arguments(
    profile_path: str,
    mode: str = "profile",
    public_name: str = "",
    manual_text: str = "",
    helper: str = HELPER,
    ipv6: bool | None = None,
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
    if ipv6 is not None:
        arguments += ["--ipv6", "on" if ipv6 else "off"]
    return arguments


def build_activate_arguments(
    profile_name: str,
    mode: str = "profile",
    public_name: str = "",
    manual_text: str = "",
    helper: str = HELPER,
    ipv6: bool | None = None,
) -> list[str]:
    """Argumentos do pkexec para ativar um perfil do cofre pelo nome.

    Só o nome vai para o helper (nunca um caminho arbitrário); ele valida
    o nome e resolve dentro de /etc/wireguard/profiles.
    """
    servers, error = dns_servers_for_choice(mode, public_name, manual_text)
    if error:
        raise ValueError(error)
    arguments = [helper, "activate-profile", profile_name]
    if servers:
        arguments += ["--dns", ",".join(servers)]
    else:
        arguments += ["--dns-profile"]
    if ipv6 is not None:
        arguments += ["--ipv6", "on" if ipv6 else "off"]
    return arguments


def parse_vault_list_output(text: str) -> list[ProfileInfo]:
    """Parse do JSON de list-profiles (metadados sem chaves)."""
    try:
        records = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(records, list):
        return []
    profiles = []
    for record in records:
        profile = ProfileInfo.from_metadata(record)
        if profile is not None:
            profile.in_vault = True
            profiles.append(profile)
    return profiles


def vault_cache_json(profiles: list[ProfileInfo]) -> str:
    """Cache local só com metadados dos perfis do cofre (sem chaves)."""
    return json.dumps(
        [profile.metadata() for profile in profiles if profile.in_vault],
        ensure_ascii=False,
    )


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
        raise ValueError(tr("Nome do perfil ativo vazio."))
    if not re.fullmatch(r"[0-9a-f]{64}", clean_hash):
        raise ValueError(tr("SHA-256 do perfil ativo inválido."))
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
        return False, tr("Perfil já ativo ✓")
    if selected is None:
        return False, tr("Ativar perfil selecionado")
    return True, tr("Ativar perfil selecionado")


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
    (*-vpn.desktop) para não herdar o ícone de fallback deles.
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
            if desktop_file.name.endswith(("-vpn.desktop", "-nordvpn.desktop")):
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
        f"Name={program.name} (VPN)",
        f"Comment={tr('Abre o {name} pelo túnel VPN', name=program.name)}",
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
    """Grava ~/.local/share/applications/<slug>-vpn.desktop."""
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
    destination = directory / f"{slugify_program_name(program.name)}-vpn.desktop"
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
            info.errors.append(tr("Arquivo maior que 64 KiB; não parece um .conf WireGuard comum."))
    except OSError as exc:
        info.errors.append(tr("Não foi possível acessar o arquivo: {error}", error=exc))
        return info

    sections: list[tuple[str, dict[str, list[str]]]] = []
    current: dict[str, list[str]] | None = None

    try:
        raw = profile_path.read_bytes()
        info.content_sha256 = hashlib.sha256(raw).hexdigest()
        text = raw.decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        info.errors.append(tr("Não foi possível ler o arquivo como texto UTF-8: {error}", error=exc))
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
            info.errors.append(tr("Linha {line}: valor fora de uma seção.", line=line_number))
            continue
        if "=" not in line:
            info.errors.append(tr("Linha {line}: esperado 'chave = valor'.", line=line_number))
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        current.setdefault(key, []).append(value)

    interfaces = [data for name, data in sections if name == "interface"]
    peers = [data for name, data in sections if name == "peer"]
    info.peer_count = len(peers)

    if len(interfaces) != 1:
        info.errors.append(tr("O arquivo deve conter exatamente uma seção [Interface]."))
        interface: dict[str, list[str]] = interfaces[0] if interfaces else {}
    else:
        interface = interfaces[0]

    if not peers:
        info.errors.append(tr("O arquivo não contém uma seção [Peer]."))
        peer: dict[str, list[str]] = {}
    else:
        peer = peers[0]
        if len(peers) > 1:
            info.warnings.append(
                tr(
                    "O arquivo contém {count} peers; a tabela mostra o primeiro, "
                    "mas as rotas de todos serão consideradas pelo helper.",
                    count=len(peers),
                )
            )

    private_keys = interface.get("privatekey", [])
    info.has_private_key = bool(private_keys and private_keys[0])
    if not info.has_private_key:
        info.errors.append(tr("PrivateKey ausente na seção [Interface]."))
    elif not _valid_wireguard_key(private_keys[0]):
        info.errors.append(tr("PrivateKey não parece uma chave WireGuard válida de 32 bytes."))

    for value in interface.get("address", []):
        info.addresses.extend(_split_list(value))
    if not info.addresses:
        info.errors.append(tr("Address ausente na seção [Interface]."))
    for address in info.addresses:
        try:
            ipaddress.ip_interface(address)
        except ValueError:
            info.errors.append(tr("Address inválido: {address}", address=address))

    for value in interface.get("dns", []):
        info.dns.extend(_split_list(value))
    if not info.dns:
        info.warnings.append(tr("DNS ausente; o helper usará o DNS padrão do provedor."))
    for server in info.dns:
        try:
            ipaddress.ip_address(server)
        except ValueError:
            info.errors.append(tr("Servidor DNS inválido: {server}", server=server))

    mtu_values = interface.get("mtu", [])
    info.mtu = mtu_values[0] if mtu_values else ""
    if info.mtu:
        try:
            mtu = int(info.mtu)
            if not 576 <= mtu <= 9000:
                info.errors.append(tr("MTU fora da faixa esperada: {mtu}", mtu=info.mtu))
        except ValueError:
            info.errors.append(tr("MTU inválido: {mtu}", mtu=info.mtu))
    else:
        info.warnings.append(tr("MTU ausente; o helper usará 1420."))

    public_keys = peer.get("publickey", [])
    if not public_keys or not public_keys[0]:
        info.errors.append(tr("PublicKey ausente na seção [Peer]."))
    elif not _valid_wireguard_key(public_keys[0]):
        info.errors.append(tr("PublicKey não parece uma chave WireGuard válida de 32 bytes."))
    else:
        digest = hashlib.sha256(public_keys[0].encode("ascii")).hexdigest()
        info.public_key_fingerprint = digest[:16]

    preshared_keys = peer.get("presharedkey", [])
    info.has_preshared_key = bool(preshared_keys and preshared_keys[0])
    if info.has_preshared_key and not _valid_wireguard_key(preshared_keys[0]):
        info.errors.append(tr("PresharedKey não parece uma chave WireGuard válida de 32 bytes."))

    endpoints = peer.get("endpoint", [])
    info.endpoint = endpoints[0] if endpoints else ""
    if not info.endpoint:
        info.errors.append(tr("Endpoint ausente na seção [Peer]."))
    elif _parse_endpoint(info.endpoint) is None:
        info.errors.append(tr("Endpoint inválido: {endpoint}", endpoint=info.endpoint))

    # Para a tabela, mostra AllowedIPs do primeiro peer. O helper lê todos.
    for value in peer.get("allowedips", []):
        info.allowed_ips.extend(_split_list(value))
    if not info.allowed_ips:
        info.errors.append(tr("AllowedIPs ausente na seção [Peer]."))
    for network in info.allowed_ips:
        try:
            ipaddress.ip_network(network, strict=False)
        except ValueError:
            info.errors.append(tr("AllowedIPs inválido: {network}", network=network))

    if info.allowed_ips and "0.0.0.0/0" not in info.allowed_ips:
        info.warnings.append(
            tr("AllowedIPs não contém 0.0.0.0/0; nem todo o tráfego IPv4 do túnel usará a VPN.")
        )
    if "::/0" in info.allowed_ips and not any(":" in address for address in info.addresses):
        info.warnings.append(
            tr("AllowedIPs contém ::/0, mas Address não tem IPv6; o IPv6 provavelmente não funcionará.")
        )

    keepalive_values = peer.get("persistentkeepalive", [])
    info.persistent_keepalive = keepalive_values[0] if keepalive_values else ""
    if info.persistent_keepalive:
        try:
            keepalive = int(info.persistent_keepalive)
            if not 0 <= keepalive <= 3600:
                info.errors.append(
                    tr(
                        "PersistentKeepalive fora da faixa esperada: {value}",
                        value=info.persistent_keepalive,
                    )
                )
        except ValueError:
            info.errors.append(
                tr(
                    "PersistentKeepalive inválido: {value}",
                    value=info.persistent_keepalive,
                )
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
            tr("Arquivo: {name}", name=profile.name),
            tr("Caminho: {path}", path=profile.path),
            tr("Endpoint: {value}", value=profile.endpoint or '-'),
            tr("Address: {value}", value=', '.join(profile.addresses) or '-'),
            tr("DNS: {value}", value=', '.join(profile.dns) or '-'),
            tr("AllowedIPs: {value}", value=', '.join(profile.allowed_ips) or '-'),
            tr("MTU: {value}", value=profile.mtu or tr('1420 (padrão do helper)')),
            tr("PersistentKeepalive: {value}", value=profile.persistent_keepalive or '-'),
            tr("Peers: {count}", count=profile.peer_count),
            tr("PrivateKey presente: {value}", value=tr('sim') if profile.has_private_key else tr('não')),
            tr("PresharedKey presente: {value}", value=tr('sim') if profile.has_preshared_key else tr('não')),
            tr("Fingerprint da PublicKey: {value}", value=profile.public_key_fingerprint or '-'),
            tr("Modificado: {value}", value=profile.modified or '-'),
            tr("Válido: {value}", value=tr('sim') if profile.valid else tr('não')),
        ]
        if profile.errors:
            lines.append(tr("Erros:"))
            lines.extend(f"  - {error}" for error in profile.errors)
        if profile.warnings:
            lines.append(tr("Avisos:"))
            lines.extend(f"  - {warning}" for warning in profile.warnings)
        blocks.append("\n".join(lines))
    output.write_text("\n\n".join(blocks) + "\n", encoding="utf-8")


if QT_AVAILABLE:

    class MainWindow(QMainWindow):
        def __init__(self) -> None:
            super().__init__()
            self.setWindowTitle("Easy Tunnel")
            self.resize(1180, 980)
            self.setAcceptDrops(True)

            self.settings = QSettings("DiscordVPN", "Gerenciador")
            self.profiles: list[ProfileInfo] = []
            self.programs: list[TunnelProgram] = []
            self.install_process: QProcess | None = None
            self.vault_process: QProcess | None = None
            self.ip_processes: list[QProcess] = []
            self.active_profile: dict[str, str] | None = None

            self.table = QTableWidget(0, 9)
            self.table.setHorizontalHeaderLabels(
                [
                    tr("Ativo"),
                    tr("Arquivo"),
                    "Endpoint",
                    "Address",
                    "DNS",
                    "AllowedIPs",
                    "MTU",
                    "Keepalive",
                    tr("Válido"),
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
                tr(
                    "Adicione arquivos .conf para ver as informações de cada perfil.\n\n"
                    "Você também pode arrastar arquivos .conf para esta janela."
                )
            )

            self.status_label = QLabel()
            self.status_label.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
            )

            add_files_button = QPushButton(tr("Adicionar .conf…"))
            add_files_button.clicked.connect(self.add_files)
            add_folder_button = QPushButton(tr("Adicionar pasta…"))
            add_folder_button.clicked.connect(self.add_folder)
            remove_button = QPushButton(tr("Remover selecionado"))
            remove_button.clicked.connect(self.remove_selected)
            export_button = QPushButton(tr("Exportar informações…"))
            export_button.clicked.connect(self.export_selected_or_all)
            self.install_button = QPushButton(tr("Ativar perfil selecionado"))
            self.install_button.clicked.connect(self.install_selected)
            refresh_button = QPushButton(tr("Atualizar status"))
            refresh_button.clicked.connect(self._refresh_status_and_vault)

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
            add_program_button = QPushButton(tr("Adicionar programa…"))
            add_program_button.clicked.connect(self.add_program)
            remove_program_button = QPushButton(tr("Remover programa"))
            remove_program_button.clicked.connect(self.remove_program)
            shortcut_button = QPushButton(tr("Criar atalho (VPN)"))
            shortcut_button.clicked.connect(self.create_program_shortcut)
            open_program_button = QPushButton(tr("Abrir agora"))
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
                    tr(
                        "Programas que rodam dentro do mesmo túnel da VPN "
                        "(Discord, qBittorrent, o que você quiser). Escolha o "
                        "executável em /usr/bin ou um atalho .desktop."
                    )
                )
            )
            program_layout.addWidget(self.program_list)
            program_layout.addLayout(program_buttons)
            program_group = QGroupBox(tr("Programas no túnel"))
            program_group.setLayout(program_layout)

            # --- DNS dentro do túnel ------------------------------------
            self.dns_profile_radio = QRadioButton(tr("DNS do perfil .conf (padrão)"))
            self.dns_public_radio = QRadioButton(tr("DNS público confiável:"))
            self.dns_manual_radio = QRadioButton(tr("DNS manual:"))
            self.dns_public_combo = QComboBox()
            self.dns_public_combo.addItems(list(PUBLIC_DNS.keys()))
            self.dns_manual_edit = QLineEdit()
            self.dns_manual_edit.setPlaceholderText(
                tr("Ex.: 1.1.1.1, 9.9.9.9 (um ou mais IPs, separados por vírgula)")
            )
            dns_warning = QLabel(
                tr(
                    "Antes de ativar, confira se o servidor DNS informado está "
                    "respondendo. Se ele não responder, os programas dentro do "
                    "túnel não conseguirão abrir sites nem serviços."
                )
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
                    tr(
                        "Qual DNS os programas do túnel usam. Vale na próxima "
                        "instalação de perfil."
                    )
                )
            )
            dns_layout.addWidget(self.dns_profile_radio)
            dns_layout.addLayout(dns_public_row)
            dns_layout.addLayout(dns_manual_row)
            dns_layout.addWidget(dns_warning)
            # --- IPv6 dentro do túnel (padrão desligado) ----------------
            self.ipv6_checkbox = QCheckBox(tr("Ativar IPv6 no túnel"))
            ipv6_note = tr(
                "Só faz efeito se o perfil tiver endereço IPv6. Desligado "
                "(padrão), o túnel fica só IPv4. Vale na próxima ativação "
                "de perfil."
            )
            self.ipv6_checkbox.setToolTip(ipv6_note)
            ipv6_note_label = QLabel(ipv6_note)
            ipv6_note_label.setWordWrap(True)
            dns_layout.addWidget(self.ipv6_checkbox)
            dns_layout.addWidget(ipv6_note_label)
            dns_group = QGroupBox(tr("DNS dentro do túnel"))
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
            self._restore_ipv6_choice()
            self.ipv6_checkbox.toggled.connect(self._ipv6_toggled)

            # --- IP com VPN x IP sem VPN --------------------------------
            self.ip_outside_label = QLabel(tr("Seu IP sem VPN: —"))
            self.ip_tunnel_label = QLabel(tr("IP de saída do túnel: —"))
            for label in (self.ip_outside_label, self.ip_tunnel_label):
                label.setTextInteractionFlags(
                    Qt.TextInteractionFlag.TextSelectableByMouse
                )
            self.ip_button = QPushButton(tr("Atualizar IPs"))
            self.ip_button.clicked.connect(self.refresh_ips)
            ip_row = QHBoxLayout()
            ip_row.addWidget(self.ip_outside_label, 1)
            ip_row.addWidget(self.ip_tunnel_label, 1)
            ip_row.addWidget(self.ip_button)
            ip_layout = QVBoxLayout()
            ip_layout.addLayout(ip_row)
            ip_layout.addWidget(
                QLabel(
                    tr(
                        "O IP de saída só aparece depois que o perfil está "
                        "instalado e o túnel de pé — importar o .conf sozinho "
                        "não conecta."
                    )
                )
            )
            ip_group = QGroupBox(tr("IP com VPN x IP sem VPN"))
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

            add_action = QAction(tr("Adicionar arquivos .conf…"), self)
            add_action.setShortcut("Ctrl+O")
            add_action.triggered.connect(self.add_files)
            self.addAction(add_action)

            self._restore_profiles()
            self._restore_programs()
            self._refresh_active_profile()
            self.refresh_status()

        def _save_profile_paths(self) -> None:
            # Só perfis legados (fora do cofre) guardam caminho; os do
            # cofre vivem no cache de metadados, sem caminho de origem.
            self.settings.setValue(
                "profile_paths",
                [profile.path for profile in self.profiles if not profile.in_vault],
            )
            self.settings.sync()

        def _save_vault_cache(self) -> None:
            self.settings.setValue("vault_profiles_json", vault_cache_json(self.profiles))
            self.settings.sync()

        def _restore_profiles(self) -> None:
            # Cache de metadados do cofre: abre sem pedir senha. A lista
            # de verdade vem de list-profiles ao importar/atualizar.
            cached = parse_vault_list_output(
                str(self.settings.value("vault_profiles_json", "") or "")
            )
            self.profiles = cached
            saved = self.settings.value("profile_paths", [])
            if isinstance(saved, str):
                saved = [saved]
            legacy_paths = [
                str(path) for path in (saved or []) if Path(str(path)).is_file()
            ]
            # Migração: caminhos antigos que ainda não estão no cofre.
            vault_names = {profile.name for profile in cached}
            pending = [
                path for path in legacy_paths if Path(path).name not in vault_names
            ]
            if pending and Path(HELPER).exists():
                dialog = QMessageBox(self)
                dialog.setWindowTitle(tr("Guardar perfis no cofre?"))
                dialog.setText(
                    tr(
                        "Encontrei {count} perfil(is) .conf guardado(s) pelo "
                        "caminho antigo. Quer importar para o cofre protegido "
                        "(/etc/wireguard/profiles, só root)? Depois disso você "
                        "pode apagar os arquivos originais com segurança.",
                        count=len(pending),
                    )
                )
                import_button = dialog.addButton(
                    tr("Importar para o cofre"), QMessageBox.ButtonRole.AcceptRole
                )
                dialog.addButton(tr("Agora não"), QMessageBox.ButtonRole.RejectRole)
                dialog.setDefaultButton(import_button)
                dialog.exec()
                if dialog.clickedButton() is import_button:
                    self._refresh_table()
                    self.add_paths(pending, migration=True)
                    return
            if legacy_paths:
                # Sem migrar (ou sem helper): comportamento antigo.
                known = {str(Path(profile.path).resolve()) for profile in self.profiles if profile.path}
                for path in legacy_paths:
                    resolved = str(Path(path).expanduser().resolve())
                    if resolved not in known:
                        self.profiles.append(parse_profile(resolved))
            self._refresh_table()
            if self.profiles:
                self.table.selectRow(0)
            self._update_activate_button()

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
                tr("Selecionar configurações WireGuard"),
                self._last_folder(),
                tr("Configurações WireGuard (*.conf);;Todos os arquivos (*)"),
            )
            if filenames:
                self._remember_folder(filenames[0])
                self.add_paths(filenames)

        def add_folder(self) -> None:
            folder = QFileDialog.getExistingDirectory(
                self, tr("Selecionar pasta com arquivos .conf"), self._last_folder()
            )
            if not folder:
                return
            self._remember_folder(folder)
            paths = sorted(Path(folder).glob("*.conf"))
            if not paths:
                QMessageBox.information(
                    self,
                    tr("Nenhum perfil encontrado"),
                    tr("Não encontrei arquivos .conf diretamente nessa pasta."),
                )
                return
            self.add_paths([str(path) for path in paths])

        def add_paths(self, paths: list[str], migration: bool = False) -> None:
            """Importa .conf para o cofre via helper (pkexec).

            A GUI não lê o conteúdo: só entrega os caminhos escolhidos.
            Depois de importar, o arquivo original pode ser apagado.
            """
            if self.vault_process is not None:
                self.status_label.setText(tr("Aguarde a operação do cofre terminar."))
                return
            files = [
                str(Path(path).expanduser())
                for path in paths
                if Path(path).expanduser().is_file()
                and not Path(path).expanduser().is_symlink()
            ]
            if not files:
                self.status_label.setText(tr("Nenhum arquivo .conf válido para importar."))
                return
            if not Path(HELPER).exists():
                # Sem helper instalado, mantém o comportamento antigo de
                # apenas carregar os metadados na GUI.
                known = {str(Path(profile.path).resolve()) for profile in self.profiles if profile.path}
                for path in files:
                    resolved = str(Path(path).resolve())
                    if resolved not in known:
                        self.profiles.append(parse_profile(resolved))
                        known.add(resolved)
                self._refresh_table()
                self._save_profile_paths()
                if self.profiles:
                    self.table.selectRow(len(self.profiles) - 1)
                self._update_activate_button()
                return
            self.status_label.setText(tr("Importando perfil(is) para o cofre…"))
            self._start_vault_process(
                ["pkexec", HELPER, "import-profiles", *files],
                on_success=lambda output: self._import_finished(output, migration),
                failure_title=tr("Falha ao importar"),
            )

        def _import_finished(self, output: str, migration: bool) -> None:
            def after_list() -> None:
                if migration:
                    # Caminhos antigos não são mais necessários.
                    self.settings.setValue("profile_paths", [])
                    self.settings.sync()
                QMessageBox.information(
                    self,
                    tr("Perfis guardados no cofre"),
                    tr(
                        "Os perfis foram guardados no cofre protegido "
                        "(/etc/wireguard/profiles, só root). Você já pode apagar "
                        "o(s) arquivo(s) .conf original(is) com segurança — a "
                        "chave não precisa mais ficar em pasta nenhuma."
                    ),
                )

            self.refresh_vault_list(after=after_list)

        def _start_vault_process(self, arguments, on_success, failure_title: str) -> None:
            process = QProcess(self)
            self.vault_process = process
            process.setProgram(arguments[0])
            process.setArguments(arguments[1:])

            def finished(exit_code: int, _status) -> None:
                output = bytes(process.readAllStandardOutput()).decode(
                    "utf-8", errors="replace"
                ).strip()
                error_output = bytes(process.readAllStandardError()).decode(
                    "utf-8", errors="replace"
                ).strip()
                self.vault_process = None
                if exit_code == 0:
                    on_success(output)
                else:
                    QMessageBox.critical(
                        self,
                        failure_title,
                        "\n".join(part for part in (output, error_output) if part)
                        or tr("O helper terminou com código {code}.", code=exit_code),
                    )
                    self.refresh_status()

            def errored(_error) -> None:
                self.vault_process = None
                self.status_label.setText(tr("Não foi possível iniciar o pkexec."))

            process.finished.connect(finished)
            process.errorOccurred.connect(errored)
            process.start()

        def refresh_vault_list(self, after=None) -> None:
            """Atualiza a lista a partir do cofre (pkexec list-profiles)."""
            if self.vault_process is not None:
                return
            if not Path(HELPER).exists():
                if after is not None:
                    after()
                return
            self.status_label.setText(tr("Atualizando a lista do cofre…"))

            def on_success(output: str) -> None:
                vault_profiles = parse_vault_list_output(output)
                legacy = [profile for profile in self.profiles if not profile.in_vault]
                # Legado com mesmo nome do cofre já migrou: sai da lista.
                vault_names = {profile.name for profile in vault_profiles}
                legacy = [p for p in legacy if p.name not in vault_names]
                self.profiles = vault_profiles + legacy
                self._save_vault_cache()
                self._save_profile_paths()
                self._refresh_active_profile()
                self.refresh_status()
                if self.profiles:
                    self.table.selectRow(0)
                if after is not None:
                    after()

            self._start_vault_process(
                ["pkexec", HELPER, "list-profiles"],
                on_success=on_success,
                failure_title=tr("Falha ao listar o cofre"),
            )

        def _refresh_status_and_vault(self) -> None:
            self.refresh_status()
            self.refresh_vault_list()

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
                    tr("Sim") if profile.valid else tr("Não"),
                ]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(value)
                    if column == 0:
                        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                        if value:
                            item.setToolTip(tr("Este é o perfil ativo do túnel."))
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
                tr("Arquivo: {name}", name=profile.name),
                tr("Caminho: {path}", path=profile.path),
                tr("Guardado no cofre: {value}", value=tr("sim") if profile.in_vault else tr("não")),
                tr("Endpoint: {value}", value=profile.endpoint or '-'),
                tr("Address: {value}", value=', '.join(profile.addresses) or '-'),
                tr("DNS: {value}", value=', '.join(profile.dns) or '-'),
                tr("AllowedIPs: {value}", value=', '.join(profile.allowed_ips) or '-'),
                tr("MTU: {value}", value=profile.mtu or tr('1420 (padrão do helper)')),
                tr("PersistentKeepalive: {value}", value=profile.persistent_keepalive or '-'),
                tr("Peers: {count}", count=profile.peer_count),
                tr("PrivateKey presente: {value}", value=tr('sim') if profile.has_private_key else tr('não')),
                tr("PresharedKey presente: {value}", value=tr('sim') if profile.has_preshared_key else tr('não')),
                tr("Fingerprint da PublicKey: {value}", value=profile.public_key_fingerprint or '-'),
                tr("Modificado: {value}", value=profile.modified or '-'),
                tr("Válido: {value}", value=tr('sim') if profile.valid else tr('não')),
                tr(
                    "Ativo no túnel: {value}",
                    value=tr("sim ✓")
                    if is_active_profile(profile, self.active_profile)
                    else tr("não"),
                ),
            ]
            if profile.errors:
                lines.extend(["", tr("Erros:")])
                lines.extend(f"- {error}" for error in profile.errors)
            if profile.warnings:
                lines.extend(["", tr("Avisos:")])
                lines.extend(f"- {warning}" for warning in profile.warnings)
            self.details.setPlainText("\n".join(lines))

        def remove_selected(self) -> None:
            index = self._selected_index()
            profile = self._selected_profile()
            if index is None or profile is None:
                return
            if not profile.in_vault:
                del self.profiles[index]
                self._refresh_table()
                self._save_profile_paths()
                if self.profiles:
                    self.table.selectRow(min(index, len(self.profiles) - 1))
                else:
                    self.details.clear()
                self._update_activate_button()
                return
            if is_active_profile(profile, self.active_profile):
                QMessageBox.warning(
                    self,
                    tr("Remover do cofre"),
                    tr(
                        "'{name}' é o perfil ativo do túnel. Ative outro perfil "
                        "antes de removê-lo do cofre.",
                        name=profile.name,
                    ),
                )
                return
            answer = QMessageBox.question(
                self,
                tr("Remover do cofre"),
                tr(
                    "Remover '{name}' do cofre? O perfil guardado será apagado "
                    "de /etc/wireguard/profiles.",
                    name=profile.name,
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            if self.vault_process is not None:
                self.status_label.setText(tr("Aguarde a operação do cofre terminar."))
                return
            self.status_label.setText(tr("Removendo perfil do cofre…"))
            self._start_vault_process(
                ["pkexec", HELPER, "delete-profile", profile.name],
                on_success=lambda _output: self.refresh_vault_list(),
                failure_title=tr("Falha ao remover"),
            )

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
                tr("Escolher programa para o túnel"),
                "/usr/bin",
                tr("Todos os arquivos (*);;Atalhos (*.desktop)"),
            )
            if not filename:
                return
            program = program_from_path(filename)
            if program is None:
                QMessageBox.warning(
                    self,
                    tr("Programa não reconhecido"),
                    tr(
                        "Não consegui identificar um executável nesse arquivo.\n\n"
                        "Escolha um programa executável (ex.: /usr/bin/qbittorrent) "
                        "ou um atalho .desktop de /usr/share/applications."
                    ),
                )
                return
            if any(existing.path == program.path for existing in self.programs):
                QMessageBox.information(
                    self,
                    tr("Programa já está na lista"),
                    tr("{name} ({path}) já está nos programas do túnel.", name=program.name, path=program.path),
                )
                return
            self.programs.append(program)
            self._save_programs()
            self._refresh_program_list()
            self.program_list.setCurrentRow(len(self.programs) - 1)
            self.status_label.setText(
                tr(
                    "{name} adicionado ao túnel. "
                    "Crie o atalho (VPN) para abrir pelo menu.",
                    name=program.name,
                )
            )

        def remove_program(self) -> None:
            program = self._selected_program()
            if program is None:
                return
            self.programs.remove(program)
            self._save_programs()
            self._refresh_program_list()
            self.status_label.setText(tr("{name} removido da lista do túnel.", name=program.name))

        def create_program_shortcut(self) -> None:
            program = self._selected_program()
            if program is None:
                QMessageBox.information(
                    self,
                    tr("Selecione um programa"),
                    tr("Adicione e selecione um programa na lista do túnel."),
                )
                return
            try:
                destination = write_program_shortcut(program)
            except OSError as exc:
                QMessageBox.critical(
                    self, tr("Erro ao criar atalho"), tr("Não consegui gravar o atalho:\n{error}", error=exc)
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
                tr("Atalho criado"),
                tr(
                    "Atalho '{name} (VPN)' criado em:\n{destination}\n\n"
                    "Ele já deve aparecer no menu de aplicativos.",
                    name=program.name,
                    destination=destination,
                ),
            )

        def open_program_now(self) -> None:
            program = self._selected_program()
            if program is None:
                QMessageBox.information(
                    self,
                    tr("Selecione um programa"),
                    tr("Adicione e selecione um programa na lista do túnel."),
                )
                return
            if not Path(VPN_LAUNCHER).exists():
                QMessageBox.critical(
                    self,
                    tr("Launcher não instalado"),
                    tr("Não encontrei {path}. Execute primeiro o instalador.", path=VPN_LAUNCHER),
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
                    tr("Erro ao abrir programa"),
                    tr("Não consegui iniciar o launcher:\n{error}", error=exc),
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

        def _restore_ipv6_choice(self) -> None:
            # Padrão desligado: comportamento seguro atual (só IPv4).
            saved = self.settings.value("ipv6_enabled", False)
            enabled = saved is True or str(saved).strip().lower() in {
                "true",
                "1",
                "on",
                "yes",
            }
            self.ipv6_checkbox.setChecked(enabled)

        def _ipv6_toggled(self, checked: bool) -> None:
            self.settings.setValue("ipv6_enabled", bool(checked))
            self.settings.sync()
            if self.active_profile:
                self.status_label.setText(
                    tr(
                        "IPv6 {state}: vale na próxima ativação de perfil.",
                        state=tr("ligado") if checked else tr("desligado"),
                    )
                )

        # --- IP com VPN x IP sem VPN ------------------------------------
        def refresh_ips(self) -> None:
            if self.ip_processes:
                return
            self.ip_button.setEnabled(False)
            self.ip_outside_label.setText(tr("Seu IP sem VPN: consultando…"))
            self.ip_tunnel_label.setText(tr("IP de saída do túnel: consultando…"))
            # Fora do túnel: consulta direta, sem senha.
            self._start_ip_process(
                ["curl", "-fsS", "--max-time", "8", IP_ECHO_URL],
                self.ip_outside_label,
                tr("Seu IP sem VPN"),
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
                    tr("IP de saída do túnel"),
                )
            else:
                self.ip_tunnel_label.setText(tr("IP de saída do túnel: túnel desligado"))
                self._ip_process_done()

        def _start_ip_process(
            self, program_and_args: list[str], label: QLabel, title: str
        ) -> None:
            title = tr(title)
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
                    label.setText(tr("{title}: túnel desligado", title=title))
                else:
                    label.setText(tr("{title}: não consegui consultar", title=title))
                if process in self.ip_processes:
                    self.ip_processes.remove(process)
                self._ip_process_done()

            def errored(_error: QProcess.ProcessError) -> None:
                label.setText(tr("{title}: não consegui consultar", title=title))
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
                    self, tr("Nada para exportar"), tr("Adicione pelo menos um arquivo .conf.")
                )
                return

            selected = self._selected_profile()
            if selected is not None and len(self.profiles) > 1:
                dialog = QMessageBox(self)
                dialog.setWindowTitle(tr("Exportar informações"))
                dialog.setText(
                    tr("Exportar somente o perfil selecionado ou todos os perfis carregados?")
                )
                selected_button = dialog.addButton(
                    tr("Somente selecionado"), QMessageBox.ButtonRole.AcceptRole
                )
                all_button = dialog.addButton(
                    tr("Todos os perfis"), QMessageBox.ButtonRole.ActionRole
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
                f"{Path(profiles[0].name).stem}{tr('-informacoes.json')}"
                if len(profiles) == 1
                else tr("perfis-wireguard-informacoes.json")
            )
            destination, _ = QFileDialog.getSaveFileName(
                self,
                tr("Exportar informações dos perfis"),
                str(Path(self._last_folder()) / default_name),
                tr("JSON (*.json);;CSV (*.csv);;Texto (*.txt)"),
            )
            if not destination:
                return
            try:
                export_metadata(profiles, destination)
            except OSError as exc:
                QMessageBox.critical(
                    self, tr("Erro ao exportar"), tr("Não consegui gravar o arquivo:\n{error}", error=exc)
                )
                return
            self._remember_folder(destination)
            QMessageBox.information(
                self,
                tr("Exportação concluída"),
                tr(
                    "Informações exportadas sem PrivateKey nem PresharedKey:\n"
                    "{destination}",
                    destination=destination,
                ),
            )

        def install_selected(self) -> None:
            profile = self._selected_profile()
            if profile is None:
                QMessageBox.information(
                    self, tr("Selecione um perfil"), tr("Selecione um arquivo .conf na tabela.")
                )
                return
            if not profile.valid:
                QMessageBox.warning(
                    self,
                    tr("Perfil inválido"),
                    tr("Corrija os erros mostrados nos detalhes antes de instalar este perfil."),
                )
                return
            if not Path(HELPER).exists():
                QMessageBox.critical(
                    self,
                    tr("Helper não instalado"),
                    tr("Não encontrei {path}. Execute primeiro o instalador.", path=HELPER),
                )
                return

            try:
                if profile.in_vault:
                    arguments = build_activate_arguments(
                        profile.name,
                        mode=self._dns_mode(),
                        public_name=self.dns_public_combo.currentText(),
                        manual_text=self.dns_manual_edit.text(),
                        ipv6=self.ipv6_checkbox.isChecked(),
                    )
                else:
                    arguments = build_install_arguments(
                        profile.path,
                        mode=self._dns_mode(),
                        public_name=self.dns_public_combo.currentText(),
                        manual_text=self.dns_manual_edit.text(),
                        ipv6=self.ipv6_checkbox.isChecked(),
                    )
            except ValueError as exc:
                QMessageBox.warning(self, tr("DNS inválido"), str(exc))
                return
            servers, _error = dns_servers_for_choice(
                self._dns_mode(),
                self.dns_public_combo.currentText(),
                self.dns_manual_edit.text(),
            )
            dns_summary = (
                ", ".join(servers) if servers else tr("o DNS do próprio perfil")
            )

            answer = QMessageBox.question(
                self,
                tr("Ativar perfil"),
                tr(
                    "Ativar '{name}' como perfil do túnel?\n\n"
                    "A conexão do túnel vai cair e voltar com o servidor novo, "
                    "e os programas abertos dentro dele (Discord, qBittorrent…) "
                    "vão perder a conexão — fecha eles antes, tá?\n\n"
                    "O arquivo será copiado para /etc/wireguard/wg-discord.conf "
                    "com permissão 600, o serviço do túnel será reiniciado, o "
                    "DNS dentro do túnel será: {dns} e o IPv6 ficará {ipv6}.",
                    name=profile.name,
                    dns=dns_summary,
                    ipv6=tr("ligado")
                    if self.ipv6_checkbox.isChecked()
                    else tr("desligado"),
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return

            self._save_dns_choice()
            self.install_button.setEnabled(False)
            self.status_label.setText(tr("Aguardando autorização e ativando perfil…"))
            process = QProcess(self)
            self.install_process = process
            process.setProgram("pkexec")
            process.setArguments(arguments)  # helper + subcomando + ...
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
                    tr("Perfil ativo"),
                    output or tr("Perfil ativado e serviço reiniciado."),
                )
                self.refresh_ips()
            else:
                QMessageBox.critical(
                    self,
                    tr("Falha ao ativar"),
                    output or tr("O helper terminou com código {code}.", code=exit_code),
                )

        def _install_error(self, _error: QProcess.ProcessError) -> None:
            self.status_label.setText(tr("Não foi possível iniciar o pkexec."))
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
                state = result.stdout.strip() or tr("desconhecido")
            except (OSError, subprocess.SubprocessError):
                state = tr("indisponível")
            self.active_profile = read_active_record()
            active_name = (self.active_profile or {}).get("name", "")
            active_text = tr(" · Perfil ativo: {name}", name=active_name) if active_name else ""
            self.status_label.setText(
                tr(
                    "Serviço {service}: {state} · "
                    "Perfis carregados na GUI: {count}{active}",
                    service=SERVICE,
                    state=state,
                    count=len(self.profiles),
                    active=active_text,
                )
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
            tr("PyQt6 não está instalado. No CachyOS/Arch, instale o pacote python-pyqt6."),
            file=sys.stderr,
        )
        return 1

    app = QApplication(argv)
    app.setApplicationName("Easy Tunnel")
    app.setOrganizationName("DiscordVPN")
    # Liga a janela ao atalho easy-tunnel.desktop: sem isso o Wayland
    # mostra o ícone genérico na barra de tarefas com o programa aberto.
    app.setDesktopFileName("easy-tunnel")
    icon = QIcon.fromTheme("easy-tunnel")
    if icon.isNull():
        icon = QIcon("/usr/share/icons/hicolor/scalable/apps/easy-tunnel.svg")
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
