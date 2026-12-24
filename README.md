# Easy Tunnel

**VPN WireGuard só nos programas que você escolher — o resto do computador
continua na conexão normal.**

[English version](README.en.md)

> **Aviso:** este é um projeto de **uso pessoal**, publicado como está, sem
> promessa de suporte, atualizações ou compatibilidade com a sua distribuição.
> Use por sua conta e risco.

## O que ele faz

Você importa um arquivo de configuração WireGuard (`.conf`, por exemplo o
exportado pela NordVPN), escolhe quais programas devem usar a VPN e cria
atalhos para eles. Ao abrir um programa pelo atalho, ele nasce dentro de um
túnel isolado: enxerga apenas a VPN, com o IP de saída dela. Todo o resto do
sistema — navegador, jogos, atualizações — continua na sua conexão normal.

Recursos:

- Importar um ou vários `.conf` (arquivos ou pasta inteira), com detalhes de
  cada perfil: endpoint, endereço, DNS, rotas, MTU, keepalive e validade
- Indicador visual do perfil ativo e troca de servidor com um clique
- Escolha de DNS do túnel: o do perfil, um público conhecido
  (Cloudflare, Quad9, Google) ou manual
- IP público sem VPN e IP de saída do túnel lado a lado
- Lista de programas no túnel, com criação de atalhos
  `Programa (VPN)` no menu de aplicativos, com o ícone do programa
- Exportação das informações dos perfis em JSON, CSV ou TXT
  (**sem chaves**: `PrivateKey` e `PresharedKey` nunca são exibidas nem
  exportadas)

## Para quem está chegando no Linux agora

Sem mistério, é assim:

1. Você adiciona um programa na lista (por exemplo, o Discord) e clica em
   **Criar atalho (VPN)**.
2. Aparece um atalho novo no menu de aplicativos, com o nome
   **Discord (VPN)** — o mesmo ícone, só com o "(VPN)" do lado.
   O atalho normal do Discord continua existindo e abre sem VPN, como sempre.
3. Ao abrir pelo atalho novo, o sistema pede sua **senha**. Isso é normal e
   esperado: criar a "salinha" de rede separada e colocar o programa dentro
   dela é uma operação que o Linux só permite com permissão de administrador.
   A senha serve só para abrir essa porta — o programa em si roda como o seu
   usuário normal, sem poder de administrador, e nada é instalado nem
   alterado no sistema nesse momento.
4. Pronto: aquela janela do Discord está usando a VPN. Todo o resto do
   computador, não.

Se você fechar o programa e abrir de novo pelo atalho, a senha é pedida de
novo. É o comportamento esperado, não é erro.

## VPNs compatíveis e os arquivos `.conf`

Funciona com qualquer VPN que forneça configuração WireGuard — por exemplo
NordVPN, Mullvad, Proton VPN, IVPN, AirVPN ou um servidor WireGuard próprio.
Você precisa dos arquivos `.conf` do seu provedor: eles são gerados/baixados
na área da sua conta no site do provedor (geralmente em uma página de
configurações manuais ou de WireGuard). Baixe um arquivo por servidor que
quiser usar e importe todos de uma vez na GUI.

## Como funciona (o método)

Nada de truque: o Easy Tunnel combina **WireGuard** — o protocolo de VPN
moderno que roda dentro do próprio kernel Linux, rápido e enxuto — com
**network namespaces**, um recurso nativo do kernel, a mesma tecnologia
usada em servidores para isolar programas uns dos outros. Qualquer provedor
que exporte configuração WireGuard funciona: NordVPN, Mullvad, Proton VPN,
seu próprio servidor, etc.

1. Um serviço systemd cria um namespace de rede separado (uma "salinha" de
   rede) e coloca dentro dela uma única interface: o WireGuard conectado ao
   servidor da VPN.
2. A rota padrão e o DNS desse namespace apontam só para o túnel.
3. Quando você abre um programa pelo atalho, ele é lançado **dentro** desse
   namespace, como o seu usuário normal. Para ele, a VPN é a única internet
   que existe.
4. Se o túnel cair, o programa fica **sem internet** — nunca vaza para o seu
   IP real. O kill switch é estrutural: não há outra saída para vazar.

Detalhes de implementação:

- A interface WireGuard é criada no namespace principal (para o socket UDP
  alcançar o endpoint) e depois movida para o namespace isolado.
- O perfil ativo fica em `/etc/wireguard/wg-discord.conf`, permissão `600`,
  dono root. A GUI nunca mostra as chaves.
- Perfis só-IPv4 têm o IPv6 desligado dentro do namespace, para nenhum
  programa tentar um caminho que não existe.
- Root é usado apenas para abrir o namespace (via `pkexec`); o programa em
  si roda sempre como o seu usuário.
- Um túnel por vez: trocar o perfil reinicia a conexão do namespace, e os
  programas abertos dentro dele perdem a conexão (feche-os antes).

Limitações conhecidas:

- Sem failover automático entre servidores: a troca é manual, com um clique.
- Provedores sem port forwarding (como a NordVPN) limitam o uso em
  clientes torrent: funciona, mas sem conexões de entrada.
- Senha pedida a cada abertura de programa (é o `pkexec` abrindo o
  namespace).

## Requisitos

- Linux com systemd (testado em CachyOS/Arch, KDE Plasma, Wayland)
- `wireguard-tools`, `iproute2`, `python-pyqt6`, `polkit`, `curl`
- Um arquivo `.conf` WireGuard do seu provedor de VPN

## Instalação

```bash
sudo bash instalar-easy-tunnel.sh
```

O instalador confere as dependências (e pergunta antes de instalar o que
faltar), instala o serviço, o helper, o launcher e o atalho
**Easy Tunnel** no menu de aplicativos.

Depois: abra o Easy Tunnel, importe seus `.conf`, ative um perfil, adicione
os programas e crie os atalhos.

## Idiomas

A interface segue o idioma do sistema: português brasileiro em sistemas
em português, inglês nos demais (force com `EASY_TUNNEL_LANG=pt` ou `en`).
As traduções vivem em
[`locales/`](locales/) — para adicionar um idioma, copie
`locales/pt-BR.json`, traduza os valores e abra um pull request. Veja
[`locales/README.md`](locales/README.md).

## Licença

MIT — veja [LICENSE](LICENSE).
