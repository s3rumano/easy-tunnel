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

- Importar um ou vários `.conf` (arquivos ou pasta inteira) para o
  **cofre de perfis** protegido, com detalhes de cada perfil: endpoint,
  endereço, DNS, rotas, MTU, keepalive e validade
- Indicador visual do perfil ativo e troca de servidor com um clique
- Escolha de DNS do túnel: o do perfil, um público conhecido
  (Cloudflare, Quad9, Google) ou manual
- Botão **Ativar IPv6 no túnel** (padrão desligado): desligado, o túnel
  fica só IPv4; ligado, o IPv6 só entra se o perfil tiver endereço IPv6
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

## Cofre de perfis: a chave não fica em pasta perdida

Ao importar um `.conf`, o Easy Tunnel copia o perfil para o cofre
`/etc/wireguard/profiles`: pasta com permissão `700` e arquivos com `600`,
tudo dono root. A interface gráfica roda como o seu usuário normal e
**nunca lê as chaves** dos perfis guardados — ela só recebe metadados sem
segredo (endpoint, endereço, DNS, rotas, validade) de um helper que roda
com autorização via `pkexec`. Importar, listar, ativar e remover perfis
do cofre pedem a senha; abrir o programa, não (a lista abre de um cache
local só com metadados).

Depois de importar, **você pode apagar o arquivo `.conf` original** com
segurança: a chave não precisa mais ficar numa pasta de downloads ou numa
partição qualquer, exposta para quem futricar. Se já existirem perfis do
jeito antigo (guardados pelo caminho do arquivo), a GUI oferece importar
para o cofre na primeira abertura após atualizar.

O limite honesto: quem tem root ou sudo na máquina continua podendo ler o
cofre — é assim que permissões do Linux funcionam. O cofre protege contra
outros usuários e programas rodando como o seu usuário, não contra o
administrador da própria máquina. Por isso também não há criptografia
caseira: se o programa lesse sozinho sem senha, a chave de descriptografar
teria que morar em algum lugar alcançável, e seria só ofuscação.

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
  dono root. Os perfis importados ficam no cofre `/etc/wireguard/profiles`
  (pasta `700`, arquivos `600`, root). A GUI nunca mostra nem lê as chaves;
  ativar/remover no cofre é sempre pelo nome do perfil, nunca por caminho
  arbitrário, e nomes com traversal ou links simbólicos são recusados.
- IPv6 no túnel é opt-in pelo botão **Ativar IPv6 no túnel** da GUI
  (padrão desligado, guardado em `/etc/wireguard/wg-discord.ipv6`, `600`
  root, para o serviço subir igual no boot). Desligado, o namespace fica
  só IPv4 mesmo se o perfil tiver IPv6: endereço, rotas e DNS IPv6 são
  ignorados. Ligado, o IPv6 só funciona se o perfil tiver endereço IPv6 —
  sem ele, nada de rota `::/0` fantasma nem vazamento. Mudar o botão vale
  na próxima ativação de perfil.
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
sudo bash install-easy-tunnel.sh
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
