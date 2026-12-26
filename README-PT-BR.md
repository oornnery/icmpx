# icmpx

[![lint](https://img.shields.io/github/actions/workflow/status/oornnery/icmpx/lint.yml?branch=main&label=lint)](https://github.com/oornnery/icmpx/actions/workflows/lint.yml)
[![test](https://img.shields.io/github/actions/workflow/status/oornnery/icmpx/test.yml?branch=main&label=test)](https://github.com/oornnery/icmpx/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/oornnery/icmpx)](https://github.com/oornnery/icmpx/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/icmpx)](https://pypi.org/project/icmpx/)
[![Python](https://img.shields.io/pypi/pyversions/icmpx)](https://pypi.org/project/icmpx/)
[![PyPI downloads](https://img.shields.io/pypi/dm/icmpx)](https://pypistats.org/packages/icmpx)
[![Total PyPI downloads](https://static.pepy.tech/badge/icmpx)](https://pepy.tech/project/icmpx)
[![GitHub downloads](https://img.shields.io/github/downloads/oornnery/icmpx/total)](https://github.com/oornnery/icmpx/releases)
[![license](https://img.shields.io/github/license/oornnery/icmpx)](https://github.com/oornnery/icmpx/blob/main/LICENSE)

Ping e traceroute ICMP para Python no Linux, Windows e macOS. Funções simples para scripts, um `Client`
para laços de medição, e uma linha de comando com interface de terminal e interface desktop.

[English](README.md) · [Arquitetura](docs/architecture-PT-BR.md)

![A interface desktop no tema escuro, depois de um ping](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/gui.png)

![A interface de terminal depois de um ping](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/tui.svg)

## Rodar sem instalar

Com o [uv](https://docs.astral.sh/uv/), todos os comandos rodam direto do PyPI:

```bash
uvx icmpx@latest                                        # interface de terminal
uvx icmpx@latest ping 1.1.1.1 -c 4
uvx icmpx@latest trace 1.1.1.1
uvx icmpx@latest mtr 1.1.1.1
uvx --python 3.14 --from 'icmpx[desktop]@latest' icmpx gui  # interface desktop
```

## Instalação

```bash
pip install icmpx
```

A interface desktop precisa de Python 3.14 ou mais novo e do extra `desktop`:

```bash
pip install 'icmpx[desktop]'
```

Requer Python 3.11 ou mais novo.

### Sem Python

No Windows, pelo winget:

```powershell
winget install oornnery.icmpx
```

No Arch Linux, com o makepkg (`icmpx` é a interface de terminal e a linha de comando; `icmpx-gui`, a interface desktop):

```bash
curl -fsSL --create-dirs -o ~/icmpx-bin/PKGBUILD https://raw.githubusercontent.com/oornnery/icmpx/dev/packaging/aur/PKGBUILD
```

```bash
makepkg -si -D ~/icmpx-bin
```

A [última release](https://github.com/oornnery/icmpx/releases/latest) tem versões de 64 bits com tudo dentro,
inclusive a interface desktop:

| Sistema | Arquivo     | Como usar                                                                                           |
| ------- | ----------- | --------------------------------------------------------------------------------------------------- |
| Windows | `.msi`      | instala a interface desktop, com atalho no menu Iniciar                                             |
| Windows | `.zip`      | pasta portátil: `icmpx-gui.exe` é a interface desktop e `icmpx.exe`, a linha de comando             |
| Linux   | `.AppImage` | `chmod +x` e execute: abre a interface desktop; com argumentos (`ping 1.1.1.1`), a linha de comando |
| Linux   | `.tar.gz`   | pasta portátil: `icmpx-gui` é a interface desktop e `icmpx`, a linha de comando                     |

## Início rápido

Três funções. Cada uma abre o próprio socket e o fecha ao retornar.

```python
import icmpx

for reply in icmpx.ping("1.1.1.1", count=3):
    print(reply)

for hop in icmpx.traceroute("1.1.1.1"):
    print(hop)

reply = icmpx.probe("1.1.1.1")
print(reply.rtt, reply.error)
```

Para várias chamadas, use `Client`. Ele mantém um socket aberto até o fim do bloco `with`:

```python
from icmpx import Client, Stats

with Client(timeout=2.0) as client:
    stats = Stats()
    for reply in client.ping("8.8.8.8", count=5, interval=0.5):
        stats = stats.add(reply)
    print(stats)
```

## Resultados

| Tipo    | Campos principais                                                             |
| ------- | ----------------------------------------------------------------------------- |
| `Reply` | `target`, `addr`, `rtt` (ms, `None` em timeout), `ttl`, `type`, `ok`, `error` |
| `Hop`   | `ttl`, `replies`, `addr`, `hostname` (com `resolve_dns=True`)                 |
| `Stats` | `sent`, `received`, `loss` (%), `min`, `avg`, `max`, `stdev`; `add(reply)`    |

`resolve(host)` devolve o endereço IPv4 de um host. `reverse_dns(addr)` devolve um nome ou `None`.

## Linha de comando

```bash
icmpx                          # interface de terminal (o padrão)
icmpx tui                      # interface de terminal
icmpx gui                      # interface desktop (precisa de icmpx[desktop])
icmpx ping HOST [-c 4] [-i 1.0] [-s 0] [-W 1.0]
icmpx trace HOST [-m 30] [-n] [-W 1.0]
icmpx mtr HOST [-c 10] [-i 1.0] [-m 30] [-n] [-s 0] [-W 1.0]
```

No terminal, `trace` e `mtr` preenchem uma tabela abaixo do prompt conforme as respostas chegam e a deixam ali: o que
estava na tela continua. Com a saída redirecionada, o `trace` imprime uma linha por salto e o `mtr`, a tabela final.
O `ping` imprime uma linha por resposta e, no terminal, mantém embaixo a tendência das últimas. `ctrl+c` encerra
antes.

`-c` número de pings ou de rodadas do MTR, `-i` segundos entre eles, `-s` bytes de carga útil, `-W` timeout em
segundos, `-m` número máximo de saltos, `-n` não resolve nomes por DNS reverso.

Um ping:

![icmpx ping: uma linha por resposta e a tendência embaixo](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/cli-ping.svg)

Um trace:

![A tabela do icmpx trace abaixo do prompt](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/cli-trace.svg)

O mesmo trace com a saída redirecionada:

```console
$ icmpx trace www.example.com | cat
 1  192.0.2.1 (gateway.example.net)  2.21 ms  1.29 ms  1.21 ms
 2  *  *  *  *
 3  198.51.100.5  2.96 ms  3.01 ms  3.29 ms
 4  198.51.100.17 (core1.example.net)  4.40 ms  *  4.62 ms
 5  203.0.113.10 (www.example.com)  4.06 ms  4.03 ms  4.13 ms
```

Um MTR enquanto roda:

![A tabela do icmpx mtr abaixo do prompt](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/cli-mtr.svg)

## Interface de terminal

Ping, Traceroute e MTR em abas que rodam lado a lado. Cada aba tem uma barra de requisição (ferramenta,
alvo, suas opções, Start), uma linha de status, um gráfico e uma tabela. O cabeçalho tem o botão da sidebar,
a paleta de comandos, quantas abas estão rodando e o seletor de tema. A sidebar tem New tab, os alvos fixados,
as execuções recentes, Theme, Look, Settings e Keys; num terminal de 120 colunas por 30 linhas ou mais, ela dobra para ícones.
Configurações, tema, aparência e histórico ficam guardados entre execuções.
Feita com [tuitela](https://pypi.org/project/tuitela/).

| Tecla                   | Ação                                                                   |
| ----------------------- | ---------------------------------------------------------------------- |
| `enter`                 | inicia, a partir do campo de alvo                                      |
| `ctrl+r`                | inicia ou para a aba aberta                                            |
| `esc`                   | para a ferramenta em execução; fecha um diálogo                        |
| `alt+p` `alt+t` `alt+m` | nova aba de Ping, Traceroute ou MTR                                    |
| `ctrl+o`                | troca a ferramenta de uma aba que ainda não rodou                      |
| `alt+w`                 | fecha a aba                                                            |
| `alt+1`..`9`            | vai para uma aba                                                       |
| `ctrl+pgdn` `ctrl+pgup` | próxima aba ou aba anterior                                            |
| `ctrl+b`                | abre ou dobra a sidebar; `enter` abre uma execução recente             |
| `alt+s`                 | fixa ou desafixa o alvo                                                |
| `alt+h`                 | limpa o histórico                                                      |
| `ctrl+s`                | salva um relatório da última execução (`.txt`, `.csv` e `.svg`)        |
| `ctrl+l`                | limpa os resultados                                                    |
| `f10`                   | barra de menus                                                         |
| `ctrl+p`                | paleta de comandos                                                     |
| `ctrl+t`                | seletor de tema                                                        |
| `f1`                    | teclas                                                                 |
| `f2`                    | configurações: os padrões de uma aba nova                              |
| `f3`                    | aparência: tema, bordas, abas, campos, tamanho dos ícones, espaçamento |
| `ctrl+q`, `ctrl+c`      | sai                                                                    |

## Interface desktop

Um workspace de abas para as três ferramentas; as abas podem ser arrastadas para painéis lado a lado. Cada
aba tem uma barra de requisição (ferramenta, alvo, opções, Start), uma linha de status, um gráfico de
latência e uma tabela. A sidebar lista os alvos salvos e as execuções recentes; um clique em uma execução mostra
os resultados dela de novo. Exporta em CSV, e o gráfico ou a janela inteira em PNG. Configurações, tema, cores
e histórico ficam guardados entre execuções. Feita com [ardor](https://pypi.org/project/pyardor/).

| Tecla         | Ação                          |
| ------------- | ----------------------------- |
| `Ctrl+K`      | paleta de comandos            |
| `n`           | nova aba                      |
| `s`           | inicia ou para a aba atual    |
| `1`..`9`      | vai para uma aba              |
| `w`, `Ctrl+W` | fecha a aba atual             |
| `Ctrl+B`      | recolhe a sidebar para ícones |
| `,`           | configurações                 |
| `Ctrl+Q`      | sai                           |

## Capturas de tela

O escuro é o visual padrão das duas interfaces.

| Desktop, tema claro                                                                                          | Desktop, configurações                                                                                              |
| ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------- |
| ![Interface desktop no tema claro](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/gui-light.png) | ![Diálogo de configurações do desktop](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/gui-settings.png) |

| Terminal, `catppuccin-latte` (claro)                                                                             | Terminal, `gruvbox`                                                                                                  |
| ---------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| ![Interface de terminal em tema claro](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/tui-light.svg) | ![Interface de terminal no tema gruvbox](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/tui-gruvbox.svg) |

A interface de terminal traz 13 temas (`ctrl+t`): tokyo-night, catppuccin-mocha, gruvbox, nord, light,
rose-pine, dracula, kanagawa, everforest, solarized-dark, solarized-light, catppuccin-latte e one-dark.

## Exemplos

Scripts prontos em [`examples/`](examples):

| Script                                    | O que mostra                                         |
| ----------------------------------------- | ---------------------------------------------------- |
| [`ping.py`](examples/ping.py)             | `Client.ping` e a impressão de cada `Reply`          |
| [`traceroute.py`](examples/traceroute.py) | `Client.traceroute` e a impressão de cada `Hop`      |
| [`monitor.py`](examples/monitor.py)       | vários hosts em laço, com `Stats` por host no Ctrl+C |

```bash
uv run python examples/monitor.py 1.1.1.1 8.8.8.8
```

## Permissões

O **Windows** usa a API ICMP do sistema: não precisa de administrador. O **macOS** usa o socket
ICMP sem privilégio: não precisa de root. O **Linux** não precisa de root na maioria dos sistemas.
Ele tenta, nesta ordem:

1. **Ping socket sem privilégio.** Permitido quando o seu grupo está em `net.ipv4.ping_group_range`:

   ```bash
   sysctl net.ipv4.ping_group_range            # verificar
   sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
   ```

   Coloque a linha em `/etc/sysctl.d/` para manter a configuração após reiniciar.

2. **Raw socket.** Usado quando a primeira opção está fechada. Precisa de root ou de `CAP_NET_RAW`.
   Prefira o sysctl acima: `setcap` no interpretador Python dá raw sockets a todo script
   que esse interpretador rodar.

Se nenhuma das duas funcionar, a biblioteca levanta `SocketPermissionError`.
`Client(privileged=True)` pula o ping socket e usa sempre raw socket.

## Desenvolvimento

[Arquitetura](docs/architecture-PT-BR.md) explica como o código é dividido e como uma sonda funciona.
[Design](DESIGN-PT-BR.md) tem as regras das duas interfaces.

```bash
uv sync                  # instala as dependências, inclusive o grupo dev
uv sync --extra desktop  # também instala a interface desktop (Python 3.14 ou mais novo)
uv run task check        # formatação, lint, markdown, tipos, segurança e testes
uv run task fmt          # aplica formatação e correções
uv run pytest            # só os testes
uv build                 # sdist e wheel em dist/
```

## Migração da 0.1

A 0.2 substitui os objetos da 0.1. Nada da 0.1 foi mantido como alias.

| 0.1                                                                                                     | 0.2                                              |
| ------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| `client.ping()` devolve `EchoResult`                                                                    | devolve `list[Reply]`                            |
| `result.reply.rtt`                                                                                      | `reply.rtt` (`None` em timeout; antes era `inf`) |
| `result.request.addr`                                                                                   | `reply.target`                                   |
| `result.reply.received_packet.ip_header.src_addr`                                                       | `reply.addr`                                     |
| `result.error`                                                                                          | `reply.error`                                    |
| `client.traceroute()` devolve `TracerouteResult`                                                        | devolve `list[Hop]`                              |
| `hop.probes`                                                                                            | `hop.replies`                                    |
| `Client(resolve_dns_default=True)`                                                                      | `client.traceroute(host, resolve_dns=True)`      |
| `AsyncClient`                                                                                           | removido; chame `Client` a partir de uma thread  |
| `Client.use_socket`                                                                                     | removido                                         |
| `EchoRequest`, `EchoReply`, `ICMPPacket`, `IPHeader`, `SentPacket`, `ReceivedPacket`, `TracerouteEntry` | removidos; veja `Reply` e `Hop`                  |
| `icmpx --bootstrap-cap`                                                                                 | removido; veja [Permissões](#permissões)         |
| `examples/mtr.py`, `examples/multiping.py`                                                              | removidos; use `icmpx tui` ou `icmpx gui`        |

## Licença

MIT. Veja [LICENSE](https://github.com/oornnery/icmpx/blob/main/LICENSE).
