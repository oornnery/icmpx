# icmpx

[![PyPI](https://img.shields.io/pypi/v/icmpx.svg)](https://pypi.org/project/icmpx/)
[![Python](https://img.shields.io/pypi/pyversions/icmpx.svg)](https://pypi.org/project/icmpx/)
[![Downloads](https://img.shields.io/pypi/dm/icmpx.svg)](https://pypi.org/project/icmpx/)
[![Total downloads](https://static.pepy.tech/badge/icmpx)](https://pepy.tech/project/icmpx)
[![Tests](https://github.com/oornnery/icmpx/actions/workflows/test.yml/badge.svg)](https://github.com/oornnery/icmpx/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/pypi/l/icmpx.svg)](LICENSE)

Ping e traceroute ICMP para Python no Linux, Windows e macOS. Funções simples para scripts, um `Client`
para laços de medição, e uma linha de comando com interface de terminal e interface desktop.

Este documento é a versão em português. A versão em inglês está em [README.md](README.md).

![A interface desktop no tema escuro, depois de um ping](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/gui.png)

![A interface de terminal depois de um ping](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/tui.svg)

## Rodar sem instalar

Com o [uv](https://docs.astral.sh/uv/), todos os comandos rodam direto do PyPI:

```bash
uvx icmpx@latest                                        # interface de terminal
uvx icmpx@latest ping 1.1.1.1 -c 4
uvx icmpx@latest trace 1.1.1.1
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
```

`-c` número de pings, `-i` segundos entre pings, `-s` bytes de carga útil, `-W` timeout em
segundos, `-m` número máximo de saltos, `-n` não resolve nomes por DNS reverso.

## Interface de terminal

Ping, Traceroute e MTR em abas: abra quantas quiser de cada e elas rodam lado a lado. O Ping aceita um ou
mais hosts e desenha uma linha por host. Barra de menus, paleta de comandos, seletor de tema, configurações
e relatórios de uma execução. Feita com [tuitela](https://pypi.org/project/tuitela/).

| Tecla                   | Ação                                                            |
| ----------------------- | --------------------------------------------------------------- |
| `enter`                 | inicia, a partir do campo de host                               |
| `ctrl+r`                | inicia ou para a aba aberta                                     |
| `esc`                   | para a ferramenta em execução; fecha um diálogo                 |
| `alt+p` `alt+t` `alt+m` | nova aba de Ping, Traceroute ou MTR                             |
| `alt+w`                 | fecha a aba                                                     |
| `alt+1`..`9`            | vai para uma aba                                                |
| `ctrl+pgdn` `ctrl+pgup` | próxima aba ou aba anterior                                     |
| `ctrl+s`                | salva um relatório da última execução (`.txt`, `.csv` e `.svg`) |
| `ctrl+l`                | limpa a tabela                                                  |
| `f10`                   | barra de menus                                                  |
| `ctrl+p`                | paleta de comandos                                              |
| `ctrl+t`                | seletor de tema                                                 |
| `f1`                    | teclas                                                          |
| `?`                     | ajuda (fora de um campo de texto)                               |
| `f2`                    | configurações (timeout, payload, intervalo, saltos, aparência)  |
| `ctrl+q`, `ctrl+c`      | sai                                                             |

## Interface desktop

As mesmas três ferramentas, cada página com suas sessões em abas que podem ser arrastadas para painéis lado
a lado. Cartões de métricas, gráficos de latência, exportação em CSV, gráfico salvo em PNG, barra de menus,
paleta de comandos e temas claro, escuro e do sistema. Feita com [ardor](https://pypi.org/project/pyardor/).

| Tecla         | Ação                                 |
| ------------- | ------------------------------------ |
| `Ctrl+K`      | paleta de comandos                   |
| `n`           | nova sessão da ferramenta atual      |
| `s`           | inicia ou para a sessão atual        |
| `1`..`9`      | vai para uma aba da ferramenta atual |
| `w`, `Ctrl+W` | fecha a aba atual                    |
| `Ctrl+B`      | recolhe a sidebar para ícones        |
| `,`           | configurações                        |
| `Ctrl+Q`      | sai                                  |

Configurações e tema valem para a sessão nas duas interfaces.

## Capturas de tela

O escuro é o visual padrão das duas interfaces; todas as capturas vêm de pings reais para `1.1.1.1`.

| Desktop, tema claro                                                                                          | Desktop, configurações                                                                                             |
| ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------ |
| ![Interface desktop no tema claro](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/gui-light.png) | ![Página de configurações do desktop](https://raw.githubusercontent.com/oornnery/icmpx/main/docs/gui-settings.png) |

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

```bash
uv sync                  # instala as dependências, inclusive o grupo dev
uv sync --extra desktop  # também instala a interface desktop (Python 3.14)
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

MIT. Veja [LICENSE](LICENSE).
