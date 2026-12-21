# icmpx

Ping e traceroute ICMP para Python no Linux, Windows e macOS. Funções simples para scripts, um `Client`
para laços de medição, e uma linha de comando com interface de terminal e interface desktop.

Este documento é a versão em português. A versão em inglês está em [README.md](README.md).

![A interface desktop na página Ping](docs/gui.png)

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

A interface de terminal é feita com [tuitela](https://pypi.org/project/tuitela/). A interface
desktop é feita com [ardor](https://pypi.org/project/pyardor/).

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
