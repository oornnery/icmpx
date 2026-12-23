# Arquitetura

[English](architecture.md)

Como o icmpx é feito, do socket até a tela. Para usar a biblioteca, comece pelo [README](../README-PT-BR.md).

## Visão geral

Uma classe, `Client`, envia pedidos de echo ICMP e espera as respostas. Todo o resto usa essa classe: as funções
`ping`, `traceroute` e `probe`, a linha de comando, a interface de terminal e a interface desktop.

```mermaid
flowchart TD
    script["Seu script"] --> api["ping · traceroute · probe"]
    api --> client["Client<br/>_client.py"]
    script --> client
    cli["Linha de comando<br/>__main__.py"] --> client
    tui["Interface de terminal<br/>tui/"] --> client
    gui["Interface desktop<br/>gui/"] --> client
    client --> sock["Socket ICMP<br/>Linux e macOS"]
    client --> win["_windows.py<br/>API ICMP do sistema"]
```

| Caminho             | O que faz                                                                                        |
| ------------------- | ------------------------------------------------------------------------------------------------ |
| `icmpx/_client.py`  | `Client`, as três funções, a consulta de nomes, a montagem dos pedidos e a leitura das respostas |
| `icmpx/_windows.py` | o mesmo echo pela API ICMP do Windows                                                            |
| `icmpx/_models.py`  | `Reply`, `Hop` e `Stats`: resultados imutáveis, sem código de rede                               |
| `icmpx/__main__.py` | o comando `icmpx` e suas opções                                                                  |
| `icmpx/_mtr.py`     | as rodadas do MTR na linha de comando e a tabela em texto                                        |
| `icmpx/_live.py`    | as tabelas que `trace` e `mtr` desenham no terminal, com tuitela                                 |
| `icmpx/tui/`        | a interface de terminal, com [tuitela](https://pypi.org/project/tuitela/)                        |
| `icmpx/gui/`        | a interface desktop, com [ardor](https://pypi.org/project/pyardor/) e o extra `desktop`          |
| `packaging/`        | o instalador do Windows, o AppImage e as pastas portáteis                                        |

`import icmpx` carrega só a biblioteca. A linha de comando importa tuitela e ardor quando um comando precisa deles.

## Uma sonda

Uma sonda é um pedido e a resposta dele. Ping, traceroute e MTR são feitos de sondas.

```mermaid
sequenceDiagram
    participant C as Client
    participant K as Sistema
    participant N as Rede
    C->>K: define o TTL
    C->>K: envia o pedido de echo (sequência n)
    K->>N: pacote ICMP
    alt o alvo responde
        N-->>K: resposta de echo
        K-->>C: resposta ao n
        Note over C: Reply com rtt e ok = True
    else um roteador recusa
        N-->>K: tempo excedido, inalcançável…
        K-->>C: erro sobre o n
        Note over C: Reply com rtt e error
    else nada chega a tempo
        Note over C: Reply com rtt = None, error = "timeout"
    end
```

- Um timeout ou um erro ICMP é um `Reply` normal, não uma exceção. As exceções são para o que impede o envio: falta de
  permissão, um nome que não resolve, falta de rota.
- O `rtt` é medido no Python com um relógio monotônico, de logo antes do envio até logo depois da leitura da resposta.
- A resposta a outro pedido é ignorada, e a espera continua com o tempo que resta.
- O socket abre na primeira sonda e fica aberto até o `close()` ou o fim do bloco `with`. Um `Client` não pode ser
  dividido entre threads: use um por thread.

## Qual socket

Enviar ICMP pode exigir privilégio, então o `Client` escolhe o caminho que pede menos.

```mermaid
flowchart TD
    start["Primeira sonda"] --> os{"Sistema?"}
    os -->|Windows| api["API ICMP do sistema<br/>sem administrador"]
    os -->|"Linux, macOS"| priv{"privileged=True?"}
    priv -->|não| dgram{"Ping socket<br/>permitido?"}
    dgram -->|sim| ping["Ping socket<br/>sem root"]
    dgram -->|não| raw{"Raw socket<br/>permitido?"}
    priv -->|sim| raw
    raw -->|sim| rawsock["Raw socket<br/>root ou CAP_NET_RAW"]
    raw -->|não| err["SocketPermissionError"]
```

Cada caminho tem o seu jeito de ligar a resposta ao pedido:

| Caminho              | Como a resposta é ligada ao pedido                                                                      |
| -------------------- | ------------------------------------------------------------------------------------------------------- |
| Ping socket no Linux | o kernel só entrega as respostas deste socket; os erros ICMP vêm da fila de erros do socket             |
| Ping socket no macOS | `parse_reply` confere o checksum, o endereço, o identificador e o número de sequência                   |
| Raw socket           | também `parse_reply`; no Linux, um filtro do kernel antes descarta os tipos ICMP que nunca são resposta |
| API ICMP do Windows  | o sistema faz a ligação e devolve um status, que vira tipo e código ICMP                                |

Um erro ICMP traz o começo do pacote que o causou. É dali que `parse_reply` lê o identificador e o número de sequência.

Como liberar o ping socket no Linux está em [Permissões](../README-PT-BR.md#permissões).

## Traceroute e MTR

Cada roteador diminui o TTL em um. O que chega a zero descarta o pacote e responde "tempo excedido", e assim revela o
próprio endereço. O traceroute envia sondas com TTL 1, 2, 3 e assim por diante, e cada uma para um salto adiante.

```mermaid
sequenceDiagram
    participant C as Client
    participant R1 as Roteador 1
    participant R2 as Roteador 2
    participant T as Alvo
    C->>R1: TTL 1
    R1-->>C: tempo excedido
    C->>R1: TTL 2
    R1->>R2: TTL 1
    R2-->>C: tempo excedido
    C->>R1: TTL 3
    R1->>R2: TTL 2
    R2->>T: TTL 1
    T-->>C: resposta de echo
```

Ele termina quando o alvo responde, quando uma resposta diz que o destino é inalcançável ou em `max_hops`.
`Client.hops()` entrega cada salto assim que ele é medido; `Client.traceroute()` devolve a lista inteira.

O MTR repete esse caminho, com uma sonda por salto em cada rodada, e guarda um `Stats` por salto. O `Stats` só tem
contadores e somas, então os números de um MTR que roda por horas ocupam sempre a mesma memória.

## As duas interfaces

As duas funcionam do mesmo jeito. Cada aba roda a ferramenta em uma thread separada, e a tela nunca espera a rede.

```mermaid
sequenceDiagram
    actor U as Você
    participant S as Estado
    participant J as Job (thread)
    participant C as Client
    U->>S: Start
    S->>J: execução n, com as opções da aba
    loop cada rodada ou salto
        J->>C: sonda
        C-->>J: Reply
        J-->>S: resultados da execução n
        S-->>U: tabela e gráfico
    end
    U->>S: Stop
    S->>J: evento de parada
    J->>C: fecha
```

- **Jobs** (`jobs.py`) são geradores: enviam a sonda, entregam um resultado e esperam a próxima rodada. Nunca mexem na
  tela. O Stop aciona um evento que encerra a espera na hora; uma sonda já enviada termina antes.
- **Estado** (`state.py`) guarda as abas, as configurações e o histórico. Cada início tem um número, e os resultados
  de um início anterior são descartados.
- **Telas** (`tui/view.py`, `gui/tab.py`) desenham o estado.
- Um ping com vários hosts envia para todos ao mesmo tempo, com um `Client` por host. Um host fora do ar atrasa a
  rodada em um timeout, não em um por host.

As configurações e o histórico ficam em `~/.config/icmpx` no Linux, `~/Library/Application Support/icmpx` no macOS e
`%APPDATA%\icmpx` no Windows. A interface de terminal grava `tui.json`; a desktop, `prefs.json` e `data.json`. Cada
interface tem o seu histórico.

## Testes e versões

A maioria dos testes troca a rede por respostas falsas e roda sem tela. `tests/test_live.py` envia sondas de verdade.
`uv run task check` roda tudo o que o CI roda.

```mermaid
flowchart LR
    dev["dev"] -->|pull request| ci["lint e test<br/>Linux, Windows, macOS"]
    ci --> main["main"]
    main -->|"tag vX.Y.Z"| pub["publish"]
    main -->|"tag vX.Y.Z"| build["build"]
    pub --> pypi["PyPI"]
    build --> rel["Release no GitHub<br/>.msi, .zip, .AppImage, .tar.gz"]
```
