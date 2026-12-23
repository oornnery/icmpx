# Design

[English](DESIGN.md)

As regras das duas interfaces: a do terminal (`icmpx/tui`, feita com tuitela) e a desktop (`icmpx/gui`, feita com
ardor). Leia antes de mudar uma tela e atualize no mesmo commit quando uma regra mudar.

## Como deve ser de usar

Uma ferramenta que fica aberta enquanto você trabalha numa rede. Os números e as linhas vêm primeiro, e o resto não
atrapalha.

- Digitar um alvo e apertar Enter começa a execução. Nenhum passo vem antes disso.
- As duas interfaces funcionam do mesmo jeito: abas, linha do pedido, linha de números, gráfico, tabela.
- As ações principais estão na paleta de comandos, as mais usadas têm atalho e o mouse alcança todas.
- Com os resultados na tela, números novos não mexem a página.

## Uma aba, de cima para baixo

| Parte           | O que tem                                              | Regra                                                      |
| --------------- | ------------------------------------------------------ | ---------------------------------------------------------- |
| Linha do pedido | ferramenta, alvo, opções, Start ou Stop                | um só botão principal; a ferramenta só muda antes de rodar |
| Linha de estado | estado, números, tempo rodando                         | uma linha no terminal; no desktop ela pode quebrar         |
| Erro            | o que falhou, em palavras                              | na aba que falhou, não num diálogo                         |
| Gráfico         | uma linha por host no Ping, barras por salto no MTR    | uma sonda perdida é um buraco na linha, nunca um zero      |
| Tabela          | uma linha por host ou salto                            | ocupa o espaço que sobra; os números alinham em colunas    |

O Traceroute não tem gráfico. O MTR do terminal também tem a linha do alvo.

## Em volta da aba

- **Barra lateral**: aba nova, alvos salvos, execuções recentes e as configurações no fim. `ctrl+b` dobra a barra em
  ícones, ou esconde num terminal pequeno. Um clique numa execução recente mostra os resultados dela; não roda de novo.
- **Barra de cima**: o botão da barra lateral, o campo de comandos, o que está rodando, o tema e, no desktop, as cores.
- **Abas**: até 9, uma por tecla de número (`alt+1` a `alt+9` no terminal, `1` a `9` no desktop). O `+` vem logo depois
  da última.
- **Rodapé** (terminal): as três ou quatro teclas que importam agora. As outras estão em `ctrl+p` e `f1`.

## Estados

| Estado    | Terminal                                                                 | Desktop                                          |
| --------- | ------------------------------------------------------------------------ | ------------------------------------------------ |
| Vazio     | alvos para rodar com um toque e as teclas principais                     | o mesmo, embaixo do ícone da ferramenta          |
| Esperando | um spinner na linha de estado                                            | um spinner e "Waiting for the first answers..."  |
| Rodando   | `● 1 running` na barra de cima, Stop no lugar de Start                   | o mesmo, numa etiqueta                           |
| Erro      | texto vermelho embaixo da linha de estado                                | um alerta com o nome da ferramenta               |
| Terminado | os resultados ficam; `ctrl+r` roda de novo e `ctrl+s` salva um relatório | os resultados ficam, com CSV e PNG no menu `...` |

## Cor

Cada cor tem um papel, e o tema da biblioteca dá o valor dela. Nunca escreva um valor hexadecimal numa tela: ele
quebraria os 13 temas do terminal e os modos claro e escuro do desktop.

| Papel                 | Terminal   | Desktop          | Usada em                                                   |
| --------------------- | ---------- | ---------------- | ---------------------------------------------------------- |
| Ação principal, foco  | `$primary` | `primary`        | Start, o nome, o que está com o foco                       |
| Funcionando           | `$success` | `success`        | rodando; no terminal, também uma execução que terminou bem |
| Falha                 | `$error`   | `destructive`    | erros, falta de permissão para abrir um socket             |
| Informação secundária | `$muted`   | `muted`          | rótulos, horários, atalhos                                 |
| Linhas                | `$border`  | `--border`       | painéis, divisórias                                        |
| Campos                | `$surface` | do próprio ardor | o campo de comandos                                        |

No terminal, as linhas de um gráfico usam `$primary`, `$success`, `$warning`, `$error` e `$secondary`, nesta ordem, e
recomeçam no sexto host. A legenda traz o nome de cada host.

## Tamanhos

**Terminal**, em colunas e linhas. Os nomes são as constantes em `icmpx/tui/state.py`, `view.py` e `app.py`.

| A partir de | O que muda                                                              | Constante      |
| ----------- | ----------------------------------------------------------------------- | -------------- |
| 120 colunas | a barra lateral aparece; com 30 linhas, dobra em ícones em vez de sumir | `SIDE_MIN`     |
| 118 colunas | o gráfico vai para o lado da tabela (só as colunas da página)           | `WIDE`         |
| 30 linhas   | o menu e o cabeçalho ganham uma linha cada                              | `SHORT_HEIGHT` |
| 34 linhas   | margem de uma coluna dos lados, linhas em branco em volta do cabeçalho  | `ROOMY_HEIGHT` |

A barra lateral tem 38 colunas, ou 9 quando dobrada. Uma tela tem que funcionar em 80x24.

**Desktop**: a janela abre em 1200x800. A linha do pedido segue a largura do painel dela, não a da janela, porque
dividir a tela deixa o painel estreito: em 44 rem o alvo ganha uma linha só para ele, e em 34 rem as ferramentas mostram
só o ícone. Os espaços vêm da escala do ardor: 2 dentro de uma linha, 3 entre as partes de uma aba, 4 entre grupos.

## Ícones

- Terminal: um caractere, ou 5 por 4 pixels desenhados com meios blocos (`▀`, `▄`, `█`), dois pixels em cada célula.
  Todo ícone da barra dobrada tem os dois tamanhos e uma dica com o nome e a tecla.
- Desktop: os ícones do ardor. Um botão só com ícone tem uma dica ou um rótulo para leitor de tela.

## O que a pessoa pode mudar

- **Terminal**, `f3`: tema, bordas, blocos sólidos, abas, campos, linhas das tabelas, spinner, tamanho dos ícones,
  espaçamento e quantidade de cores. Uma tela nova tem que funcionar com todos eles, então desenhe com os componentes do
  tuitela, não à mão.
- **Desktop**, o botão da paleta de cores: modo, base, destaque, cantos, escala e animações.

As mudanças aparecem na hora e continuam na próxima vez, menos a quantidade de cores, que segue o terminal.

## Texto

- Rótulos curtos que dizem o que acontece: "Start", "Save report", "Clear history".
- Um erro diz o que está errado e o que é aceito: "timeout (s): between 0.1 and 10".
- Tempos em milissegundos com duas casas no terminal. Um valor que falta é `-` no terminal e `--` no desktop. Uma sonda
  sem resposta é `*`, e um salto mudo é `???` no MTR do terminal.

## Antes de acrescentar algo

- Uma ação nova entra no menu e na paleta de comandos, e ganha um atalho se for muito usada. Todos rodam a mesma função.
- Uma opção nova de execução entra na linha do pedido, com os limites num lugar só (`LIMITS` no terminal, `RANGES` no
  desktop) e o padrão em Settings.
- Configurações abrem num diálogo. O que é de um botão só pode abrir ao lado dele, como as opções e as cores do desktop.
  O resultado de uma ação é um aviso curto.
- Procure o componente primeiro no tuitela ou no ardor.
