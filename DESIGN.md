# Design

[Português](DESIGN-PT-BR.md)

The rules of the two interfaces: the terminal UI (`icmpx/tui`, made with tuitela) and the desktop UI (`icmpx/gui`, made
with ardor). Read this before changing a screen, and change it in the same commit when a rule changes.

## What it should feel like

A tool that stays open while you work on a network. The numbers and the lines come first, and everything else stays out
of their way.

- Typing a target and pressing Enter starts a run. No step comes before it.
- Both interfaces work the same way: tabs, a request row, a line of figures, the chart, the table.
- The main actions are in the command palette, the common ones have a key, and the mouse reaches them all.
- Once the results are on screen, new numbers do not move the page.

## One tab, from top to bottom

| Part          | What it has                                            | Rule                                                     |
| ------------- | ------------------------------------------------------ | -------------------------------------------------------- |
| Request row   | tool, target, options, Start or Stop                   | one primary button; the tool changes only before the run |
| Status line   | state, figures, time running                           | one line in the terminal; it wraps on the desktop        |
| Error         | what failed, in words                                  | in the tab that failed, not in a dialog                  |
| Chart         | a line per host in Ping, bars per hop in MTR           | a lost probe is a gap in the line, never a zero          |
| Table         | a row per host or hop                                  | takes the space that is left; figures align in columns   |

Traceroute has no chart. MTR in the terminal also has the line of the target.

## Around the tab

- **Sidebar**: new tab, saved targets, recent runs, and settings at the bottom. `ctrl+b` folds it to icons, or hides it
  in a small terminal. A click on a recent run shows its results; it does not run again.
- **Toolbar**: the sidebar's button, the command field, what is running, the theme, and on the desktop the colors.
- **Tabs**: up to 9, one per number key (`alt+1` to `alt+9` in the terminal, `1` to `9` on the desktop). The `+` comes
  right after the last one.
- **Footer** (terminal): the three or four keys that matter now. The rest are in `ctrl+p` and `f1`.

## States

| State   | Terminal                                                          | Desktop                                              |
| ------- | ----------------------------------------------------------------- | ---------------------------------------------------- |
| Empty   | targets to run with one press, and the main keys                  | the same, under the tool's icon                      |
| Waiting | a spinner in the status line                                      | a spinner and "Waiting for the first answers..."     |
| Running | `● 1 running` in the toolbar, Stop in place of Start              | the same, in a badge                                 |
| Error   | red text under the status line                                    | an alert with the title of the tool                  |
| Done    | the results stay; `ctrl+r` runs again and `ctrl+s` saves a report | the results stay, with CSV and PNG in the `...` menu |

## Color

Colors have roles, and the library's theme gives each one its value. Never write a hex value in a screen: it would break
the 13 themes of the terminal, and the light and dark modes of the desktop.

| Role                  | Terminal   | Desktop       | Used for                                             |
| --------------------- | ---------- | ------------- | ---------------------------------------------------- |
| Main action, focus    | `$primary` | `primary`     | Start, the name, what has the focus                  |
| Working               | `$success` | `success`     | running; in the terminal, also a run that ended well |
| Failure               | `$error`   | `destructive` | errors, no permission to open a socket               |
| Secondary information | `$muted`   | `muted`       | labels, times, shortcuts                             |
| Lines                 | `$border`  | `--border`    | panels, dividers                                     |
| Fields                | `$surface` | ardor's own   | the command field                                    |

In the terminal, the lines of a chart take `$primary`, `$success`, `$warning`, `$error` and `$secondary`, in this order,
and start over from the sixth host. The legend names every host.

## Sizes

**Terminal**, in columns and rows. The names are the constants in `icmpx/tui/state.py`, `view.py` and `app.py`.

| From        | What changes                                                         | Constant       |
| ----------- | -------------------------------------------------------------------- | -------------- |
| 120 columns | the sidebar shows; with 30 rows it folds to icons in place of hiding | `SIDE_MIN`     |
| 118 columns | the chart goes beside the table (columns of the page alone)          | `WIDE`         |
| 30 rows     | the menu and the header get a row each                               | `SHORT_HEIGHT` |
| 34 rows     | a margin of one column at the sides, blank rows around the header    | `ROOMY_HEIGHT` |

The sidebar is 38 columns wide, or 9 folded. A screen has to work at 80x24.

**Desktop**: the window opens at 1200x800. The request row follows the width of its pane, not of the window, because a
split makes a pane narrow: at 44 rem the target gets a row of its own, and at 34 rem the tools show only their icons.
Gaps come from ardor's scale: 2 inside a row, 3 between the parts of a tab, 4 between groups.

## Icons

- Terminal: one character, or 5 by 4 pixels drawn with half blocks (`▀`, `▄`, `█`), two pixels in each cell. Every icon
  of the folded sidebar has both sizes, and a tooltip with its name and key.
- Desktop: ardor's icons. A button with only an icon has a tooltip or a label for screen readers.

## What the user can change

- **Terminal**, `f3`: theme, borders, solid blocks, tabs, inputs, table lines, spinner, icon size, spacing and color
  depth. A new screen has to work with all of them, so draw with tuitela's components and not by hand.
- **Desktop**, the palette button: mode, base, accent, corners, scale and animations.

Changes show at once and are kept between runs, except for the color depth, which follows the terminal.

## Text

- Short labels that say what happens: "Start", "Save report", "Clear history".
- An error says what is wrong and what is accepted: "timeout (s): between 0.1 and 10".
- Times in milliseconds with two decimals in the terminal. A missing value is `-` in the terminal and `--` on the
  desktop. A probe without an answer is `*`, and a silent hop is `???` in the terminal's MTR.

## Before adding something

- A new action goes in the menu and in the command palette, and gets a key if it is used often. All of them run the same
  function.
- A new option of a run goes in the request row, with its range in one place (`LIMITS` in the terminal, `RANGES` on the
  desktop) and its default in Settings.
- Settings open in a dialog. What belongs to one button may open beside it, as the desktop's options and colors do. The
  result of an action is a short notice.
- Look for the component in tuitela or ardor first.
