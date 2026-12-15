# Follow a dynamic workflow

![In Claude Code, a user answers three questions and reviews a seven-phase plan. The background run ends with a report that flags a coverage gap.](../scan-to-report.gif)

This 23-second illustration shows a single interactive run in manual permission mode, with dynamic
workflows enabled and a clean, authorized sample checkout. The animation condenses the interface and
skips waiting time. The project, agent counts, run ID and results are fictional.

| Time | What appears in Claude Code |
| --- | --- |
| 0–7 s | The user enters `/vuln-hunt:scan` without arguments. The skill asks about scope, depth and concurrency. The example keeps all three recommended answers. |
| 7–9 s | Claude shows the settings. The plugin checks the Git checkout and embeds a record of the files in a generated workflow script. |
| 9–12 s | Claude Code shows the planned phases for approval. The user can inspect the script, approve the run or decline. |
| 12–18 s | The workflow runs in the background. The user opens `/workflows` to see the phases and agent counts. The animation cuts from early progress to completion. |
| 18–23 s | Claude reports the file path, source status, verified findings by severity and a gap in coverage. Two of three units have enough evidence to count as reviewed. |

## What varies

The questions appear when the skill has no arguments and the session can ask questions. The
[approval prompt](https://code.claude.com/docs/en/workflows#approve-the-plan-before-it-runs)
depends on the permission mode. With multiple runs, the [progress view](https://code.claude.com/docs/en/workflows#watch-the-run)
opens a list first. The phase names come from the [workflow](../../vuln-hunt.js). Optional work
depends on the run.

In this example the source stayed unchanged. The third unit lacks a valid citation, so it still needs
review even though the report lists zero verified findings. See the [report and coverage records](../../README.md#outputs).
