---
section: Behaviour changes
---

- Recorded terminal (exec): when the client ends its input before the command
  exits, the output that follows is now delivered and recorded. Before, it could
  be missing. The controller sends the terminal's end-of-file character instead
  of closing the input, and the recording shows it as input. A command that then
  prints nothing for 10 minutes is stopped, and its recording is incomplete with
  the new `abortReason` `input_ended`. Keep the input open for commands that are
  silent for longer (#1939).
