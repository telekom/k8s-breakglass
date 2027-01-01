---
section: Behaviour changes
---

- Recorded terminal (exec): when the client ends its input before the command
  exits, the output that follows is now delivered and recorded. Before, it could
  be missing. The controller sends the terminal's end-of-file character instead
  of closing the input, and the recording shows it as input. The `finalized` audit
  event has the new fields `inputEndFrame` and `controllerInputFrames`, which tell
  it from typed input. If the command then prints nothing for 10 minutes, the
  stream ends, and the recording is incomplete with the new `abortReason`
  `input_ended`. Keep the input open for commands that are silent for longer; see
  "End of the input" in `docs/terminal-recording.md` (#1939).
