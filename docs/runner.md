# Process runner

`runner::run` executes one program with an argument vector, never a shell command string. It captures stdout and stderr concurrently into new, private output files and applies one combined byte limit. Existing output paths are rejected. Each artifact reports its path, retained byte count, SHA-256, and whether bytes were discarded.

Timeout, cancellation, or output overflow sends SIGTERM to the child process group and SIGKILL after five seconds if the run has not completed. After the leader and output streams finish, any remaining group members also receive TERM and then KILL after the grace period. Artifacts are flushed and synced before return. Cancellation already set before `run` is called creates empty artifacts but does not spawn a child. A normal nonzero exit is still `Termination::Exited`; callers inspect `exit_status`.

This implementation supports Unix only. On Linux, the direct child receives SIGKILL if MERGEN dies, with a parent-PID race check during spawn. This does not cascade to grandchildren. While MERGEN is alive, process groups handle ordinary descendants that remain in the group, including children holding inherited output pipes. Descendants that deliberately leave the group are outside this helper's guarantee. Use OS-level isolation for stronger containment. Dropping the run future sends SIGKILL to its process group as best-effort cleanup.

The module does not alter environment variables; callers own environment isolation. It does not implement CPU, memory, or file-count limits.
