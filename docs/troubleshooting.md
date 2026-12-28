# Troubleshooting

**The output lost its colours, or a progress bar looks different.**
The command writes to Faultcap instead of a terminal, and many programs then turn colours off. Most
have an option such as `--color=always` or the variable `FORCE_COLOR=1`. The report itself never
contains colour codes.

**`Command not found`, but the command works in my shell.**
It is probably an alias, a function or a shell built-in, which only your shell knows. Use
`faultcap run -- bash -c "…"` or `faultcap run -- powershell -Command "…"`. On Windows, start a program
in the current directory with `.\name`.

**`… is a batch file, and an argument contains a character that cmd.exe would interpret`.**
Windows runs `.cmd` and `.bat` files through `cmd.exe`, which could treat `&` or `%` in an argument as
code. Call the real program, for example `node node_modules/jest/bin/jest.js` instead of `npx jest`.

**The report shows the wrong Python.**
Faultcap asks the interpreter in the command, then the environment that contains the command, then the
active virtual environment, then `.venv` in the project, then `python` on `PATH`. Name the interpreter
to be certain: `faultcap run -- .venv/bin/python -m pytest`.

**`verify` says this does not look like the same project.**
Run it inside your checkout. In a monorepo, run it in the same package as the reporter.

**`replay` says "similar" although it is clearly the same bug.**
The error message contains something that changes, such as a record number. Faultcap shows both
versions so that you can judge. If the changing part is general, for example a new time format, please
open an issue.

**Something useful was redacted.**
`faultcap inspect` counts the replacements per rule. Turn off the responsible one in `faultcap.toml`,
then check the new report with extra care.

**No report was written, exit code 7.**
The final scan found a secret that redaction should have removed. That is a bug in Faultcap. Please
report it with a made-up value in place of the secret.

**The report ends too early.**
If the command left a background process running, Faultcap waits two seconds for remaining output and
then says so in the report.

**A successful command takes about a second longer.**
That is the start-up time of Python and the command line library, most noticeable on Windows.
