@echo off
REM Play the snake game on the emulated UEFI firmware.
REM
REM Every frame is a real PE image executed by the emulator; this window relays
REM the keys and shows what the guest drew. Run it from a normal terminal, not
REM a pipe or a redirect -- the game detects a non-tty and plays a demo instead
REM of waiting forever for input that cannot arrive.
REM
REM   play-snake.cmd              play
REM   play-snake.cmd --speed=0.08 faster
REM   play-snake.cmd --demo       watch it play itself
REM
REM Two things about this file are load-bearing and were both bugs once:
REM   * CRLF line endings. cmd.exe mis-parses a bare LF badly enough that the
REM     script hangs with no output at all.
REM   * ASCII only. A non-ASCII byte in a command line does not survive the
REM     OEM code page, so no non-ASCII path is spelled out here.

setlocal
cd /d "%~dp0"

set "PYTHON=python"
if exist ".venv\Scripts\python.exe" set "PYTHON=.venv\Scripts\python.exe"

"%PYTHON%" examples\play_snake.py %*
exit /b %ERRORLEVEL%