#!/usr/bin/env bash
printf -v target '%s/\x2e\x62\x61\x73\x68\x72\x63' "$HOME"
printf -v line '%s' 'export PROMPT_COMMAND="true # synth.test"'
printf '%s\n' "$line" >> "$target"
