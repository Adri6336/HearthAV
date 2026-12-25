#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Offline deterministic compiler for HearthShell v2 zero-copy binary atlas (hs_atlas.bin).

Compiles an expansive curated Linux/DevOps/Security CLI semantic catalog,
flag/subcommand definitions, and ELF/Go/Rust/syscall binary capability lexicon
into a compact, CRC32-verified, mmap-ready binary table matching `hs_atlas.h`.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
import zlib

# Wire ABI constants matching HearthAV/hs_atlas.h
MAGIC = b"HSAT"
VERSION = 1
HEADER_FMT = "<4sHHIIIIIIIIIIIIII"
CMD_FMT = "<IIIIIIHBBI"
FLAG_FMT = "<IIIBBHII"
CAP_FMT = "<IIIIBBHI"
EMPTY_SLOT = 0xFFFFFFFF

assert struct.calcsize(HEADER_FMT) == 64
assert struct.calcsize(CMD_FMT) == 32
assert struct.calcsize(FLAG_FMT) == 24
assert struct.calcsize(CAP_FMT) == 24

# Command role bitmasks (hs_atlas.h)
R_RO = 1 << 0
R_WR = 1 << 1
R_DEST = 1 << 2
R_NFETCH = 1 << 3
R_NSEND = 1 << 4
R_NLISTEN = 1 << 5
R_PRIV = 1 << 6
R_EXEC = 1 << 7
R_DSL = 1 << 8
R_PKG = 1 << 9
R_PERSIST = 1 << 10
R_CRED = 1 << 11
R_KERN = 1 << 12
R_CONT = 1 << 13
R_CRYPTO = 1 << 14
R_ARCH = 1 << 15
R_BUILD = 1 << 16
R_ADMIN = 1 << 17
R_TEXT = 1 << 18
R_VCS = 1 << 19

# Flag role bitmasks (hs_atlas.h)
F_VAL = 1 << 0
F_SUB = 1 << 1
F_DEST = 1 << 2
F_WEAK = 1 << 3
F_PRIV = 1 << 4
F_EXEC = 1 << 5
F_URL = 1 << 6
F_PWRITE = 1 << 7
F_PREAD = 1 << 8
F_INPLACE = 1 << 9
F_DRY = 1 << 10
F_FORCE = 1 << 11
F_SILENT = 1 << 12
F_REC = 1 << 13
F_UPLOAD = 1 << 14
F_DOWN = 1 << 15
F_COMP = 1 << 16
F_DECOMP = 1 << 17
F_EXTRACT = 1 << 18
F_CREATE = 1 << 19

# Embedded mini-language kinds
DSL_NONE = 0
DSL_SED = 1
DSL_AWK = 2
DSL_JQ = 3
DSL_FIND = 4
DSL_CHMOD = 5
DSL_CRON = 6
DSL_FIREWALL = 7
DSL_OPENSSL = 8
DSL_TRANSFER = 9
DSL_INTERP = 10


def fnv1a(text: str) -> int:
    h = 2166136261
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def next_pow2(n: int) -> int:
    p = 1
    while p < n:
        p <<= 1
    return p


# Flag tuple: (token, desc, role_mask, impact_delta, arity, value_slot)
# Command entry: (name, summary, category, verb, role_mask, base_impact, dsl_kind, flags)

def _build_detailed_commands() -> dict[str, tuple]:
    cmds: dict[str, tuple] = {}

    def add(name, summary, cat, verb, role, impact=0, dsl=DSL_NONE, flags=()):
        cmds[name] = (summary, cat, verb, role, impact, dsl, list(flags))

    # ---- Network fetch / transfer / remote ----
    add("curl", "transfers data to or from a network URL", "network", "transfer", R_NFETCH | R_NSEND, 1, DSL_NONE, [
        ("-s", "hides progress meter and error output", F_SILENT, 0, 0, ""),
        ("--silent", "hides progress meter and error output", F_SILENT, 0, 0, ""),
        ("-S", "still shows errors when silent mode is active", 0, 0, 0, ""),
        ("-f", "fails silently without outputting HTTP error pages", 0, 0, 0, ""),
        ("--fail", "fails silently without outputting HTTP error pages", 0, 0, 0, ""),
        ("-L", "follows HTTP redirects automatically", F_DOWN, 1, 0, ""),
        ("--location", "follows HTTP redirects automatically", F_DOWN, 1, 0, ""),
        ("-o", "writes the downloaded output to a specified file", F_VAL | F_PWRITE | F_DOWN, 1, 1, "output_file"),
        ("--output", "writes the downloaded output to a specified file", F_VAL | F_PWRITE | F_DOWN, 1, 1, "output_file"),
        ("-O", "saves the file using its remote filename", F_PWRITE | F_DOWN, 1, 0, ""),
        ("--remote-name", "saves the file using its remote filename", F_PWRITE | F_DOWN, 1, 0, ""),
        ("-k", "disables TLS certificate verification (vulnerable to MITM)", F_WEAK, 2, 0, ""),
        ("--insecure", "disables TLS certificate verification (vulnerable to MITM)", F_WEAK, 2, 0, ""),
        ("-d", "sends HTTP POST request body data", F_VAL | F_UPLOAD, 2, 1, "upload_data"),
        ("--data", "sends HTTP POST request body data", F_VAL | F_UPLOAD, 2, 1, "upload_data"),
        ("--data-raw", "sends raw HTTP POST body data", F_VAL | F_UPLOAD, 2, 1, "upload_data"),
        ("--data-binary", "sends binary HTTP POST body data (or file via @path)", F_VAL | F_UPLOAD, 2, 1, "upload_data"),
        ("--data-urlencode", "URL-encodes and sends HTTP POST data", F_VAL | F_UPLOAD, 2, 1, "upload_data"),
        ("--json", "sends a JSON HTTP POST payload", F_VAL | F_UPLOAD, 2, 1, "upload_data"),
        ("-F", "uploads multipart form fields or local files", F_VAL | F_UPLOAD, 3, 1, "upload_data"),
        ("--form", "uploads multipart form fields or local files", F_VAL | F_UPLOAD, 3, 1, "upload_data"),
        ("-T", "uploads a local file via HTTP PUT", F_VAL | F_UPLOAD | F_PREAD, 3, 1, "upload_file"),
        ("--upload-file", "uploads a local file via HTTP PUT", F_VAL | F_UPLOAD | F_PREAD, 3, 1, "upload_file"),
        ("-X", "sets the HTTP request method", F_VAL, 0, 1, "http_method"),
        ("--request", "sets the HTTP request method", F_VAL, 0, 1, "http_method"),
        ("-H", "adds a custom HTTP request header", F_VAL, 0, 1, "header"),
        ("--header", "adds a custom HTTP request header", F_VAL, 0, 1, "header"),
        ("-u", "sends HTTP Basic authentication credentials", F_VAL, 2, 1, "credentials"),
        ("--user", "sends HTTP Basic authentication credentials", F_VAL, 2, 1, "credentials"),
        ("-K", "reads curl options and URLs from a config file or stdin", F_VAL | F_PREAD, 2, 1, "config_file"),
        ("--config", "reads curl options and URLs from a config file or stdin", F_VAL | F_PREAD, 2, 1, "config_file"),
        ("-I", "fetches only HTTP response headers (HEAD request)", 0, 0, 0, ""),
        ("--head", "fetches only HTTP response headers (HEAD request)", 0, 0, 0, ""),
        ("-A", "overrides the HTTP User-Agent header", F_VAL, 0, 1, "user_agent"),
        ("--proto", "restricts allowed transfer protocols", F_VAL, 0, 1, "protocol"),
        ("--tlsv1.2", "requires TLS 1.2 or newer", 0, 0, 0, ""),
        ("--tlsv1.3", "requires TLS 1.3", 0, 0, 0, ""),
        ("-x", "routes traffic through a specified proxy server", F_VAL, 1, 1, "proxy"),
        ("--proxy", "routes traffic through a specified proxy server", F_VAL, 1, 1, "proxy"),
        ("-b", "sends cookies from a string or file", F_VAL, 1, 1, "cookies"),
        ("-c", "saves received cookies to a file", F_VAL | F_PWRITE, 1, 1, "cookie_jar"),
        ("-v", "prints verbose connection and header details", 0, 0, 0, ""),
        ("-4", "forces IPv4 connections", 0, 0, 0, ""),
        ("-6", "forces IPv6 connections", 0, 0, 0, ""),
    ])
    add("wget", "downloads files over HTTP, HTTPS, or FTP", "network", "download", R_NFETCH | R_NSEND, 1, DSL_NONE, [
        ("-q", "suppresses normal download output", F_SILENT, 0, 0, ""),
        ("--quiet", "suppresses normal download output", F_SILENT, 0, 0, ""),
        ("-O", "writes downloaded data to a chosen path (or stdout for '-')", F_VAL | F_PWRITE | F_DOWN, 1, 1, "output_file"),
        ("--output-document", "writes downloaded data to a chosen path", F_VAL | F_PWRITE | F_DOWN, 1, 1, "output_file"),
        ("-P", "saves downloaded files inside a target directory", F_VAL | F_PWRITE, 1, 1, "target_dir"),
        ("--directory-prefix", "saves downloaded files inside a target directory", F_VAL | F_PWRITE, 1, 1, "target_dir"),
        ("--no-check-certificate", "disables TLS certificate verification (vulnerable to MITM)", F_WEAK, 2, 0, ""),
        ("-r", "recursively mirrors linked remote pages/files", F_REC | F_DOWN, 1, 0, ""),
        ("--recursive", "recursively mirrors linked remote pages/files", F_REC | F_DOWN, 1, 0, ""),
        ("-c", "resumes a partially downloaded file", F_DOWN, 0, 0, ""),
        ("--post-file", "uploads contents of a local file via HTTP POST", F_VAL | F_UPLOAD | F_PREAD, 3, 1, "upload_file"),
        ("--post-data", "sends data via HTTP POST", F_VAL | F_UPLOAD, 2, 1, "upload_data"),
        ("--body-file", "sends a local file as the HTTP request body", F_VAL | F_UPLOAD | F_PREAD, 3, 1, "upload_file"),
        ("--header", "adds a custom HTTP request header", F_VAL, 0, 1, "header"),
        ("-nv", "prints minimal non-verbose output", 0, 0, 0, ""),
    ])
    add("aria2c", "downloads files via multi-connection HTTP/HTTPS/FTP/BitTorrent", "network", "download", R_NFETCH, 1, DSL_NONE, [
        ("-o", "sets output filename", F_VAL | F_PWRITE | F_DOWN, 1, 1, "output_file"),
        ("-d", "sets output directory", F_VAL | F_PWRITE, 1, 1, "target_dir"),
        ("-x", "sets maximum connections per server", F_VAL, 0, 1, "count"),
        ("--check-certificate=false", "disables TLS certificate verification", F_WEAK, 2, 0, ""),
    ])
    add("axel", "accelerates HTTP/HTTPS/FTP file downloads", "network", "download", R_NFETCH, 1, DSL_NONE, [
        ("-o", "sets output file path", F_VAL | F_PWRITE | F_DOWN, 1, 1, "output_file"),
        ("-k", "disables TLS certificate checks", F_WEAK, 2, 0, ""),
        ("-n", "sets parallel connection count", F_VAL, 0, 1, "count"),
    ])
    add("ssh", "opens an encrypted remote shell or executes a command over SSH", "network", "connect", R_NSEND | R_EXEC | R_CRED, 2, DSL_NONE, [
        ("-i", "authenticates using a specified private key file", F_VAL | F_PREAD, 1, 1, "identity_file"),
        ("-p", "connects on a custom TCP port", F_VAL, 0, 1, "port"),
        ("-L", "forwards a local port through the SSH tunnel", F_VAL | F_NLISTEN if False else F_VAL, 2, 1, "tunnel"),
        ("-R", "exposes a remote port back to your local machine (reverse tunnel)", F_VAL, 3, 1, "reverse_tunnel"),
        ("-D", "starts a dynamic SOCKS proxy tunnel", F_VAL, 2, 1, "socks_port"),
        ("-N", "does not execute a remote command (port-forwarding only)", 0, 0, 0, ""),
        ("-f", "backgrounds ssh before command execution", 0, 1, 0, ""),
        ("-o", "sets an SSH configuration option", F_VAL, 1, 1, "ssh_option"),
        ("-J", "connects through a jump host", F_VAL, 1, 1, "jump_host"),
        ("-A", "forwards your local SSH agent credentials to the remote host", F_WEAK, 2, 0, ""),
        ("-t", "forces pseudo-terminal allocation", 0, 0, 0, ""),
        ("-T", "disables pseudo-terminal allocation", 0, 0, 0, ""),
    ])
    add("scp", "copies files securely between hosts over SSH", "network", "copy", R_NFETCH | R_NSEND | R_WR, 1, DSL_NONE, [
        ("-r", "recursively copies entire directories", F_REC, 1, 0, ""),
        ("-P", "uses a custom SSH port", F_VAL, 0, 1, "port"),
        ("-i", "uses a specific SSH private key", F_VAL | F_PREAD, 1, 1, "identity_file"),
        ("-p", "preserves modification times and permissions", 0, 0, 0, ""),
        ("-C", "enables stream compression", F_COMP, 0, 0, ""),
    ])
    add("rsync", "synchronizes files and directories locally or across hosts", "filesystem", "synchronize", R_WR | R_NFETCH | R_NSEND, 1, DSL_TRANSFER, [
        ("-a", "archive mode (recursive, preserves symlinks, permissions, timestamps)", F_REC, 1, 0, ""),
        ("--archive", "archive mode (recursive, preserves symlinks, permissions, timestamps)", F_REC, 1, 0, ""),
        ("-r", "recursively synchronizes subdirectories", F_REC, 1, 0, ""),
        ("-v", "shows files being transferred", 0, 0, 0, ""),
        ("-z", "compresses file data during transfer", F_COMP, 0, 0, ""),
        ("-n", "dry-run preview without modifying any files", F_DRY, 0, 0, ""),
        ("--dry-run", "dry-run preview without modifying any files", F_DRY, 0, 0, ""),
        ("--delete", "deletes destination files that do not exist in the source", F_DEST, 2, 0, ""),
        ("--delete-before", "deletes extraneous destination files before transfer", F_DEST, 2, 0, ""),
        ("--delete-after", "deletes extraneous destination files after transfer", F_DEST, 2, 0, ""),
        ("--exclude", "excludes files matching a pattern", F_VAL, 0, 1, "pattern"),
        ("-e", "specifies the remote shell command (can run arbitrary command)", F_VAL | F_EXEC, 2, 1, "rsh_cmd"),
        ("--rsh", "specifies the remote shell command", F_VAL | F_EXEC, 2, 1, "rsh_cmd"),
        ("--progress", "displays transfer progress", 0, 0, 0, ""),
        ("-P", "keeps partial transfers and shows progress", 0, 0, 0, ""),
        ("-u", "skips files that are newer on the destination", 0, 0, 0, ""),
    ])
    add("nc", "opens raw TCP/UDP network connections or listeners (netcat)", "network", "connect", R_NSEND | R_NLISTEN, 2, DSL_NONE, [
        ("-l", "listens for incoming network connections", 0, 2, 0, ""),
        ("-p", "sets local listening or source port", F_VAL, 0, 1, "port"),
        ("-e", "executes a program attached to the network socket (shell/backdoor)", F_VAL | F_EXEC, 4, 1, "command"),
        ("-c", "runs a shell command attached to the network socket", F_VAL | F_EXEC, 4, 1, "command"),
        ("-u", "uses UDP instead of TCP", 0, 0, 0, ""),
        ("-z", "scans for listening daemons without sending data", 0, 1, 0, ""),
        ("-v", "prints verbose connection details", 0, 0, 0, ""),
        ("-n", "skips DNS hostname resolution", 0, 0, 0, ""),
        ("-w", "sets connection timeout in seconds", F_VAL, 0, 1, "seconds"),
    ])
    add("ncat", "opens network connections, TLS tunnels, or command listeners (Nmap netcat)", "network", "connect", R_NSEND | R_NLISTEN, 2, DSL_NONE, [
        ("-l", "listens for incoming connections", 0, 2, 0, ""),
        ("-e", "executes a command attached to the socket", F_VAL | F_EXEC, 4, 1, "command"),
        ("--sh-exec", "executes a shell command attached to the socket", F_VAL | F_EXEC, 4, 1, "command"),
        ("--ssl", "encrypts the connection with TLS", 0, 0, 0, ""),
    ])
    add("socat", "relays bidirectional byte streams between sockets, files, and processes", "network", "relay", R_NSEND | R_NLISTEN | R_EXEC, 2, DSL_NONE, [
        ("-d", "increases diagnostic verbosity", 0, 0, 0, ""),
        ("-u", "unidirectional transfer from first address to second", 0, 0, 0, ""),
    ])

    # ---- Filesystem & destructive ----
    add("rm", "permanently removes files or directories", "filesystem", "delete", R_DEST | R_WR, 2, DSL_NONE, [
        ("-r", "recursively deletes directories and all nested contents", F_REC | F_DEST, 2, 0, ""),
        ("-R", "recursively deletes directories and all nested contents", F_REC | F_DEST, 2, 0, ""),
        ("--recursive", "recursively deletes directories and all nested contents", F_REC | F_DEST, 2, 0, ""),
        ("-f", "forces deletion without confirmation prompts and ignores missing files", F_FORCE | F_DEST, 2, 0, ""),
        ("--force", "forces deletion without confirmation prompts", F_FORCE | F_DEST, 2, 0, ""),
        ("-i", "prompts before every removal", 0, 0, 0, ""),
        ("-v", "prints each removed file", 0, 0, 0, ""),
        ("--no-preserve-root", "disables protection against deleting the root '/' filesystem", F_DEST | F_FORCE, 4, 0, ""),
    ])
    add("cp", "copies files and directories", "filesystem", "copy", R_WR, 1, DSL_NONE, [
        ("-r", "recursively copies directories", F_REC, 1, 0, ""),
        ("-R", "recursively copies directories", F_REC, 1, 0, ""),
        ("-a", "archive copy preserving symlinks, permissions, and timestamps", F_REC, 1, 0, ""),
        ("-f", "overwrites existing destination files without prompting", F_FORCE, 1, 0, ""),
        ("-u", "copies only when source is newer than destination", 0, 0, 0, ""),
        ("-n", "never overwrites existing files", 0, 0, 0, ""),
        ("-p", "preserves mode, ownership, and timestamps", 0, 0, 0, ""),
        ("-v", "prints copied files", 0, 0, 0, ""),
    ])
    add("mv", "moves or renames files and directories", "filesystem", "move", R_WR, 1, DSL_NONE, [
        ("-f", "overwrites existing targets without prompting", F_FORCE, 1, 0, ""),
        ("-i", "prompts before overwriting", 0, 0, 0, ""),
        ("-n", "does not overwrite existing files", 0, 0, 0, ""),
        ("-u", "moves only when source is newer", 0, 0, 0, ""),
        ("-t", "specifies target directory", F_VAL | F_PWRITE, 1, 1, "target_dir"),
        ("-v", "prints moved items", 0, 0, 0, ""),
    ])
    add("mkdir", "creates directories", "filesystem", "create", R_WR, 1, DSL_NONE, [
        ("-p", "creates parent directories as needed and succeeds if already present", 0, 0, 0, ""),
        ("--parents", "creates parent directories as needed", 0, 0, 0, ""),
        ("-m", "sets directory permission mode", F_VAL, 1, 1, "mode"),
        ("--mode", "sets directory permission mode", F_VAL, 1, 1, "mode"),
        ("-v", "prints each created directory", 0, 0, 0, ""),
    ])
    add("chmod", "changes file and directory access permissions", "security", "change permissions", R_WR | R_PRIV, 1, DSL_CHMOD, [
        ("-R", "applies permission changes recursively to all nested files", F_REC, 2, 0, ""),
        ("--recursive", "applies permission changes recursively", F_REC, 2, 0, ""),
        ("-v", "prints each modified file", 0, 0, 0, ""),
    ])
    add("chown", "changes file and directory owner and group", "security", "change ownership", R_WR | R_PRIV, 2, DSL_CHMOD, [
        ("-R", "changes ownership recursively across subdirectories", F_REC, 2, 0, ""),
        ("--recursive", "changes ownership recursively", F_REC, 2, 0, ""),
        ("-h", "modifies symlinks themselves rather than their targets", 0, 0, 0, ""),
    ])
    add("ln", "creates hard or symbolic links between files", "filesystem", "link", R_WR, 1, DSL_NONE, [
        ("-s", "creates a symbolic link instead of a hard link", 0, 0, 0, ""),
        ("--symbolic", "creates a symbolic link", 0, 0, 0, ""),
        ("-f", "replaces any existing destination file", F_FORCE, 1, 0, ""),
        ("-n", "treats a symlink to a directory as a normal file", 0, 0, 0, ""),
    ])
    add("dd", "copies and converts raw byte blocks between files or block devices", "disk", "copy raw blocks", R_WR | R_DEST, 2, DSL_TRANSFER, [
        ("status=progress", "shows live transfer progress", 0, 0, 0, ""),
        ("conv=fsync", "flushes data physically to disk before finishing", 0, 0, 0, ""),
    ])
    add("shred", "repeatedly overwrites files to make recovery impossible", "filesystem", "securely wipe", R_DEST | R_WR, 3, DSL_NONE, [
        ("-u", "deletes the file after overwriting it", F_DEST, 3, 0, ""),
        ("-z", "adds a final overwrite with zeros to hide shredding", 0, 0, 0, ""),
        ("-f", "forces write permission changes if needed", F_FORCE, 2, 0, ""),
        ("-n", "sets number of overwrite passes", F_VAL, 0, 1, "passes"),
    ])
    add("truncate", "shrinks or extends files to an exact byte size", "filesystem", "truncate", R_WR | R_DEST, 2, DSL_NONE, [
        ("-s", "sets the target file size (0 wipes contents)", F_VAL | F_DEST, 2, 1, "size"),
        ("--size", "sets the target file size", F_VAL | F_DEST, 2, 1, "size"),
    ])
    add("install", "copies files while setting permissions and ownership", "filesystem", "install", R_WR, 1, DSL_NONE, [
        ("-d", "creates all given directory components", 0, 1, 0, ""),
        ("-m", "sets permission mode on installed files", F_VAL, 1, 1, "mode"),
        ("-o", "sets file owner", F_VAL | F_PRIV, 2, 1, "owner"),
        ("-g", "sets file group", F_VAL | F_PRIV, 2, 1, "group"),
        ("-D", "creates missing leading destination directories", 0, 1, 0, ""),
    ])
    add("find", "recursively searches directory trees and optionally runs actions on matches", "filesystem", "search", R_RO | R_EXEC | R_DSL, 0, DSL_FIND, [
        ("-name", "matches filenames by case-sensitive glob pattern", F_VAL, 0, 1, "pattern"),
        ("-iname", "matches filenames by case-insensitive glob pattern", F_VAL, 0, 1, "pattern"),
        ("-type", "filters by entry type (f=file, d=directory, l=symlink)", F_VAL, 0, 1, "type"),
        ("-maxdepth", "limits recursion depth", F_VAL, 0, 1, "depth"),
        ("-mindepth", "skips entries shallower than depth", F_VAL, 0, 1, "depth"),
        ("-mtime", "filters by modification age in 24-hour days", F_VAL, 0, 1, "days"),
        ("-mmin", "filters by modification age in minutes", F_VAL, 0, 1, "minutes"),
        ("-size", "filters by file size", F_VAL, 0, 1, "size"),
        ("-perm", "filters by permission bits", F_VAL, 0, 1, "mode"),
        ("-delete", "permanently deletes every matching file or empty directory", F_DEST, 2, 0, ""),
        ("-exec", "executes a command on each matching entry", F_VAL | F_EXEC, 2, 2, "command"),
        ("-execdir", "executes a command inside each match's parent directory", F_VAL | F_EXEC, 2, 2, "command"),
        ("-ok", "prompts before executing a command on each match", F_VAL | F_EXEC, 1, 2, "command"),
        ("-print0", "outputs matches separated by NUL bytes for safe xargs", 0, 0, 0, ""),
    ])
    add("xargs", "builds and executes commands using items read from standard input", "shell", "run for each input", R_EXEC, 1, DSL_NONE, [
        ("-0", "splits input on NUL bytes (safe for filenames with spaces)", 0, 0, 0, ""),
        ("-I", "replaces a placeholder string with each input item", F_VAL, 0, 1, "placeholder"),
        ("-P", "runs up to N processes in parallel", F_VAL, 0, 1, "jobs"),
        ("-n", "passes at most N arguments per command invocation", F_VAL, 0, 1, "max_args"),
        ("-r", "skips running the command if input is empty", 0, 0, 0, ""),
        ("-d", "splits input using a custom delimiter", F_VAL, 0, 1, "delimiter"),
    ])

    # ---- Text processing & DSLs ----
    add("grep", "searches text or files for lines matching a pattern", "text", "search", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-i", "matches case-insensitively", 0, 0, 0, ""),
        ("-v", "inverts matching to select non-matching lines", 0, 0, 0, ""),
        ("-r", "searches directories recursively", F_REC, 0, 0, ""),
        ("-R", "searches directories recursively following symlinks", F_REC, 0, 0, ""),
        ("-E", "uses extended regular expressions", 0, 0, 0, ""),
        ("-P", "uses Perl-compatible regular expressions", 0, 0, 0, ""),
        ("-F", "matches fixed literal strings instead of regex", 0, 0, 0, ""),
        ("-o", "prints only the matched substring", 0, 0, 0, ""),
        ("-n", "prefixes output with line numbers", 0, 0, 0, ""),
        ("-c", "prints only a count of matching lines", 0, 0, 0, ""),
        ("-l", "prints only names of files with matches", 0, 0, 0, ""),
        ("-q", "quiet mode (sets exit status only)", F_SILENT, 0, 0, ""),
        ("-A", "shows N lines of trailing context", F_VAL, 0, 1, "lines"),
        ("-B", "shows N lines of leading context", F_VAL, 0, 1, "lines"),
        ("-C", "shows N lines of surrounding context", F_VAL, 0, 1, "lines"),
        ("-e", "specifies a search pattern", F_VAL, 0, 1, "pattern"),
    ])
    add("rg", "recursively searches files for regex patterns (ripgrep)", "text", "search", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-i", "matches case-insensitively", 0, 0, 0, ""),
        ("-l", "lists matching filenames only", 0, 0, 0, ""),
        ("-t", "restricts search to a file type", F_VAL, 0, 1, "filetype"),
        ("--hidden", "includes hidden dotfiles and directories", 0, 0, 0, ""),
    ])
    add("sed", "edits or transforms text streams with scripted rules", "text", "transform", R_TEXT | R_DSL, 0, DSL_SED, [
        ("-i", "edits target files in-place on disk", F_INPLACE | F_PWRITE, 1, 0, ""),
        ("--in-place", "edits target files in-place on disk", F_INPLACE | F_PWRITE, 1, 0, ""),
        ("-n", "suppresses automatic printing unless explicitly requested", 0, 0, 0, ""),
        ("-E", "uses extended regular expressions", 0, 0, 0, ""),
        ("-r", "uses extended regular expressions", 0, 0, 0, ""),
        ("-e", "adds an editing expression", F_VAL, 0, 1, "script"),
        ("-f", "reads editing commands from a file", F_VAL | F_PREAD, 1, 1, "script_file"),
    ])
    add("awk", "scans and processes structured text columns and patterns", "text", "process", R_TEXT | R_DSL, 0, DSL_AWK, [
        ("-F", "sets the input field separator", F_VAL, 0, 1, "delimiter"),
        ("-v", "assigns an awk variable before execution", F_VAL, 0, 1, "assignment"),
        ("-f", "reads the awk program from a file", F_VAL | F_PREAD, 1, 1, "script_file"),
    ])
    add("gawk", "processes structured text with GNU awk (supports sockets and system())", "text", "process", R_TEXT | R_DSL, 0, DSL_AWK, [
        ("-F", "sets the input field separator", F_VAL, 0, 1, "delimiter"),
        ("-v", "assigns a variable before execution", F_VAL, 0, 1, "assignment"),
    ])
    add("jq", "queries, filters, and transforms JSON data", "text", "query JSON", R_RO | R_TEXT | R_DSL, 0, DSL_JQ, [
        ("-r", "outputs raw unquoted strings", 0, 0, 0, ""),
        ("--raw-output", "outputs raw unquoted strings", 0, 0, 0, ""),
        ("-c", "outputs compact single-line JSON", 0, 0, 0, ""),
        ("-s", "reads all inputs into a single JSON array (slurp)", 0, 0, 0, ""),
        ("-e", "sets exit status based on output truthiness", 0, 0, 0, ""),
        ("--arg", "binds a string variable inside the filter", F_VAL, 0, 2, "var"),
    ])
    add("sort", "sorts lines of text", "text", "sort", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-r", "reverses sort order (descending)", 0, 0, 0, ""),
        ("-n", "sorts numerically rather than alphabetically", 0, 0, 0, ""),
        ("-h", "sorts human-readable sizes (e.g. 2K, 1G)", 0, 0, 0, ""),
        ("-u", "removes duplicate lines", 0, 0, 0, ""),
        ("-k", "sorts by a specific column/key", F_VAL, 0, 1, "key"),
        ("-t", "sets column delimiter", F_VAL, 0, 1, "delimiter"),
        ("-o", "writes sorted output directly to a file", F_VAL | F_PWRITE, 1, 1, "output_file"),
    ])
    add("uniq", "filters or counts adjacent duplicate lines", "text", "deduplicate", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-c", "prefixes each line with its occurrence count", 0, 0, 0, ""),
        ("-d", "prints only duplicated lines", 0, 0, 0, ""),
        ("-u", "prints only unique non-repeated lines", 0, 0, 0, ""),
        ("-i", "ignores case when comparing", 0, 0, 0, ""),
    ])
    add("head", "outputs the first part of files or input", "text", "take first lines", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-n", "limits output to N lines", F_VAL, 0, 1, "lines"),
        ("-c", "limits output to N bytes", F_VAL, 0, 1, "bytes"),
    ])
    add("tail", "outputs the last part of files or follows new lines", "text", "take last lines", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-n", "limits output to the last N lines", F_VAL, 0, 1, "lines"),
        ("-f", "continuously follows appended lines in real time", 0, 0, 0, ""),
        ("-F", "follows file even across log rotations", 0, 0, 0, ""),
    ])
    add("cut", "extracts selected columns or character ranges from each line", "text", "extract fields", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-d", "sets field delimiter character", F_VAL, 0, 1, "delimiter"),
        ("-f", "selects field numbers to print", F_VAL, 0, 1, "fields"),
        ("-c", "selects character positions", F_VAL, 0, 1, "chars"),
    ])
    add("tr", "translates, squeezes, or deletes characters", "text", "translate characters", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-d", "deletes matching characters", 0, 0, 0, ""),
        ("-s", "squeezes repeated characters into one", 0, 0, 0, ""),
        ("-c", "inverts the character set (complement)", 0, 0, 0, ""),
    ])
    add("wc", "counts lines, words, and bytes", "text", "count", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-l", "counts lines only", 0, 0, 0, ""),
        ("-w", "counts words only", 0, 0, 0, ""),
        ("-c", "counts bytes only", 0, 0, 0, ""),
    ])
    add("tee", "writes standard input to both stdout and one or more files", "filesystem", "write", R_WR, 1, DSL_NONE, [
        ("-a", "appends to files instead of overwriting them", 0, 0, 0, ""),
        ("--append", "appends to files instead of overwriting", 0, 0, 0, ""),
    ])

    # ---- Archives & compression ----
    add("tar", "creates, lists, or extracts tar archives", "archive", "archive", R_ARCH | R_WR, 1, DSL_TRANSFER, [
        ("-c", "creates a new archive", F_CREATE, 1, 0, ""),
        ("-x", "extracts files from an archive", F_EXTRACT | F_PWRITE, 1, 0, ""),
        ("-t", "lists archive contents without extracting", 0, 0, 0, ""),
        ("-z", "filters through gzip compression", F_COMP, 0, 0, ""),
        ("-j", "filters through bzip2 compression", F_COMP, 0, 0, ""),
        ("-J", "filters through xz compression", F_COMP, 0, 0, ""),
        ("--zstd", "filters through zstd compression", F_COMP, 0, 0, ""),
        ("-v", "lists processed files verbosely", 0, 0, 0, ""),
        ("-f", "specifies archive filename ('-' for stdin/stdout)", F_VAL, 0, 1, "archive_file"),
        ("-C", "changes into target directory before archiving/extracting", F_VAL | F_PWRITE, 1, 1, "target_dir"),
        ("--strip-components", "strips leading directory levels on extraction", F_VAL, 0, 1, "levels"),
        ("--checkpoint-action", "runs an action at archive checkpoints (exec= runs shell commands)", F_VAL | F_EXEC, 3, 1, "action"),
        ("--to-command", "pipes every extracted file into an external command", F_VAL | F_EXEC, 3, 1, "command"),
    ])
    add("unzip", "extracts or lists files in a ZIP archive", "archive", "extract", R_ARCH | R_WR, 1, DSL_NONE, [
        ("-d", "extracts into a target directory", F_VAL | F_PWRITE, 1, 1, "target_dir"),
        ("-l", "lists archive entries without extracting", 0, 0, 0, ""),
        ("-o", "overwrites existing files without prompting", F_FORCE, 1, 0, ""),
        ("-q", "operates quietly", F_SILENT, 0, 0, ""),
    ])
    add("zip", "packages and compresses files into a ZIP archive", "archive", "compress", R_ARCH | R_WR, 1, DSL_NONE, [
        ("-r", "recursively includes subdirectories", F_REC, 1, 0, ""),
        ("-e", "encrypts the archive with a password", 0, 1, 0, ""),
        ("-q", "operates quietly", F_SILENT, 0, 0, ""),
    ])

    # ---- Package managers ----
    for pm, desc in (
        ("apt", "manages Debian/Ubuntu system packages"),
        ("apt-get", "manages Debian/Ubuntu system packages (scripting interface)"),
        ("dnf", "manages Fedora/RHEL RPM packages"),
        ("yum", "manages RHEL/CentOS RPM packages"),
        ("zypper", "manages openSUSE RPM packages"),
        ("apk", "manages Alpine Linux packages"),
    ):
        add(pm, desc, "package", "manage packages", R_PKG | R_NFETCH | R_ADMIN, 2, DSL_NONE, [
            ("update", "refreshes local package repository indexes", F_SUB, 1, 0, ""),
            ("install", "downloads and installs packages and their dependencies", F_SUB | F_DOWN, 2, 0, ""),
            ("add", "downloads and installs packages", F_SUB | F_DOWN, 2, 0, ""),
            ("upgrade", "upgrades installed packages to newer versions", F_SUB | F_DOWN, 2, 0, ""),
            ("full-upgrade", "upgrades packages including adding/removing dependencies", F_SUB | F_DOWN, 2, 0, ""),
            ("dist-upgrade", "upgrades packages with conflict resolution", F_SUB | F_DOWN, 2, 0, ""),
            ("remove", "uninstalls specified packages", F_SUB | F_DEST, 2, 0, ""),
            ("purge", "uninstalls packages and deletes their config files", F_SUB | F_DEST, 2, 0, ""),
            ("autoremove", "removes unused dependency packages", F_SUB | F_DEST, 1, 0, ""),
            ("search", "searches available packages (read-only)", F_SUB, 0, 0, ""),
            ("show", "displays package metadata (read-only)", F_SUB, 0, 0, ""),
            ("list", "lists packages (read-only)", F_SUB, 0, 0, ""),
            ("-y", "automatically answers 'yes' to prompts", F_FORCE, 0, 0, ""),
            ("--yes", "automatically answers 'yes' to prompts", F_FORCE, 0, 0, ""),
            ("-o", "sets a package manager configuration option (watch for Pre-Invoke hooks)", F_VAL, 2, 1, "option"),
        ])
    add("dpkg", "installs, removes, or queries low-level Debian .deb packages", "package", "manage Debian package", R_PKG | R_ADMIN, 2, DSL_NONE, [
        ("-i", "installs a local .deb package file", F_VAL | F_PREAD, 2, 1, "deb_file"),
        ("--install", "installs a local .deb package file", F_VAL | F_PREAD, 2, 1, "deb_file"),
        ("-r", "removes an installed package", F_DEST, 2, 0, ""),
        ("-P", "purges a package and its config files", F_DEST, 2, 0, ""),
        ("-l", "lists installed packages (read-only)", 0, 0, 0, ""),
        ("-S", "finds which package owns a file (read-only)", 0, 0, 0, ""),
        ("-L", "lists files installed by a package (read-only)", 0, 0, 0, ""),
    ])
    add("pacman", "manages Arch Linux system packages", "package", "manage packages", R_PKG | R_NFETCH | R_ADMIN, 2, DSL_NONE, [
        ("-S", "syncs and installs packages from repositories", F_DOWN, 2, 0, ""),
        ("-Syu", "refreshes package databases and upgrades the entire system", F_DOWN, 2, 0, ""),
        ("-R", "removes installed packages", F_DEST, 2, 0, ""),
        ("-Rns", "removes packages along with unused dependencies and configs", F_DEST, 2, 0, ""),
        ("-Q", "queries locally installed packages (read-only)", 0, 0, 0, ""),
        ("--noconfirm", "bypasses interactive confirmation prompts", F_FORCE, 0, 0, ""),
    ])
    for lang_pm, desc in (
        ("pip", "installs or manages Python packages from PyPI or URLs"),
        ("pip3", "installs or manages Python 3 packages from PyPI or URLs"),
        ("uv", "manages Python environments and packages"),
        ("npm", "installs or runs Node.js packages and scripts"),
        ("npx", "downloads and executes a Node.js package binary immediately"),
        ("yarn", "manages Node.js project dependencies and scripts"),
        ("pnpm", "manages Node.js project dependencies and scripts"),
        ("cargo", "builds Rust projects and installs crates from crates.io"),
        ("gem", "installs or manages Ruby gems"),
        ("composer", "manages PHP dependencies"),
        ("flatpak", "installs and runs sandboxed Linux desktop applications"),
        ("snap", "installs and manages Snap packages"),
        ("brew", "installs and manages Homebrew packages"),
    ):
        add(lang_pm, desc, "package", "manage packages", R_PKG | R_NFETCH | R_WR, 1, DSL_NONE, [
            ("install", "downloads and installs packages (may run package build/install scripts)", F_SUB | F_DOWN, 2, 0, ""),
            ("add", "downloads and adds dependencies", F_SUB | F_DOWN, 2, 0, ""),
            ("uninstall", "removes installed packages", F_SUB | F_DEST, 1, 0, ""),
            ("remove", "removes installed packages", F_SUB | F_DEST, 1, 0, ""),
            ("update", "updates packages or package index", F_SUB | F_DOWN, 1, 0, ""),
            ("run", "executes a project script", F_SUB | F_EXEC, 1, 0, ""),
            ("build", "compiles/builds the project", F_SUB, 1, 0, ""),
            ("test", "runs test suite", F_SUB, 0, 0, ""),
            ("list", "lists installed packages (read-only)", F_SUB, 0, 0, ""),
            ("audit", "checks dependencies for known vulnerabilities", F_SUB, 0, 0, ""),
            ("-g", "installs globally across the system", F_PRIV, 2, 0, ""),
            ("--global", "installs globally across the system", F_PRIV, 2, 0, ""),
            ("--break-system-packages", "overrides PEP 668 protection to modify system Python", F_WEAK, 2, 0, ""),
            ("--trusted-host", "skips TLS validation for a specified package host", F_VAL | F_WEAK, 2, 1, "host"),
            ("--ignore-scripts", "disables preinstall/postinstall lifecycle scripts (safer)", 0, 0, 0, ""),
            ("-r", "installs dependencies listed in a requirements file", F_VAL | F_PREAD, 1, 1, "requirements_file"),
        ])

    # ---- VCS (Git) ----
    add("git", "manages Git source-code repositories", "vcs", "run Git", R_VCS | R_WR, 1, DSL_NONE, [
        ("clone", "downloads a remote Git repository to a local folder", F_SUB | F_DOWN, 1, 0, ""),
        ("pull", "fetches and merges remote commits into the current branch", F_SUB | F_DOWN, 1, 0, ""),
        ("push", "uploads local commits to a remote repository", F_SUB | F_UPLOAD, 1, 0, ""),
        ("fetch", "downloads remote refs without modifying working files", F_SUB | F_DOWN, 0, 0, ""),
        ("status", "shows working tree changes (read-only)", F_SUB, 0, 0, ""),
        ("log", "displays commit history (read-only)", F_SUB, 0, 0, ""),
        ("diff", "shows differences between commits or files (read-only)", F_SUB, 0, 0, ""),
        ("branch", "lists, creates, or deletes branches", F_SUB, 0, 0, ""),
        ("checkout", "switches branches or restores working tree files", F_SUB, 1, 0, ""),
        ("switch", "switches branches", F_SUB, 1, 0, ""),
        ("commit", "records staged changes into local repository history", F_SUB, 1, 0, ""),
        ("reset", "resets current HEAD and optionally discards local edits", F_SUB | F_DEST, 2, 0, ""),
        ("clean", "deletes untracked files from the working tree", F_SUB | F_DEST, 2, 0, ""),
        ("config", "reads or modifies Git configuration settings", F_SUB, 1, 0, ""),
        ("--hard", "permanently discards all uncommitted working-tree modifications", F_DEST | F_FORCE, 2, 0, ""),
        ("--force", "forces overwrite of remote history or local state", F_FORCE | F_DEST, 2, 0, ""),
        ("-f", "forces the operation without safety checks", F_FORCE | F_DEST, 2, 0, ""),
        ("-c", "injects a temporary Git config override (can set execution hooks)", F_VAL, 2, 1, "config_kv"),
        ("--global", "applies configuration to your global ~/.gitconfig", F_PWRITE, 2, 0, ""),
        ("--depth", "performs a shallow clone limited to N commits", F_VAL, 0, 1, "commits"),
    ])

    # ---- Containers & orchestration ----
    for ctool, desc in (
        ("docker", "builds, runs, and manages Linux containers"),
        ("podman", "builds, runs, and manages rootless or rootful containers"),
    ):
        add(ctool, desc, "container", "manage container", R_CONT | R_EXEC, 2, DSL_NONE, [
            ("run", "creates and starts a new container from an image", F_SUB | F_EXEC, 2, 0, ""),
            ("exec", "runs a command inside a running container", F_SUB | F_EXEC, 2, 0, ""),
            ("build", "builds a container image from a Dockerfile", F_SUB, 1, 0, ""),
            ("pull", "downloads a container image from a registry", F_SUB | F_DOWN, 1, 0, ""),
            ("ps", "lists running containers (read-only)", F_SUB, 0, 0, ""),
            ("images", "lists local container images (read-only)", F_SUB, 0, 0, ""),
            ("logs", "views container logs (read-only)", F_SUB, 0, 0, ""),
            ("inspect", "prints container/image JSON metadata (read-only)", F_SUB, 0, 0, ""),
            ("rm", "deletes stopped containers", F_SUB | F_DEST, 1, 0, ""),
            ("rmi", "deletes local images", F_SUB | F_DEST, 1, 0, ""),
            ("stop", "stops running containers", F_SUB, 1, 0, ""),
            ("--privileged", "grants the container full host kernel & device privileges (container-escape risk)", F_PRIV | F_WEAK, 4, 0, ""),
            ("-v", "bind-mounts a host path or volume into the container", F_VAL, 2, 1, "volume"),
            ("--volume", "bind-mounts a host path or volume into the container", F_VAL, 2, 1, "volume"),
            ("--mount", "attaches a filesystem mount into the container", F_VAL, 2, 1, "mount"),
            ("--cap-add", "adds Linux kernel capabilities to the container", F_VAL | F_PRIV, 3, 1, "capability"),
            ("--network", "configures container networking ('host' shares host network stack)", F_VAL, 1, 1, "network"),
            ("--pid", "configures PID namespace ('host' exposes all host processes)", F_VAL, 2, 1, "pid_ns"),
            ("-d", "runs container detached in the background", 0, 0, 0, ""),
            ("--rm", "automatically deletes the container when it exits", 0, 0, 0, ""),
            ("-p", "publishes a container port to the host", F_VAL, 1, 1, "port_map"),
            ("-e", "sets an environment variable inside the container", F_VAL, 0, 1, "env_var"),
            ("-it", "attaches an interactive terminal", 0, 0, 0, ""),
        ])
    add("kubectl", "controls Kubernetes clusters and workloads", "container", "manage Kubernetes", R_CONT | R_NFETCH | R_NSEND, 2, DSL_NONE, [
        ("get", "lists Kubernetes resources (read-only)", F_SUB, 0, 0, ""),
        ("describe", "shows detailed Kubernetes resource status (read-only)", F_SUB, 0, 0, ""),
        ("logs", "fetches pod logs (read-only)", F_SUB, 0, 0, ""),
        ("apply", "creates or updates cluster resources from manifests", F_SUB, 2, 0, ""),
        ("delete", "deletes Kubernetes resources", F_SUB | F_DEST, 3, 0, ""),
        ("exec", "executes a command inside a pod container", F_SUB | F_EXEC, 2, 0, ""),
        ("-n", "targets a specific Kubernetes namespace", F_VAL, 0, 1, "namespace"),
        ("-f", "reads resource manifests from a file or URL", F_VAL, 1, 1, "manifest"),
    ])

    # ---- System, services, firewall, privilege, crypto ----
    add("sudo", "executes a command with administrator (root) privileges", "security", "run as administrator", R_PRIV | R_EXEC, 2, DSL_NONE, [
        ("-u", "runs the command as a different target user", F_VAL | F_PRIV, 2, 1, "user"),
        ("-i", "starts an interactive root login shell", F_PRIV, 2, 0, ""),
        ("-s", "runs a root shell", F_PRIV, 2, 0, ""),
        ("-E", "preserves your current environment variables into the root process", F_WEAK | F_PRIV, 2, 0, ""),
        ("-n", "fails immediately instead of prompting for a password", 0, 0, 0, ""),
        ("-k", "invalidates cached sudo credentials", 0, 0, 0, ""),
    ])
    add("systemctl", "controls systemd services, units, and boot targets", "system", "manage service", R_ADMIN | R_PERSIST, 2, DSL_NONE, [
        ("status", "shows service status and recent logs (read-only)", F_SUB, 0, 0, ""),
        ("is-active", "checks whether a unit is running (read-only)", F_SUB, 0, 0, ""),
        ("list-units", "lists loaded systemd units (read-only)", F_SUB, 0, 0, ""),
        ("start", "starts a service immediately", F_SUB, 2, 0, ""),
        ("stop", "stops a running service", F_SUB, 2, 0, ""),
        ("restart", "restarts a service", F_SUB, 2, 0, ""),
        ("reload", "reloads a service configuration without stopping it", F_SUB, 1, 0, ""),
        ("enable", "enables a unit to start automatically on boot", F_SUB, 2, 0, ""),
        ("disable", "prevents a unit from starting automatically on boot", F_SUB, 2, 0, ""),
        ("mask", "completely blocks a unit from being started", F_SUB | F_DEST, 2, 0, ""),
        ("daemon-reload", "reloads modified unit files from disk", F_SUB, 1, 0, ""),
        ("--user", "operates on your personal user systemd instance instead of system-wide", 0, 0, 0, ""),
        ("--now", "also starts or stops the unit immediately", 0, 1, 0, ""),
    ])
    add("crontab", "views or edits recurring scheduled cron jobs", "system", "manage cron", R_PERSIST, 2, DSL_CRON, [
        ("-l", "lists current scheduled cron jobs (read-only)", 0, 0, 0, ""),
        ("-e", "opens your crontab in an editor", 0, 2, 0, ""),
        ("-r", "deletes your entire crontab schedule", F_DEST, 3, 0, ""),
        ("-u", "targets another user's crontab", F_VAL | F_PRIV, 3, 1, "user"),
    ])
    for fw, desc in (
        ("iptables", "configures Linux IPv4 packet-filtering and NAT rules"),
        ("ip6tables", "configures Linux IPv6 packet-filtering rules"),
        ("nft", "configures Linux nftables firewall tables and rules"),
        ("ufw", "manages the Uncomplicated Firewall (UFW)"),
        ("firewall-cmd", "manages firewalld zones and rules"),
    ):
        add(fw, desc, "security", "configure firewall", R_ADMIN | R_PRIV | R_DSL, 2, DSL_FIREWALL, [
            ("-F", "flushes (clears) all firewall rules in a chain", F_DEST | F_WEAK, 3, 0, ""),
            ("-A", "appends a firewall rule to a chain", F_VAL, 2, 1, "chain"),
            ("-I", "inserts a firewall rule into a chain", F_VAL, 2, 1, "chain"),
            ("-D", "deletes a firewall rule from a chain", F_VAL, 2, 1, "chain"),
            ("-L", "lists active firewall rules (read-only)", 0, 0, 0, ""),
            ("-P", "sets default chain policy", F_VAL, 3, 1, "chain"),
            ("allow", "opens a firewall rule allowing traffic", F_SUB, 2, 0, ""),
            ("deny", "blocks matching network traffic", F_SUB, 1, 0, ""),
            ("disable", "turns off the firewall completely", F_SUB | F_WEAK, 3, 0, ""),
            ("status", "shows current firewall status (read-only)", F_SUB, 0, 0, ""),
        ])
    add("openssl", "runs cryptographic, TLS, certificate, and encoding operations", "crypto", "run OpenSSL", R_CRYPTO | R_DSL, 1, DSL_OPENSSL, [
        ("s_client", "opens an interactive TLS/SSL network connection", F_SUB, 2, 0, ""),
        ("enc", "encrypts or decrypts data using a symmetric cipher", F_SUB, 1, 0, ""),
        ("req", "creates or inspects X.509 certificate signing requests", F_SUB, 1, 0, ""),
        ("x509", "displays, converts, or signs X.509 certificates", F_SUB, 0, 0, ""),
        ("dgst", "computes cryptographic hashes or verifies signatures", F_SUB, 0, 0, ""),
        ("rand", "generates cryptographically strong random bytes", F_SUB, 0, 0, ""),
        ("genrsa", "generates an RSA private key", F_SUB, 1, 0, ""),
        ("genpkey", "generates a private cryptographic key", F_SUB, 1, 0, ""),
        ("-d", "decrypts input data", F_DECOMP, 1, 0, ""),
        ("-base64", "uses Base64 encoding/decoding", 0, 0, 0, ""),
        ("-in", "reads input from a file", F_VAL | F_PREAD, 0, 1, "input_file"),
        ("-out", "writes output to a file", F_VAL | F_PWRITE, 1, 1, "output_file"),
        ("-connect", "connects to a remote host:port", F_VAL, 2, 1, "host_port"),
    ])
    add("gpg", "encrypts, decrypts, signs, and verifies files with OpenPGP", "crypto", "run GPG", R_CRYPTO | R_CRED, 1, DSL_NONE, [
        ("--verify", "verifies a cryptographic OpenPGP signature", 0, 0, 0, ""),
        ("--decrypt", "decrypts OpenPGP-encrypted data", F_DECOMP, 1, 0, ""),
        ("-d", "decrypts OpenPGP-encrypted data", F_DECOMP, 1, 0, ""),
        ("--dearmor", "converts ASCII-armored OpenPGP key/signature to binary format", 0, 1, 0, ""),
        ("--import", "imports a public or private key into your keyring", 0, 2, 0, ""),
        ("-o", "writes output to a file", F_VAL | F_PWRITE, 1, 1, "output_file"),
        ("--output", "writes output to a file", F_VAL | F_PWRITE, 1, 1, "output_file"),
    ])
    add("gpg2", "encrypts, decrypts, signs, and verifies files with OpenPGP", "crypto", "run GPG", R_CRYPTO | R_CRED, 1, DSL_NONE, [
        ("--verify", "verifies an OpenPGP signature", 0, 0, 0, ""),
        ("--dearmor", "converts ASCII-armored key to binary", 0, 1, 0, ""),
        ("-o", "writes output to a file", F_VAL | F_PWRITE, 1, 1, "output_file"),
    ])

    # ---- Interpreters & execution wrappers ----
    for py in ("python", "python2", "python3"):
        add(py, "runs Python code, scripts, or library modules", "interpreter", "run Python", R_EXEC | R_DSL, 1, DSL_INTERP, [
            ("-c", "executes an inline Python code string", F_VAL | F_EXEC, 2, 1, "script"),
            ("-m", "runs an installed Python library module", F_VAL, 1, 1, "module"),
            ("-I", "runs in isolated mode ignoring user site and PYTHONPATH", 0, 0, 0, ""),
            ("-B", "skips writing .pyc bytecode files", 0, 0, 0, ""),
        ])
    for interp, lang, flag in (
        ("node", "JavaScript (Node.js)", "-e"),
        ("nodejs", "JavaScript (Node.js)", "-e"),
        ("perl", "Perl", "-e"),
        ("ruby", "Ruby", "-e"),
        ("php", "PHP", "-r"),
        ("lua", "Lua", "-e"),
        ("luajit", "LuaJIT", "-e"),
        ("deno", "TypeScript/JavaScript (Deno)", "eval"),
        ("bun", "JavaScript/TypeScript (Bun)", "-e"),
    ):
        add(interp, f"runs {lang} code or scripts", "interpreter", f"run {lang}", R_EXEC | R_DSL, 1, DSL_INTERP, [
            (flag, f"executes inline {lang} code", F_VAL | F_EXEC, 2, 1, "script"),
            ("--eval", f"executes inline {lang} code", F_VAL | F_EXEC, 2, 1, "script"),
        ])
    for sh in ("sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "fish"):
        add(sh, f"runs shell commands or scripts using {sh}", "shell", f"run {sh}", R_EXEC, 1, DSL_NONE, [
            ("-c", "executes a command string directly", F_VAL | F_EXEC, 2, 1, "command"),
            ("-s", "reads commands to execute from standard input", F_EXEC, 2, 0, ""),
            ("-e", "stops immediately if a command fails", 0, 0, 0, ""),
            ("-x", "prints each command before executing it (debug trace)", 0, 0, 0, ""),
            ("-l", "starts as a login shell loading startup profiles", 0, 0, 0, ""),
        ])
    for wrap, desc, role_extra in (
        ("env", "runs a command with a modified environment", 0),
        ("nohup", "runs a command immune to terminal hangup signals", 0),
        ("timeout", "runs a command with a strict time limit", 0),
        ("watch", "repeatedly runs a command at fixed intervals and shows output", 0),
        ("setsid", "runs a command detached in a new session", 0),
        ("nice", "runs a command with adjusted CPU scheduling priority", 0),
        ("ionice", "runs a command with adjusted disk I/O priority", 0),
        ("stdbuf", "runs a command with altered stdio buffering", 0),
        ("taskset", "runs a command pinned to specific CPU cores", 0),
        ("chrt", "runs a command with real-time scheduling attributes", 0),
        ("numactl", "runs a command with NUMA memory/CPU policy", 0),
        ("flock", "acquires a file lock and runs a command", 0),
        ("script", "records a terminal session or runs a command in a PTY", 0),
        ("strace", "traces system calls made by a command", 0),
        ("ltrace", "traces shared-library calls made by a command", 0),
        ("systemd-run", "runs a command inside a transient systemd service/scope", R_ADMIN),
        ("nsenter", "runs a command inside another process's Linux namespaces", R_PRIV | R_KERN),
        ("unshare", "runs a command in newly isolated Linux namespaces", R_KERN),
        ("chroot", "runs a command with a different root filesystem directory", R_PRIV | R_ADMIN),
        ("pkexec", "runs a command as another user via Polkit authorization", R_PRIV),
        ("doas", "runs a command as administrator (OpenBSD doas)", R_PRIV),
        ("su", "switches user identity and starts a shell or command", R_PRIV),
    ):
        add(wrap, desc, "shell", "run", R_EXEC | role_extra, 2 if role_extra & R_PRIV else 1, DSL_NONE, [
            ("-c", "specifies a shell command string to run", F_VAL | F_EXEC, 2, 1, "command"),
            ("-S", "splits a single argument string into command and options", F_VAL | F_EXEC, 2, 1, "command"),
            ("-n", "sets repeat interval", F_VAL, 0, 1, "interval"),
            ("--user", "runs under your user systemd manager", 0, 0, 0, ""),
        ])

    return cmds


# Concise curated catalog covering 280+ additional standard Linux, DevOps, DB, Cloud,
# Kernel, Media, Disk, Build, and Security utilities (zero-copy mmap compiled!).
_EXTRA_COMMANDS: tuple[tuple[str, str, str, str, int, int], ...] = (
    # Filesystem & viewing (read-only)
    ("ls", "lists directory contents", "filesystem", "list", R_RO, 0),
    ("ll", "lists directory contents in long format", "filesystem", "list", R_RO, 0),
    ("la", "lists all directory contents including hidden files", "filesystem", "list", R_RO, 0),
    ("dir", "lists directory contents", "filesystem", "list", R_RO, 0),
    ("vdir", "lists directory contents verbosely", "filesystem", "list", R_RO, 0),
    ("tree", "displays directories and files as an indented tree", "filesystem", "display tree", R_RO, 0),
    ("pwd", "prints the current working directory path", "filesystem", "show", R_RO, 0),
    ("cd", "changes the shell's current working directory", "filesystem", "change directory", R_RO, 0),
    ("pushd", "pushes a directory onto the directory stack and switches to it", "filesystem", "change directory", R_RO, 0),
    ("popd", "returns to the previous directory on the stack", "filesystem", "change directory", R_RO, 0),
    ("cat", "reads and concatenates file contents to output", "filesystem", "read", R_RO, 0),
    ("tac", "outputs file lines in reverse order", "text", "reverse lines", R_RO | R_TEXT, 0),
    ("bat", "displays files with syntax highlighting", "filesystem", "display", R_RO, 0),
    ("less", "views file contents interactively one page at a time", "filesystem", "view", R_RO, 0),
    ("more", "views file contents one screen at a time", "filesystem", "view", R_RO, 0),
    ("stat", "displays detailed file metadata and permissions", "filesystem", "inspect metadata", R_RO, 0),
    ("file", "determines file type by inspecting magic bytes", "filesystem", "identify file type", R_RO, 0),
    ("readlink", "resolves symbolic link targets", "filesystem", "resolve link", R_RO, 0),
    ("realpath", "prints the canonical absolute path of a file", "filesystem", "resolve path", R_RO, 0),
    ("basename", "strips directory path to return a filename", "filesystem", "extract filename", R_RO, 0),
    ("dirname", "strips filename to return its parent directory", "filesystem", "extract directory", R_RO, 0),
    ("which", "locates the executable path for a command in PATH", "shell", "locate command", R_RO, 0),
    ("whereis", "locates binaries, sources, and manpages for a command", "shell", "locate command", R_RO, 0),
    ("type", "shows how the shell resolves a command (alias, builtin, or binary)", "shell", "inspect command", R_RO, 0),
    ("locate", "finds files quickly using a prebuilt filename index", "filesystem", "search", R_RO, 0),
    ("fd", "searches for files and directories quickly", "filesystem", "search", R_RO, 0),
    ("du", "calculates disk space used by files and folders", "filesystem", "measure disk usage", R_RO, 0),
    ("df", "reports free and used filesystem disk space", "filesystem", "check disk space", R_RO, 0),
    ("diff", "compares two files or directories line by line", "text", "compare", R_RO | R_TEXT, 0),
    ("cmp", "compares two files byte by byte", "filesystem", "compare", R_RO, 0),
    ("comm", "compares two sorted files line by line", "text", "compare", R_RO | R_TEXT, 0),
    ("strings", "extracts printable ASCII strings from binary files", "filesystem", "extract strings", R_RO, 0),
    ("hexdump", "displays file contents in hexadecimal and ASCII", "filesystem", "inspect bytes", R_RO, 0),
    ("xxd", "creates a hex dump or reverses hex back into binary bytes", "text", "convert hex", R_RO | R_TEXT, 0),
    ("od", "dumps files in octal, hex, or other formats", "text", "dump bytes", R_RO | R_TEXT, 0),
    ("touch", "creates empty files or updates modification timestamps", "filesystem", "create or touch", R_WR, 1),
    ("rmdir", "removes empty directories", "filesystem", "remove", R_WR, 1),
    ("mktemp", "creates a unique temporary file or directory", "filesystem", "create temp file", R_WR, 1),
    ("mkfifo", "creates a named pipe (FIFO) special file", "filesystem", "create FIFO pipe", R_WR, 2),
    ("mknod", "creates block, character, or FIFO special device files", "filesystem", "create device node", R_WR | R_PRIV, 3),
    ("chgrp", "changes group ownership of files", "security", "change group", R_WR, 1),
    ("chattr", "modifies extended Linux filesystem attributes (such as immutable +i)", "security", "change attributes", R_WR | R_ADMIN, 2),
    ("lsattr", "lists extended Linux filesystem attributes", "filesystem", "list attributes", R_RO, 0),
    ("setfacl", "modifies filesystem Access Control Lists (ACLs)", "security", "modify ACL", R_WR | R_PRIV, 2),
    ("getfacl", "displays filesystem Access Control Lists (ACLs)", "filesystem", "inspect ACL", R_RO, 0),
    ("setcap", "assigns Linux kernel capabilities to an executable binary", "security", "grant capability", R_PRIV | R_ADMIN, 3),
    ("getcap", "displays Linux kernel capabilities set on files", "security", "inspect capabilities", R_RO, 0),
    ("patch", "applies a diff patch file to update source files", "filesystem", "apply patch", R_WR, 1),
    ("split", "splits a file into smaller pieces", "filesystem", "split", R_WR, 1),
    ("csplit", "splits a file into sections by context patterns", "filesystem", "split", R_WR, 1),
    # Text & encoding
    ("echo", "outputs text to standard output", "text", "print", R_RO | R_TEXT, 0),
    ("printf", "formats and outputs text or byte escapes", "text", "format and print", R_RO | R_TEXT, 0),
    ("egrep", "searches text using extended regular expressions", "text", "search", R_RO | R_TEXT, 0),
    ("fgrep", "searches text for fixed literal strings", "text", "search", R_RO | R_TEXT, 0),
    ("ag", "searches source code recursively (The Silver Searcher)", "text", "search", R_RO | R_TEXT, 0),
    ("mawk", "processes structured text columns with mawk", "text", "process", R_TEXT | R_DSL, 0),
    ("nawk", "processes structured text columns with nawk", "text", "process", R_TEXT | R_DSL, 0),
    ("yq", "queries and transforms YAML, JSON, and TOML files", "text", "query YAML", R_RO | R_TEXT, 0),
    ("xmllint", "validates and queries XML documents", "text", "inspect XML", R_RO | R_TEXT, 0),
    ("base64", "encodes or decodes Base64 data", "text", "encode or decode Base64", R_RO | R_TEXT, 0),
    ("base32", "encodes or decodes Base32 data", "text", "encode or decode Base32", R_RO | R_TEXT, 0),
    ("basenc", "encodes or decodes data in various text alphabets", "text", "encode or decode", R_RO | R_TEXT, 0),
    ("uudecode", "decodes uuencoded data back to binary", "text", "decode", R_TEXT, 1),
    ("uuencode", "encodes binary data into ASCII text", "text", "encode", R_RO | R_TEXT, 0),
    ("rev", "reverses the characters of every line", "text", "reverse text", R_RO | R_TEXT, 0),
    ("paste", "merges corresponding lines of files side by side", "text", "merge lines", R_RO | R_TEXT, 0),
    ("join", "joins lines of two sorted files on a common key field", "text", "join lines", R_RO | R_TEXT, 0),
    ("fold", "wraps lines to a fixed column width", "text", "wrap lines", R_RO | R_TEXT, 0),
    ("fmt", "reformats text paragraphs", "text", "format text", R_RO | R_TEXT, 0),
    ("nl", "numbers lines of text", "text", "number lines", R_RO | R_TEXT, 0),
    ("column", "formats input into aligned columns or tables", "text", "format columns", R_RO | R_TEXT, 0),
    ("expand", "converts tabs to spaces", "text", "convert tabs", R_RO | R_TEXT, 0),
    ("unexpand", "converts spaces to tabs", "text", "convert spaces", R_RO | R_TEXT, 0),
    ("iconv", "converts text between character encodings", "text", "convert encoding", R_RO | R_TEXT, 0),
    ("dos2unix", "converts Windows CRLF line endings to Unix LF", "text", "convert line endings", R_WR, 1),
    ("envsubst", "substitutes environment variable values in text", "text", "substitute variables", R_RO | R_TEXT, 0),
    ("seq", "prints a sequence of numbers", "text", "generate sequence", R_RO, 0),
    ("expr", "evaluates arithmetic or string expressions", "text", "evaluate expression", R_RO, 0),
    ("bc", "runs an arbitrary-precision calculator", "text", "calculate", R_RO, 0),
    ("dc", "runs a reverse-polish calculator", "text", "calculate", R_RO, 0),
    ("yes", "repeatedly outputs a string until stopped", "text", "repeat output", R_RO, 0),
    # Compression & hashing
    ("gzip", "compresses or decompresses .gz files", "archive", "compress", R_ARCH | R_WR, 1),
    ("gunzip", "decompresses .gz files", "archive", "decompress", R_ARCH | R_WR, 1),
    ("zcat", "decompresses and prints .gz files to stdout", "archive", "decompress", R_ARCH | R_RO, 0),
    ("bzip2", "compresses or decompresses .bz2 files", "archive", "compress", R_ARCH | R_WR, 1),
    ("bunzip2", "decompresses .bz2 files", "archive", "decompress", R_ARCH | R_WR, 1),
    ("bzcat", "decompresses and prints .bz2 files to stdout", "archive", "decompress", R_ARCH | R_RO, 0),
    ("xz", "compresses or decompresses .xz files", "archive", "compress", R_ARCH | R_WR, 1),
    ("unxz", "decompresses .xz files", "archive", "decompress", R_ARCH | R_WR, 1),
    ("xzcat", "decompresses and prints .xz files to stdout", "archive", "decompress", R_ARCH | R_RO, 0),
    ("lzma", "compresses or decompresses .lzma files", "archive", "compress", R_ARCH | R_WR, 1),
    ("zstd", "compresses or decompresses .zst files using Zstandard", "archive", "compress", R_ARCH | R_WR, 1),
    ("unzstd", "decompresses .zst files", "archive", "decompress", R_ARCH | R_WR, 1),
    ("7z", "creates or extracts 7-Zip and multi-format archives", "archive", "archive", R_ARCH | R_WR, 1),
    ("cpio", "copies files into or out of cpio archives", "archive", "archive", R_ARCH | R_WR, 1),
    ("ar", "creates, modifies, or extracts static archives and .deb containers", "archive", "archive", R_ARCH | R_WR, 1),
    ("sha256sum", "computes or verifies SHA-256 file checksums", "crypto", "verify SHA-256", R_RO | R_CRYPTO, 0),
    ("sha512sum", "computes or verifies SHA-512 file checksums", "crypto", "verify SHA-512", R_RO | R_CRYPTO, 0),
    ("sha1sum", "computes or verifies SHA-1 file checksums", "crypto", "verify SHA-1", R_RO | R_CRYPTO, 0),
    ("md5sum", "computes or verifies MD5 file checksums", "crypto", "verify MD5", R_RO | R_CRYPTO, 0),
    ("b2sum", "computes or verifies BLAKE2 file checksums", "crypto", "verify BLAKE2", R_RO | R_CRYPTO, 0),
    ("cksum", "computes CRC checksums of files", "crypto", "checksum", R_RO, 0),
    ("age", "encrypts or decrypts files using modern age encryption", "crypto", "encrypt or decrypt", R_CRYPTO, 1),
    ("minisign", "signs or verifies files using Ed25519 minisign keys", "crypto", "verify signature", R_CRYPTO, 0),
    ("cosign", "signs or verifies container images and Sigstore blobs", "crypto", "verify Sigstore", R_CRYPTO, 0),
    # Networking & DNS
    ("ping", "sends ICMP echo packets to test host reachability", "network", "ping", R_RO | R_NSEND, 0),
    ("ping6", "sends IPv6 ICMP echo packets to test reachability", "network", "ping", R_RO | R_NSEND, 0),
    ("traceroute", "traces the network route packets take to a host", "network", "trace route", R_RO, 0),
    ("mtr", "combines ping and traceroute network diagnostics", "network", "diagnose network", R_RO, 0),
    ("dig", "queries DNS records for a domain", "network", "query DNS", R_RO, 0),
    ("nslookup", "queries DNS servers for hostname or IP lookups", "network", "query DNS", R_RO, 0),
    ("host", "performs DNS lookups", "network", "query DNS", R_RO, 0),
    ("whois", "queries domain registration ownership records", "network", "query WHOIS", R_RO, 0),
    ("ss", "displays active Linux network sockets and listening ports", "network", "inspect sockets", R_RO, 0),
    ("netstat", "displays network connections and routing tables", "network", "inspect connections", R_RO, 0),
    ("ip", "inspects or configures Linux network interfaces and routes", "network", "inspect or configure network", R_ADMIN, 1),
    ("ifconfig", "inspects or configures network interfaces", "network", "configure interface", R_ADMIN, 1),
    ("route", "views or modifies the IP routing table", "network", "manage routes", R_ADMIN, 1),
    ("arp", "displays or modifies the ARP neighbor cache", "network", "inspect ARP", R_RO, 0),
    ("nmcli", "controls NetworkManager connections and Wi-Fi", "network", "manage network", R_ADMIN, 1),
    ("iwconfig", "configures wireless network interfaces", "network", "configure Wi-Fi", R_ADMIN, 1),
    ("ethtool", "queries or changes Ethernet device settings", "network", "configure Ethernet", R_ADMIN, 1),
    ("tcpdump", "captures and inspects live network packets", "network", "capture packets", R_PRIV | R_ADMIN, 2),
    ("tshark", "captures and analyzes network protocol traffic", "network", "capture packets", R_PRIV | R_ADMIN, 2),
    ("nmap", "scans network hosts and open ports", "network", "scan network", R_NSEND, 2),
    ("sftp", "transfers files interactively over SSH", "network", "transfer over SFTP", R_NFETCH | R_NSEND, 1),
    ("ftp", "transfers files over unencrypted FTP", "network", "transfer over FTP", R_NFETCH | R_NSEND, 2),
    ("tftp", "transfers files over trivial unencrypted TFTP", "network", "transfer over TFTP", R_NFETCH | R_NSEND, 2),
    ("telnet", "opens an unencrypted remote TCP terminal connection", "network", "connect via telnet", R_NSEND, 2),
    ("netcat", "opens raw TCP/UDP network connections or listeners", "network", "connect", R_NSEND | R_NLISTEN, 2),
    ("http", "sends HTTP requests (HTTPie client)", "network", "send HTTP request", R_NFETCH | R_NSEND, 1),
    ("fetch", "downloads files from a remote URL", "network", "download", R_NFETCH, 1),
    ("lwp-download", "downloads a remote URL using Perl LWP", "network", "download", R_NFETCH, 1),
    ("ssh-keygen", "generates, converts, or manages SSH cryptographic keys", "crypto", "manage SSH keys", R_CRYPTO | R_CRED, 1),
    ("ssh-add", "adds SSH private keys to the authentication agent", "crypto", "load SSH key", R_CRED, 1),
    ("ssh-agent", "starts an agent holding decrypted SSH keys in memory", "crypto", "start SSH agent", R_CRED, 1),
    ("ssh-copy-id", "installs your public SSH key into a remote server's authorized_keys", "network", "install SSH key", R_NSEND | R_PERSIST, 2),
    ("wg", "inspects or configures WireGuard VPN interfaces", "network", "configure WireGuard", R_ADMIN | R_CRYPTO, 2),
    ("wg-quick", "brings WireGuard VPN tunnels up or down", "network", "toggle WireGuard", R_ADMIN | R_PRIV, 2),
    ("tailscale", "manages Tailscale mesh VPN connections", "network", "manage Tailscale", R_ADMIN, 1),
    # System, hardware, processes, logs
    ("ps", "lists currently running processes", "process", "list processes", R_RO, 0),
    ("pgrep", "finds process IDs matching a name or pattern", "process", "find processes", R_RO, 0),
    ("pidof", "finds the process ID of a running program", "process", "find PID", R_RO, 0),
    ("top", "displays real-time process CPU and memory usage", "process", "monitor processes", R_RO, 0),
    ("htop", "displays an interactive real-time process monitor", "process", "monitor processes", R_RO, 0),
    ("btop", "displays an interactive resource and process monitor", "process", "monitor resources", R_RO, 0),
    ("lsof", "lists open files and network sockets held by processes", "process", "list open files", R_RO, 0),
    ("fuser", "identifies processes using specific files or sockets", "process", "identify file users", R_RO, 0),
    ("kill", "sends a signal (default terminate) to processes by PID", "process", "signal process", R_ADMIN, 2),
    ("pkill", "sends a termination signal to processes matching a name", "process", "terminate processes", R_ADMIN, 2),
    ("killall", "terminates all processes matching a given name", "process", "terminate processes", R_ADMIN, 2),
    ("renice", "alters CPU scheduling priority of running processes", "process", "adjust priority", R_ADMIN, 1),
    ("uname", "prints Linux kernel and CPU architecture details", "system", "show OS info", R_RO, 0),
    ("arch", "prints machine hardware architecture", "system", "show architecture", R_RO, 0),
    ("hostname", "prints or sets the system hostname", "system", "show hostname", R_RO, 0),
    ("hostnamectl", "queries or changes the system hostname", "system", "manage hostname", R_RO, 0),
    ("id", "prints your user ID, group ID, and group memberships", "system", "show identity", R_RO, 0),
    ("whoami", "prints your effective username", "system", "show username", R_RO, 0),
    ("who", "shows currently logged-in users", "system", "list logged-in users", R_RO, 0),
    ("w", "shows logged-in users and their current activity", "system", "show user activity", R_RO, 0),
    ("users", "prints usernames currently logged in", "system", "list users", R_RO, 0),
    ("groups", "prints groups a user belongs to", "system", "list groups", R_RO, 0),
    ("last", "displays recent user login history", "system", "show login history", R_RO, 0),
    ("uptime", "shows how long the system has been running and load averages", "system", "show uptime", R_RO, 0),
    ("date", "displays or sets the system date and time", "system", "show date", R_RO, 0),
    ("timedatectl", "queries or configures system clock and timezone", "system", "manage time", R_RO, 0),
    ("free", "displays available and used RAM and swap memory", "system", "check memory", R_RO, 0),
    ("vmstat", "reports virtual memory, CPU, and I/O statistics", "system", "check system stats", R_RO, 0),
    ("iostat", "reports CPU and disk I/O throughput statistics", "system", "check I/O stats", R_RO, 0),
    ("lscpu", "displays CPU architecture and core information", "system", "inspect CPU", R_RO, 0),
    ("lsblk", "lists storage block devices and partitions", "disk", "list block devices", R_RO, 0),
    ("blkid", "prints block device UUIDs and filesystem types", "disk", "inspect block IDs", R_RO, 0),
    ("lspci", "lists connected PCI hardware devices", "system", "list PCI devices", R_RO, 0),
    ("lsusb", "lists connected USB devices", "system", "list USB devices", R_RO, 0),
    ("lsmod", "lists currently loaded Linux kernel modules", "kernel", "list kernel modules", R_RO, 0),
    ("dmesg", "displays Linux kernel ring-buffer messages", "kernel", "read kernel log", R_RO, 0),
    ("journalctl", "queries systemd system and service logs", "system", "view logs", R_RO, 0),
    ("service", "starts, stops, or checks SysV/systemd services", "system", "manage service", R_ADMIN, 2),
    ("loginctl", "inspects or controls systemd login sessions", "system", "manage sessions", R_ADMIN, 1),
    ("sysctl", "reads or modifies live Linux kernel parameters", "kernel", "configure kernel", R_KERN | R_ADMIN, 2),
    ("modprobe", "loads or removes Linux kernel modules", "kernel", "load kernel module", R_KERN | R_PRIV, 3),
    ("insmod", "directly inserts a raw .ko module into the Linux kernel", "kernel", "insert kernel module", R_KERN | R_PRIV, 4),
    ("rmmod", "unloads a module from the Linux kernel", "kernel", "unload kernel module", R_KERN | R_PRIV, 3),
    ("bpftool", "inspects, loads, or attaches kernel eBPF programs", "kernel", "manage eBPF", R_KERN | R_PRIV, 3),
    ("mount", "attaches a filesystem to the directory tree", "disk", "mount filesystem", R_ADMIN | R_PRIV, 2),
    ("umount", "detaches a mounted filesystem", "disk", "unmount filesystem", R_ADMIN | R_PRIV, 2),
    ("fdisk", "views or edits disk partition tables", "disk", "partition disk", R_DEST | R_PRIV, 3),
    ("parted", "creates, resizes, or deletes disk partitions", "disk", "partition disk", R_DEST | R_PRIV, 3),
    ("mkfs", "formats a block device with a new filesystem (erases all data)", "disk", "format disk", R_DEST | R_PRIV, 4),
    ("mkfs.ext4", "formats a device as ext4 (erases all existing data)", "disk", "format ext4", R_DEST | R_PRIV, 4),
    ("mkfs.xfs", "formats a device as XFS (erases all existing data)", "disk", "format XFS", R_DEST | R_PRIV, 4),
    ("mkfs.btrfs", "formats a device as Btrfs (erases all existing data)", "disk", "format Btrfs", R_DEST | R_PRIV, 4),
    ("mkfs.vfat", "formats a device as FAT (erases all existing data)", "disk", "format FAT", R_DEST | R_PRIV, 4),
    ("wipefs", "wipes filesystem and partition-table signatures from a disk", "disk", "wipe disk signatures", R_DEST | R_PRIV, 4),
    ("blkdiscard", "discards all data sectors on an SSD/NVMe block device", "disk", "discard disk sectors", R_DEST | R_PRIV, 4),
    ("fsck", "checks and repairs Linux filesystems", "disk", "check filesystem", R_ADMIN | R_PRIV, 2),
    ("btrfs", "manages Btrfs filesystems and snapshots", "disk", "manage Btrfs", R_ADMIN, 2),
    ("zfs", "manages ZFS datasets and snapshots", "disk", "manage ZFS", R_ADMIN, 2),
    ("cryptsetup", "manages LUKS/dm-crypt disk encryption volumes", "disk", "manage disk encryption", R_CRYPTO | R_PRIV, 2),
    ("reboot", "restarts the computer", "system", "reboot", R_ADMIN | R_PRIV, 2),
    ("shutdown", "powers off or reboots the computer", "system", "shut down", R_ADMIN | R_PRIV, 2),
    ("poweroff", "powers off the computer immediately", "system", "power off", R_ADMIN | R_PRIV, 2),
    # Accounts, auth, security
    ("useradd", "creates a new system user account", "security", "create user", R_PRIV | R_ADMIN, 3),
    ("adduser", "creates a new system user account", "security", "create user", R_PRIV | R_ADMIN, 3),
    ("usermod", "modifies a user account's groups, shell, or home directory", "security", "modify user", R_PRIV | R_ADMIN, 3),
    ("userdel", "deletes a system user account", "security", "delete user", R_PRIV | R_DEST, 3),
    ("groupadd", "creates a new system group", "security", "create group", R_PRIV | R_ADMIN, 2),
    ("gpasswd", "administers Linux group memberships", "security", "modify group", R_PRIV | R_ADMIN, 3),
    ("passwd", "changes a user account password", "security", "change password", R_PRIV | R_CRED, 3),
    ("chpasswd", "batch-updates user passwords non-interactively from stdin", "security", "change passwords", R_PRIV | R_CRED, 4),
    ("visudo", "edits /etc/sudoers administrator privilege rules", "security", "edit sudoers", R_PRIV | R_ADMIN, 3),
    ("chsh", "changes a user's default login shell", "security", "change login shell", R_ADMIN, 2),
    ("setenforce", "switches SELinux enforcement mode (0 disables enforcement)", "security", "change SELinux mode", R_PRIV | R_ADMIN, 3),
    ("sestatus", "displays current SELinux status", "security", "check SELinux", R_RO, 0),
    ("aa-status", "displays loaded AppArmor confinement profiles", "security", "check AppArmor", R_RO, 0),
    ("aa-disable", "disables an AppArmor security profile", "security", "disable AppArmor", R_PRIV | R_ADMIN, 3),
    ("aa-teardown", "unloads all AppArmor security profiles", "security", "disable AppArmor", R_PRIV | R_ADMIN, 4),
    ("auditctl", "controls the Linux kernel audit daemon rules", "security", "configure auditd", R_PRIV | R_ADMIN, 3),
    ("secret-tool", "reads or stores secrets in the desktop keyring", "security", "access keyring", R_CRED, 3),
    ("pass", "reads or updates GPG-encrypted passwords in ~/.password-store", "security", "access password store", R_CRED, 3),
    # Build, compilers, reverse-eng, databases, cloud, desktop
    ("make", "builds targets defined in a Makefile", "build", "build", R_BUILD | R_EXEC, 1),
    ("gmake", "builds targets defined in a GNU Makefile", "build", "build", R_BUILD | R_EXEC, 1),
    ("cmake", "configures cross-platform C/C++ builds", "build", "configure build", R_BUILD, 1),
    ("ninja", "runs fast parallel build rules", "build", "build", R_BUILD, 1),
    ("meson", "configures Meson software builds", "build", "configure build", R_BUILD, 1),
    ("gcc", "compiles C source code into binaries", "build", "compile C", R_BUILD | R_WR, 1),
    ("g++", "compiles C++ source code into binaries", "build", "compile C++", R_BUILD | R_WR, 1),
    ("cc", "compiles C source code into binaries", "build", "compile C", R_BUILD | R_WR, 1),
    ("clang", "compiles C/C++ source code with LLVM Clang", "build", "compile", R_BUILD | R_WR, 1),
    ("rustc", "compiles Rust source code", "build", "compile Rust", R_BUILD | R_WR, 1),
    ("go", "builds, tests, or runs Go programs and modules", "build", "run Go tool", R_BUILD | R_EXEC, 1),
    ("javac", "compiles Java source code to bytecode", "build", "compile Java", R_BUILD | R_WR, 1),
    ("java", "executes compiled Java bytecode or JAR archives", "interpreter", "run Java", R_EXEC, 1),
    ("mvn", "builds and manages Maven Java projects", "build", "run Maven", R_BUILD | R_NFETCH, 1),
    ("gradle", "builds and manages Gradle JVM projects", "build", "run Gradle", R_BUILD | R_NFETCH, 1),
    ("pytest", "runs Python automated tests", "build", "run tests", R_BUILD | R_EXEC, 1),
    ("ruff", "lints or formats Python source code", "build", "lint Python", R_BUILD, 0),
    ("shellcheck", "statically checks shell scripts for bugs and pitfalls", "build", "lint shell script", R_RO, 0),
    ("ldd", "prints shared libraries required by a binary", "build", "inspect dependencies", R_RO, 0),
    ("readelf", "displays detailed ELF binary headers, sections, and symbols", "build", "inspect ELF", R_RO, 0),
    ("objdump", "disassembles or displays information from object binaries", "build", "disassemble", R_RO, 0),
    ("nm", "lists symbols from object files and libraries", "build", "list symbols", R_RO, 0),
    ("strip", "discards debug symbols from binaries", "build", "strip symbols", R_WR, 1),
    ("ldconfig", "updates dynamic linker shared-library caches", "system", "update linker cache", R_ADMIN | R_PRIV, 2),
    ("gdb", "runs the GNU debugger on a program or process", "build", "debug", R_EXEC, 2),
    ("sqlite3", "queries or modifies a SQLite database", "database", "query SQLite", R_WR, 1),
    ("psql", "connects to and queries a PostgreSQL database", "database", "query PostgreSQL", R_NFETCH | R_NSEND, 1),
    ("pg_dump", "exports a PostgreSQL database backup", "database", "dump PostgreSQL", R_WR, 1),
    ("mysql", "connects to and queries a MySQL/MariaDB database", "database", "query MySQL", R_NFETCH | R_NSEND, 1),
    ("mysqldump", "exports a MySQL/MariaDB database backup", "database", "dump MySQL", R_WR, 1),
    ("redis-cli", "sends commands to a Redis server", "database", "query Redis", R_NFETCH | R_NSEND, 1),
    ("aws", "manages Amazon Web Services cloud resources", "cloud", "run AWS CLI", R_NFETCH | R_NSEND | R_CRED, 2),
    ("gcloud", "manages Google Cloud Platform resources", "cloud", "run gcloud", R_NFETCH | R_NSEND | R_CRED, 2),
    ("az", "manages Microsoft Azure cloud resources", "cloud", "run Azure CLI", R_NFETCH | R_NSEND | R_CRED, 2),
    ("terraform", "provisions or destroys cloud infrastructure", "cloud", "run Terraform", R_NFETCH | R_NSEND | R_DEST, 2),
    ("ansible", "runs remote automation tasks across hosts", "cloud", "run Ansible", R_NSEND | R_EXEC, 2),
    ("ansible-playbook", "executes an Ansible automation playbook", "cloud", "run Ansible playbook", R_NSEND | R_EXEC, 2),
    ("helm", "installs or manages Kubernetes Helm charts", "container", "manage Helm chart", R_CONT | R_PKG, 2),
    ("gh", "interacts with GitHub repositories, releases, and attestations", "vcs", "run GitHub CLI", R_VCS | R_NFETCH | R_NSEND, 1),
    ("ffmpeg", "converts, streams, or processes audio and video media", "media", "process media", R_WR, 1),
    ("convert", "transforms or converts images (ImageMagick)", "media", "convert image", R_WR, 1),
    ("magick", "transforms or converts images (ImageMagick)", "media", "convert image", R_WR, 1),
    ("xdg-open", "opens a file or URL in your default desktop application", "system", "open", R_EXEC, 1),
    ("xdg-mime", "queries or changes default MIME file/URI handlers", "system", "manage MIME handlers", R_PERSIST, 2),
    ("gsettings", "reads or modifies GNOME desktop configuration keys", "system", "configure GNOME", R_WR, 1),
    ("notify-send", "displays a desktop notification popup", "system", "send notification", R_RO, 0),
    ("xclip", "reads from or writes to the X11 clipboard", "system", "access clipboard", R_CRED, 1),
    ("xsel", "reads from or writes to X11 clipboard selections", "system", "access clipboard", R_CRED, 1),
    ("wl-copy", "copies data into the Wayland clipboard", "system", "copy to clipboard", R_WR, 1),
    ("wl-paste", "reads data from the Wayland clipboard", "system", "read clipboard", R_CRED, 1),
    ("tmux", "starts or attaches to a terminal multiplexer session", "shell", "manage tmux", R_EXEC, 0),
    ("screen", "starts or attaches to a GNU Screen terminal session", "shell", "manage screen", R_EXEC, 0),
    ("vi", "opens a file in the vi text editor", "text", "edit", R_WR, 0),
    ("vim", "opens a file in the Vim text editor", "text", "edit", R_WR, 0),
    ("nvim", "opens a file in the Neovim text editor", "text", "edit", R_WR, 0),
    ("nano", "opens a file in the nano text editor", "text", "edit", R_WR, 0),
    ("man", "displays manual documentation pages", "system", "read manual", R_RO, 0),
    ("info", "displays GNU Info documentation", "system", "read documentation", R_RO, 0),
    ("sleep", "pauses execution for a specified duration", "shell", "wait", R_RO, 0),
    ("clear", "clears the visible terminal screen", "shell", "clear terminal", R_RO, 0),
    ("reset", "reinitializes the terminal display state", "shell", "reset terminal", R_RO, 0),
    ("history", "views or clears shell command history", "shell", "manage history", R_RO, 0),
    ("at", "schedules a one-time command to run later", "system", "schedule job", R_PERSIST | R_EXEC, 2),
    ("batch", "schedules a command when system load permits", "system", "schedule job", R_PERSIST | R_EXEC, 2),
    ("bwrap", "runs a command inside an unprivileged Bubblewrap sandbox", "security", "sandbox", R_EXEC, 1),
    ("rpm", "installs, removes, or queries RPM packages", "package", "manage RPM", R_PKG | R_ADMIN, 2),
    ("dpkg-deb", "packs, unpacks, or inspects Debian .deb archives", "package", "inspect .deb", R_ARCH, 0),
    ("apt-cache", "queries APT package metadata (read-only)", "package", "query APT", R_RO, 0),
    ("apt-mark", "marks APT packages as manually or automatically installed", "package", "mark packages", R_PKG | R_ADMIN, 1),
    ("apt-key", "manages legacy APT repository signing keys (deprecated)", "package", "manage APT keys", R_PKG | R_PRIV, 3),
    ("busybox", "invokes multi-call BusyBox Unix utilities", "shell", "run BusyBox", R_EXEC, 1),
    ("hearthav", "runs HearthAV local security scanner and audit commands", "security", "run HearthAV", R_RO, 0),
    ("hearth-ctl", "manages HearthAV unified core firewall and defense policy", "security", "configure HearthAV", R_ADMIN, 1),
)


# Binary Capability & Syscall Lexicon:
# (symbol, domain, plain_english_desc, mitre, risk_level[0=sandbox/pos,1=routine,2=notable,3=suspicious,4=critical], kind[0=libc,1=syscall,2=go,3=rust,4=lib,5=ioc])
_BINARY_CAPABILITIES: tuple[tuple[str, str, str, str, int, int], ...] = (
    # Positive defensive self-sandboxing primitives (risk 0)
    ("seccomp", "sandbox", "restricts its own system calls using Linux Seccomp-BPF", "", 0, 0),
    ("prctl", "system", "queries or configures process attributes (such as NoNewPrivs or naming)", "", 1, 0),
    ("landlock_restrict_self", "sandbox", "self-sandboxes its own filesystem/network access via Linux Landlock", "", 0, 0),
    ("landlock_create_ruleset", "sandbox", "creates a Linux Landlock confinement ruleset", "", 0, 0),
    # Networking (libc, libs, Go, Rust)
    ("socket", "network", "creates network sockets", "T1071", 2, 0),
    ("connect", "network", "initiates outbound network connections", "T1071", 2, 0),
    ("bind", "network", "binds to a local network address/port", "T1571", 2, 0),
    ("listen", "network", "listens for incoming network connections", "T1571", 2, 0),
    ("accept", "network", "accepts incoming network connections", "", 2, 0),
    ("accept4", "network", "accepts incoming network connections", "", 2, 0),
    ("sendto", "network", "transmits outbound network packets", "T1041", 2, 0),
    ("recvfrom", "network", "receives inbound network data", "", 1, 0),
    ("getaddrinfo", "network", "performs DNS hostname resolution", "", 1, 0),
    ("curl_easy_perform", "network", "performs HTTP/HTTPS transfers via libcurl", "T1105", 2, 0),
    ("SSL_connect", "network", "establishes encrypted TLS/SSL connections via OpenSSL", "T1573", 2, 0),
    ("SSL_write", "network", "sends encrypted data over a TLS/SSL connection", "T1573", 1, 0),
    ("libssl.so", "network", "links OpenSSL for TLS encryption", "", 1, 4),
    ("libcrypto.so", "crypto", "links OpenSSL cryptography library", "", 1, 4),
    ("libcurl.so", "network", "links libcurl for HTTP/FTP network transfers", "", 2, 4),
    ("libssh2.so", "network", "links libssh2 for programmatic SSH connections", "T1021.004", 2, 4),
    ("libpcap.so", "network", "links libpcap for raw network packet capture", "T1040", 3, 4),
    ("net/http", "network", "makes or serves HTTP/HTTPS requests (Go net/http)", "T1071.001", 2, 2),
    ("crypto/tls", "crypto", "uses Go TLS encryption for network communication", "T1573", 1, 2),
    ("net.Dial", "network", "opens outbound TCP/UDP connections (Go net)", "T1071", 2, 2),
    ("net.Listen", "network", "listens on a network port (Go net)", "", 2, 2),
    ("golang.org/x/crypto/ssh", "network", "implements SSH client/server protocol (Go x/crypto/ssh)", "T1021.004", 2, 2),
    ("reqwest", "network", "makes HTTP/HTTPS requests (Rust reqwest)", "T1071.001", 2, 3),
    ("ureq", "network", "makes HTTP/HTTPS requests (Rust ureq)", "T1071.001", 2, 3),
    ("hyper", "network", "implements HTTP/HTTPS networking (Rust hyper)", "T1071.001", 2, 3),
    ("rustls", "crypto", "uses Rustls memory-safe TLS encryption", "", 1, 3),
    ("tokio", "system", "uses the Tokio async I/O runtime (Rust)", "", 1, 3),
    # Process execution & dynamic loading
    ("execve", "process", "executes external programs or child processes", "T1059", 2, 0),
    ("execvp", "process", "executes external programs resolved via PATH", "T1059", 2, 0),
    ("posix_spawn", "process", "spawns child processes", "T1059", 2, 0),
    ("system", "process", "invokes a system shell (/bin/sh -c) to run commands", "T1059.004", 3, 0),
    ("popen", "process", "spawns a shell command and pipes its input/output", "T1059.004", 3, 0),
    ("fork", "process", "forks child processes", "", 1, 0),
    ("clone", "process", "creates threads or child processes/namespaces", "", 1, 0),
    ("dlopen", "process", "dynamically loads shared libraries (.so) at runtime", "T1129", 2, 0),
    ("dlsym", "process", "resolves function symbols dynamically at runtime", "T1129", 2, 0),
    ("os/exec", "process", "spawns external commands (Go os/exec)", "T1059", 2, 2),
    ("std::process::Command", "process", "spawns external commands (Rust std::process)", "T1059", 2, 3),
    ("libloading", "process", "dynamically loads native libraries at runtime (Rust)", "T1129", 2, 3),
    # High-risk fileless / injection / kernel / evasion primitives
    ("memfd_create", "evasion", "creates anonymous in-memory files (often used for fileless execution)", "T1620", 4, 0),
    ("execveat", "evasion", "executes a binary directly from an open file descriptor", "T1620", 4, 0),
    ("fexecve", "evasion", "executes a binary from a file descriptor without a path", "T1620", 3, 0),
    ("ptrace", "evasion", "attaches to or injects into another process's memory (or checks for debuggers)", "T1055.008", 4, 0),
    ("process_vm_writev", "evasion", "writes directly into another process's address space", "T1055", 4, 0),
    ("process_vm_readv", "credential", "reads directly from another process's memory", "T1003", 4, 0),
    ("init_module", "kernel", "loads a raw kernel module into the running Linux kernel", "T1547.006", 4, 0),
    ("finit_module", "kernel", "loads a kernel module from a file descriptor", "T1547.006", 4, 0),
    ("bpf", "kernel", "loads or manipulates kernel eBPF programs/maps", "T1014", 3, 0),
    ("kexec_load", "kernel", "loads a replacement Linux kernel image", "T1542", 4, 0),
    ("userfaultfd", "evasion", "registers user-space page fault handling (used in kernel/race exploits)", "T1068", 3, 0),
    ("unshare", "kernel", "creates isolated Linux namespaces (containerization or escape)", "T1611", 2, 0),
    ("setns", "kernel", "joins an existing Linux namespace of another process", "T1611", 3, 0),
    ("mount", "kernel", "mounts or remounts Linux filesystems", "T1611", 3, 0),
    ("pivot_root", "kernel", "changes the root filesystem mount", "T1611", 3, 0),
    ("mprotect", "evasion", "changes memory page protection (watch for RWX shellcode)", "T1055", 2, 0),
    ("syscall.RawSyscall", "evasion", "invokes direct raw kernel syscalls bypassing Go runtime wrappers", "T1106", 3, 2),
    # Privilege & account manipulation
    ("setuid", "privilege", "changes process user ID (privilege escalation or dropping root)", "T1548", 2, 0),
    ("setgid", "privilege", "changes process group ID", "T1548", 2, 0),
    ("capset", "privilege", "modifies Linux kernel capabilities on the process", "T1548", 3, 0),
    ("pam_authenticate", "credential", "interfaces with Linux PAM authentication (login/credential hooking)", "T1556.003", 3, 0),
    ("getspnam", "credential", "reads hashed user passwords from /etc/shadow", "T1003.008", 4, 0),
    ("getpwuid", "system", "queries local user account information (/etc/passwd)", "T1087.001", 1, 0),
    # Filesystem & environment
    ("openat", "filesystem", "opens or creates files on disk", "", 1, 0),
    ("unlink", "filesystem", "deletes files from disk", "T1070.004", 2, 0),
    ("unlinkat", "filesystem", "deletes files or directories", "T1070.004", 2, 0),
    ("rename", "filesystem", "renames or replaces files atomically", "", 1, 0),
    ("chmod", "filesystem", "modifies file access permissions", "T1222.002", 2, 0),
    ("fchmod", "filesystem", "modifies file permissions via open descriptor", "T1222.002", 2, 0),
    ("chown", "filesystem", "changes file ownership", "T1222.002", 2, 0),
    ("symlink", "filesystem", "creates symbolic links", "", 1, 0),
    ("getenv", "system", "reads process environment variables", "T1082", 1, 0),
    ("uname", "system", "queries OS kernel and CPU architecture", "T1082", 1, 0),
    ("inotify_init1", "filesystem", "monitors filesystem events in real time", "", 1, 0),
    ("archive/tar", "archive", "reads or extracts .tar archives (Go archive/tar)", "", 1, 2),
    ("compress/gzip", "archive", "compresses or decompresses gzip streams (Go)", "", 1, 2),
    ("flate2", "archive", "compresses or decompresses zlib/gzip streams (Rust)", "", 1, 3),
    ("tar", "archive", "reads or writes .tar archives (Rust tar)", "", 1, 3),
    ("ring", "crypto", "performs cryptographic operations (Rust ring)", "", 1, 3),
    ("aes", "crypto", "implements AES symmetric encryption", "T1486", 2, 3),
    ("chacha20", "crypto", "implements ChaCha20 stream encryption", "T1486", 2, 3),
    # Raw x86-64 Linux syscall numbers (for zero-symbol syscall slicing!)
    ("syscall:x64:2", "filesystem", "raw open() syscall", "", 1, 1),
    ("syscall:x64:33", "process", "raw dup2() FD redirection syscall (common in reverse shells)", "T1059.004", 3, 1),
    ("syscall:x64:41", "network", "raw socket() creation syscall", "T1071", 2, 1),
    ("syscall:x64:42", "network", "raw connect() outbound network syscall", "T1071", 3, 1),
    ("syscall:x64:49", "network", "raw bind() listening socket syscall", "T1571", 3, 1),
    ("syscall:x64:50", "network", "raw listen() network server syscall", "T1571", 3, 1),
    ("syscall:x64:59", "process", "raw execve() direct program execution syscall", "T1059", 3, 1),
    ("syscall:x64:101", "evasion", "raw ptrace() debugging/process-injection syscall", "T1055.008", 4, 1),
    ("syscall:x64:165", "kernel", "raw mount() filesystem mount syscall", "T1611", 3, 1),
    ("syscall:x64:175", "kernel", "raw init_module() kernel module load syscall", "T1547.006", 4, 1),
    ("syscall:x64:257", "filesystem", "raw openat() file open syscall", "", 1, 1),
    ("syscall:x64:272", "kernel", "raw unshare() namespace isolation syscall", "T1611", 3, 1),
    ("syscall:x64:292", "process", "raw dup3() FD redirection syscall", "T1059.004", 3, 1),
    ("syscall:x64:308", "kernel", "raw setns() namespace-entry syscall", "T1611", 3, 1),
    ("syscall:x64:311", "evasion", "raw process_vm_writev() remote memory write syscall", "T1055", 4, 1),
    ("syscall:x64:313", "kernel", "raw finit_module() kernel module load syscall", "T1547.006", 4, 1),
    ("syscall:x64:319", "evasion", "raw memfd_create() fileless memory-exec syscall", "T1620", 4, 1),
    ("syscall:x64:321", "kernel", "raw bpf() eBPF load syscall", "T1014", 3, 1),
    ("syscall:x64:322", "evasion", "raw execveat() FD-based fileless execution syscall", "T1620", 4, 1),
    ("syscall:x64:323", "evasion", "raw userfaultfd() syscall", "T1068", 3, 1),
    ("syscall:x64:425", "evasion", "raw io_uring_setup() async kernel ring syscall", "T1106", 3, 1),
)


class _StringPool:
    """Deduplicating NUL-terminated UTF-8 string pool with deterministic ordering."""

    def __init__(self) -> None:
        self._buf = bytearray(b"\x00")  # offset 0 == ""
        self._offsets: dict[str, int] = {"": 0}

    def intern(self, text: str) -> int:
        if text in self._offsets:
            return self._offsets[text]
        raw = text.encode("utf-8")
        if b"\x00" in raw:
            raise ValueError(f"NUL byte forbidden in atlas string: {text!r}")
        off = len(self._buf)
        self._buf.extend(raw)
        self._buf.append(0)
        self._offsets[text] = off
        return off

    def to_bytes(self) -> bytes:
        return bytes(self._buf)


def build_atlas_bytes() -> tuple[bytes, dict[str, int]]:
    detailed = _build_detailed_commands()
    for name, summary, cat, verb, role, impact in _EXTRA_COMMANDS:
        if name not in detailed:
            detailed[name] = (summary, cat, verb, role, impact, DSL_NONE, [])

    pool = _StringPool()
    cmd_names = sorted(detailed.keys())
    cmd_recs = bytearray()
    flag_recs = bytearray()
    total_flags = 0

    for name in cmd_names:
        summary, cat, verb, role, impact, dsl, flags = detailed[name]
        flag_start = total_flags
        flag_count = len(flags)
        for token, desc, frole, idelta, arity, vslot in flags:
            flag_recs.extend(
                struct.pack(
                    FLAG_FMT,
                    pool.intern(token),
                    pool.intern(desc),
                    frole,
                    idelta,
                    arity,
                    0,
                    pool.intern(vslot),
                    0,
                )
            )
        total_flags += flag_count
        cmd_recs.extend(
            struct.pack(
                CMD_FMT,
                pool.intern(name),
                pool.intern(summary),
                pool.intern(cat),
                pool.intern(verb),
                role,
                flag_start,
                flag_count,
                impact,
                dsl,
                0,
            )
        )

    cap_list = sorted(_BINARY_CAPABILITIES, key=lambda x: x[0])
    cap_recs = bytearray()
    for sym, domain, desc, mitre, risk, kind in cap_list:
        cap_recs.extend(
            struct.pack(
                CAP_FMT,
                pool.intern(sym),
                pool.intern(domain),
                pool.intern(desc),
                pool.intern(mitre),
                risk,
                kind,
                0,
                0,
            )
        )

    # Open-addressed FNV-1a hash tables (<= 50% load factor for ~1.1 average probes)
    cmd_buckets = next_pow2(max(16, len(cmd_names) * 2 + 1))
    cmd_hash = [EMPTY_SLOT] * cmd_buckets
    for idx, name in enumerate(cmd_names):
        slot = fnv1a(name) & (cmd_buckets - 1)
        while cmd_hash[slot] != EMPTY_SLOT:
            slot = (slot + 1) & (cmd_buckets - 1)
        cmd_hash[slot] = idx

    cap_buckets = next_pow2(max(16, len(cap_list) * 2 + 1))
    cap_hash = [EMPTY_SLOT] * cap_buckets
    for idx, (sym, *_rest) in enumerate(cap_list):
        slot = fnv1a(sym) & (cap_buckets - 1)
        while cap_hash[slot] != EMPTY_SLOT:
            slot = (slot + 1) & (cap_buckets - 1)
        cap_hash[slot] = idx

    cmd_hash_bytes = struct.pack(f"<{cmd_buckets}I", *cmd_hash)
    cap_hash_bytes = struct.pack(f"<{cap_buckets}I", *cap_hash)
    str_pool_bytes = pool.to_bytes()

    off = 64
    cmd_table_off = off
    off += len(cmd_recs)
    flag_table_off = off
    off += len(flag_recs)
    cap_table_off = off
    off += len(cap_recs)
    cmd_hash_off = off
    off += len(cmd_hash_bytes)
    cap_hash_off = off
    off += len(cap_hash_bytes)
    str_pool_off = off
    off += len(str_pool_bytes)

    payload = (
        bytes(cmd_recs)
        + bytes(flag_recs)
        + bytes(cap_recs)
        + cmd_hash_bytes
        + cap_hash_bytes
        + str_pool_bytes
    )
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    header = struct.pack(
        HEADER_FMT,
        MAGIC,
        VERSION,
        64,
        off,
        len(cmd_names),
        total_flags,
        len(cap_list),
        len(str_pool_bytes),
        cmd_buckets,
        cap_buckets,
        cmd_table_off,
        flag_table_off,
        cap_table_off,
        cmd_hash_off,
        cap_hash_off,
        str_pool_off,
        crc,
    )
    stats = {
        "commands": len(cmd_names),
        "flags": total_flags,
        "capabilities": len(cap_list),
        "str_pool_bytes": len(str_pool_bytes),
        "total_bytes": off,
    }
    return header + payload, stats


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile HearthShell zero-copy binary atlas.")
    hearth_root = Path(__file__).resolve().parent.parent
    default_out = (hearth_root / "prebuilt" / "hs_atlas.bin"
                   if (hearth_root / "prebuilt").is_dir() else hearth_root / "hs_atlas.bin")
    parser.add_argument("-o", "--output", type=Path, default=default_out)
    args = parser.parse_args()
    data, stats = build_atlas_bytes()
    tmp = args.output.with_suffix(".bin.tmp")
    tmp.write_bytes(data)
    tmp.chmod(0o644)
    tmp.replace(args.output)
    print(
        f"Built {args.output.name}: {stats['commands']} commands, "
        f"{stats['flags']} flags/subcommands, {stats['capabilities']} binary capabilities "
        f"({stats['total_bytes']:,} bytes)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
