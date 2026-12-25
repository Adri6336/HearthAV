# SPDX-License-Identifier: GPL-2.0-only
"""PowerShell-on-Linux host binaries, canonical cmdlets, flags, and built-in aliases.

Cmdlet names are stored in lowercase in the binary hash table; `HearthShellAtlas.lookup_cmd`
performs case-insensitive lookup (and `.exe` stripping) so PascalCase (`Invoke-Expression`),
mixed-case (`I`n`v`o`k`e-Expression`), and lowercase all resolve in O(1).
"""

from __future__ import annotations

from atlas_catalog.constants import (
    CatalogBuilder,
    DSL_INTERP,
    DSL_NONE,
    F_COMP,
    F_CREATE,
    F_DEST,
    F_DOWN,
    F_DRY,
    F_EXEC,
    F_EXTRACT,
    F_FORCE,
    F_PREAD,
    F_PRIV,
    F_PWRITE,
    F_REC,
    F_SILENT,
    F_UPLOAD,
    F_VAL,
    F_WEAK,
    R_ADMIN,
    R_ARCH,
    R_CRED,
    R_CRYPTO,
    R_DEST,
    R_DSL,
    R_EXEC,
    R_NFETCH,
    R_NLISTEN,
    R_NSEND,
    R_PERSIST,
    R_PKG,
    R_PRIV,
    R_RO,
    R_TEXT,
    R_WR,
)


def _register_hosts_and_core_cmdlets(b: CatalogBuilder) -> None:
    """Register `pwsh`/`powershell` host binaries and high-signal PowerShell cmdlets with flags."""
    pwsh_flags = [
        ("-command", "executes an inline PowerShell command string or scriptblock", F_VAL | F_EXEC, 1, 1, "script"),
        ("-c", "executes an inline PowerShell command string", F_VAL | F_EXEC, 1, 1, "script"),
        ("-encodedcommand", "decodes and executes a Base64 UTF-16LE encoded PowerShell script", F_VAL | F_EXEC, 2, 1, "b64_script"),
        ("-enc", "decodes and executes a Base64 UTF-16LE encoded PowerShell script", F_VAL | F_EXEC, 2, 1, "b64_script"),
        ("-ec", "decodes and executes a Base64 UTF-16LE encoded PowerShell script", F_VAL | F_EXEC, 2, 1, "b64_script"),
        ("-e", "decodes and executes a Base64 UTF-16LE encoded PowerShell script", F_VAL | F_EXEC, 2, 1, "b64_script"),
        ("-file", "executes a PowerShell .ps1 script file", F_VAL | F_EXEC | F_PREAD, 1, 1, "script_file"),
        ("-f", "executes a PowerShell .ps1 script file", F_VAL | F_EXEC | F_PREAD, 1, 1, "script_file"),
        ("-noprofile", "skips loading PowerShell user profile scripts", 0, 0, 0, ""),
        ("-nop", "skips loading PowerShell user profile scripts", 0, 0, 0, ""),
        ("-noninteractive", "runs PowerShell without interactive user prompts", 0, 0, 0, ""),
        ("-noni", "runs PowerShell without interactive user prompts", 0, 0, 0, ""),
        ("-windowstyle", "sets PowerShell window visibility (Hidden conceals window)", F_VAL | F_SILENT, 2, 1, "style"),
        ("-w", "sets PowerShell window visibility style", F_VAL | F_SILENT, 2, 1, "style"),
        ("-executionpolicy", "overrides PowerShell script execution policy (e.g. Bypass)", F_VAL | F_WEAK, 2, 1, "policy"),
        ("-ep", "overrides PowerShell script execution policy", F_VAL | F_WEAK, 2, 1, "policy"),
        ("-nologo", "hides the PowerShell copyright startup banner", F_SILENT, 0, 0, ""),
        ("-nol", "hides the PowerShell startup banner", F_SILENT, 0, 0, ""),
        ("-noexit", "keeps PowerShell open after executing startup commands", 0, 0, 0, ""),
        ("-inputformat", "sets input stream format (Text or XML)", F_VAL, 0, 1, "format"),
        ("-outputformat", "sets output stream format (Text or XML)", F_VAL, 0, 1, "format"),
        ("-workingdirectory", "sets initial working directory for PowerShell", F_VAL, 0, 1, "dir"),
        ("-login", "starts PowerShell as a Unix login shell", 0, 0, 0, ""),
        ("-sshservermode", "runs PowerShell as an SSH remoting subsystem endpoint", F_PRIV, 2, 0, ""),
    ]
    for host, desc in (
        ("pwsh", "runs PowerShell 7 commands or scripts on Linux"),
        ("pwsh-preview", "runs PowerShell 7 preview commands or scripts"),
        ("powershell", "runs PowerShell commands or scripts"),
        ("powershell.exe", "runs Windows/cross-platform PowerShell commands or scripts"),
    ):
        b.add(host, desc, "powershell", "run PowerShell", R_EXEC | R_DSL, 1, DSL_INTERP, pwsh_flags)

    web_flags = [
        ("-uri", "specifies the target HTTP/HTTPS URL", F_VAL, 0, 1, "url"),
        ("-method", "sets HTTP request method (GET, POST, PUT, DELETE)", F_VAL, 1, 1, "http_method"),
        ("-outfile", "writes downloaded HTTP response to a local file", F_VAL | F_PWRITE | F_DOWN, 1, 1, "output_file"),
        ("-infile", "uploads a local file as the HTTP request body", F_VAL | F_UPLOAD | F_PREAD, 3, 1, "upload_file"),
        ("-body", "sends HTTP request body payload data", F_VAL | F_UPLOAD, 2, 1, "upload_data"),
        ("-headers", "passes custom HTTP request headers", F_VAL, 0, 1, "headers"),
        ("-credential", "authenticates with a PowerShell credential object", F_VAL, 2, 1, "cred"),
        ("-usebasicparsing", "uses legacy HTTP response parsing without DOM", 0, 0, 0, ""),
        ("-skipcertificatecheck", "disables TLS certificate validation (vulnerable to MITM)", F_WEAK, 3, 0, ""),
        ("-proxy", "routes HTTP request through a proxy server", F_VAL, 1, 1, "proxy"),
        ("-useragent", "sets a custom HTTP User-Agent header", F_VAL, 0, 1, "user_agent"),
    ]
    for cmd, desc in (
        ("invoke-webrequest", "downloads web pages/files or sends HTTP/HTTPS requests in PowerShell"),
        ("invoke-restmethod", "calls REST APIs or fetches/posts HTTP/HTTPS data in PowerShell"),
        ("iwr", "downloads files or sends HTTP requests (PowerShell Invoke-WebRequest alias)"),
        ("irm", "fetches or posts HTTP/REST data (PowerShell Invoke-RestMethod alias)"),
    ):
        b.add(cmd, desc, "powershell", "transfer HTTP", R_NFETCH | R_NSEND, 1, DSL_NONE, web_flags)

    for cmd, desc in (
        ("invoke-expression", "evaluates and executes an arbitrary string as PowerShell code"),
        ("iex", "evaluates and executes a string as PowerShell code (Invoke-Expression alias)"),
    ):
        b.add(cmd, desc, "powershell", "evaluate PowerShell", R_EXEC, 2, DSL_NONE, [
            ("-command", "specifies the PowerShell code string to evaluate", F_VAL | F_EXEC, 3, 1, "script"),
        ])

    b.add("invoke-command", "executes PowerShell scriptblocks locally or on remote sessions", "powershell", "invoke command", R_EXEC | R_NSEND, 2, DSL_NONE, [
        ("-scriptblock", "specifies PowerShell code block to execute", F_VAL | F_EXEC, 2, 1, "scriptblock"),
        ("-computername", "runs commands remotely on specified hosts", F_VAL | F_EXEC, 2, 1, "host"),
        ("-hostname", "runs commands remotely over SSH PowerShell remoting", F_VAL | F_EXEC, 2, 1, "host"),
        ("-session", "targets an existing remote PSSession", F_VAL, 2, 1, "session"),
        ("-filepath", "executes a local .ps1 script on remote computers", F_VAL | F_PREAD | F_EXEC, 2, 1, "script_file"),
    ])
    b.add("start-process", "starts a new OS process or executable in PowerShell", "powershell", "start process", R_EXEC, 1, DSL_NONE, [
        ("-filepath", "specifies the executable path to launch", F_VAL | F_EXEC, 1, 1, "program"),
        ("-argumentlist", "passes arguments to the launched process", F_VAL, 1, 1, "args"),
        ("-nonewwindow", "runs the process in the current terminal without a new window", 0, 0, 0, ""),
        ("-windowstyle", "sets process window visibility (Hidden conceals window)", F_VAL | F_SILENT, 2, 1, "style"),
        ("-passthru", "returns the spawned process object", 0, 0, 0, ""),
        ("-verb", "invokes shell verb such as RunAs for elevation", F_VAL | F_PRIV, 2, 1, "verb"),
    ])
    b.add("remove-item", "deletes files, directories, or provider items in PowerShell", "powershell", "delete item", R_DEST | R_WR, 2, DSL_NONE, [
        ("-path", "specifies file or directory paths to delete", F_VAL | F_DEST, 1, 1, "path"),
        ("-literalpath", "specifies exact literal paths to delete", F_VAL | F_DEST, 1, 1, "path"),
        ("-recurse", "recursively deletes directories and nested contents", F_REC | F_DEST, 2, 0, ""),
        ("-force", "forces deletion of read-only or hidden items without prompts", F_FORCE | F_DEST, 2, 0, ""),
        ("-whatif", "previews deletion without removing anything (dry-run)", F_DRY, 0, 0, ""),
    ])
    for wcmd, desc in (
        ("set-content", "writes or overwrites text/binary content in a file"),
        ("add-content", "appends text or data to an existing file"),
        ("out-file", "redirects PowerShell pipeline output into a file"),
    ):
        b.add(wcmd, desc, "powershell", "write file", R_WR, 1, DSL_NONE, [
            ("-path", "specifies target file path to write", F_VAL | F_PWRITE, 1, 1, "output_file"),
            ("-literalpath", "specifies exact target file path to write", F_VAL | F_PWRITE, 1, 1, "output_file"),
            ("-value", "specifies content written to the file", F_VAL, 0, 1, "content"),
            ("-encoding", "sets character encoding for output file", F_VAL, 0, 1, "encoding"),
            ("-append", "appends content instead of overwriting", 0, 0, 0, ""),
            ("-force", "overwrites read-only files", F_FORCE, 1, 0, ""),
        ])
    b.add("get-content", "reads and outputs file contents in PowerShell", "powershell", "read file", R_RO, 0, DSL_NONE, [
        ("-path", "specifies file path(s) to read", F_VAL | F_PREAD, 0, 1, "input_file"),
        ("-raw", "reads the entire file as a single unbroken string", 0, 0, 0, ""),
        ("-tail", "reads only the last N lines of a file", F_VAL, 0, 1, "lines"),
        ("-totalcount", "reads only the first N lines of a file", F_VAL, 0, 1, "lines"),
        ("-wait", "continuously tails appended file lines", 0, 0, 0, ""),
        ("-encoding", "specifies file text encoding", F_VAL, 0, 1, "encoding"),
    ])
    b.add("get-childitem", "lists files, directories, or PowerShell provider items (such as Env:)", "powershell", "list items", R_RO, 0, DSL_NONE, [
        ("-path", "specifies directory or provider path to list", F_VAL, 0, 1, "path"),
        ("-filter", "filters items using provider wildcard", F_VAL, 0, 1, "pattern"),
        ("-include", "includes items matching filename patterns", F_VAL, 0, 1, "pattern"),
        ("-exclude", "excludes items matching filename patterns", F_VAL, 0, 1, "pattern"),
        ("-recurse", "recursively lists subdirectories", F_REC, 0, 0, ""),
        ("-force", "includes hidden dotfiles and system items", 0, 0, 0, ""),
        ("-file", "returns files only", 0, 0, 0, ""),
        ("-directory", "returns directories only", 0, 0, 0, ""),
    ])
    b.add("select-string", "searches files or text streams for regex or literal patterns", "powershell", "search text", R_RO | R_TEXT, 0, DSL_NONE, [
        ("-pattern", "specifies search regex pattern", F_VAL, 0, 1, "pattern"),
        ("-path", "specifies files to search", F_VAL | F_PREAD, 0, 1, "path"),
        ("-casesensitive", "enables case-sensitive matching", 0, 0, 0, ""),
        ("-simplematch", "matches literal string instead of regex", 0, 0, 0, ""),
        ("-context", "includes surrounding context lines", F_VAL, 0, 1, "lines"),
    ])
    b.add("get-filehash", "computes cryptographic hashes (SHA256/SHA512/MD5) of files", "powershell", "hash file", R_RO | R_CRYPTO, 0, DSL_NONE, [
        ("-path", "specifies file path to hash", F_VAL | F_PREAD, 0, 1, "input_file"),
        ("-algorithm", "selects hash algorithm (SHA256, SHA512, SHA1, MD5)", F_VAL, 0, 1, "algorithm"),
    ])
    b.add("set-executionpolicy", "modifies PowerShell script execution policy", "powershell", "set execution policy", R_ADMIN | R_PRIV, 2, DSL_NONE, [
        ("-executionpolicy", "sets policy level (Bypass/Unrestricted weakens checks)", F_VAL | F_WEAK, 2, 1, "policy"),
        ("-scope", "sets target scope (Process, CurrentUser, LocalMachine)", F_VAL, 1, 1, "scope"),
        ("-force", "suppresses confirmation prompts", F_FORCE, 1, 0, ""),
    ])
    b.add("new-item", "creates new files, directories, symlinks, or variables in PowerShell", "powershell", "create item", R_WR, 1, DSL_NONE, [
        ("-path", "specifies path for the new item", F_VAL | F_PWRITE, 1, 1, "path"),
        ("-itemtype", "specifies type (File, Directory, SymbolicLink)", F_VAL, 0, 1, "type"),
        ("-value", "sets initial file contents or link target", F_VAL, 0, 1, "value"),
        ("-force", "creates parent folders or overwrites existing items", F_FORCE, 1, 0, ""),
    ])
    b.add("compress-archive", "compresses files into a ZIP archive in PowerShell", "powershell", "compress archive", R_ARCH | R_WR, 1, DSL_NONE, [
        ("-path", "specifies source paths to archive", F_VAL | F_PREAD, 0, 1, "path"),
        ("-destinationpath", "specifies output ZIP archive path", F_VAL | F_PWRITE | F_COMP, 1, 1, "archive_file"),
        ("-force", "overwrites existing archive file", F_FORCE, 1, 0, ""),
    ])
    b.add("expand-archive", "extracts files from a ZIP archive in PowerShell", "powershell", "extract archive", R_ARCH | R_WR, 1, DSL_NONE, [
        ("-path", "specifies ZIP archive file to extract", F_VAL | F_PREAD, 0, 1, "archive_file"),
        ("-destinationpath", "specifies output extraction directory", F_VAL | F_PWRITE | F_EXTRACT, 1, 1, "target_dir"),
        ("-force", "overwrites existing destination files", F_FORCE, 1, 0, ""),
    ])


def _register_ps_cmdlet_library(b: CatalogBuilder) -> None:
    """Register 190+ canonical PowerShell-on-Linux cmdlets across all functional domains."""
    b.add_simple([
        # Read-only inspection, pipeline, formatting, data conversion
        ("get-date", "returns the current system date and time", "powershell", "show date", R_RO, 0),
        ("get-process", "lists currently running OS processes", "powershell", "list processes", R_RO, 0),
        ("get-service", "lists system services and their status", "powershell", "list services", R_RO, 0),
        ("get-psdrive", "lists mounted filesystem and PowerShell provider drives", "powershell", "list drives", R_RO, 0),
        ("get-location", "prints the current working directory", "powershell", "show location", R_RO, 0),
        ("get-item", "retrieves metadata for a file, folder, or provider item", "powershell", "inspect item", R_RO, 0),
        ("get-itemproperty", "retrieves properties of a file or registry/provider item", "powershell", "inspect property", R_RO, 0),
        ("get-itempropertyvalue", "retrieves a specific item property value", "powershell", "read property", R_RO, 0),
        ("get-acl", "retrieves access control security descriptor for a file or resource", "powershell", "inspect ACL", R_RO, 0),
        ("get-command", "lists or resolves available PowerShell cmdlets, functions, and binaries", "powershell", "lookup command", R_RO, 0),
        ("get-help", "displays PowerShell documentation for cmdlets", "powershell", "show help", R_RO, 0),
        ("get-member", "inspects properties and methods of .NET objects", "powershell", "inspect object", R_RO, 0),
        ("get-alias", "lists defined PowerShell command aliases", "powershell", "list aliases", R_RO, 0),
        ("get-variable", "retrieves values of PowerShell shell variables", "powershell", "read variables", R_RO, 0),
        ("get-module", "lists imported or available PowerShell modules", "powershell", "list modules", R_RO, 0),
        ("get-history", "displays PowerShell session command history", "powershell", "view history", R_RO, 0),
        ("get-job", "lists PowerShell background jobs", "powershell", "list jobs", R_RO, 0),
        ("get-pssession", "lists active remote PowerShell sessions", "powershell", "list sessions", R_RO, 0),
        ("get-psrepository", "lists registered PowerShell Gallery package repositories", "powershell", "list PS repos", R_RO, 0),
        ("get-installedmodule", "lists installed PowerShell Gallery modules", "powershell", "list modules", R_RO, 0),
        ("get-executionpolicy", "displays active PowerShell script execution policies", "powershell", "check policy", R_RO, 0),
        ("get-host", "displays PowerShell host version and culture metadata", "powershell", "inspect host", R_RO, 0),
        ("get-culture", "displays current system locale culture", "powershell", "check locale", R_RO, 0),
        ("get-uiculture", "displays current UI culture settings", "powershell", "check UI locale", R_RO, 0),
        ("get-timezone", "displays the system timezone", "powershell", "check timezone", R_RO, 0),
        ("get-uptime", "displays system uptime since last boot", "powershell", "show uptime", R_RO, 0),
        ("get-random", "generates random numbers or selects random items", "powershell", "generate random", R_RO, 0),
        ("get-unique", "returns unique items from a sorted pipeline", "powershell", "deduplicate", R_RO | R_TEXT, 0),
        ("get-clipboard", "reads current text from the system clipboard", "powershell", "read clipboard", R_CRED, 1),
        ("get-credential", "prompts for or builds a PSCredential object", "powershell", "access credential", R_CRED, 2),
        ("get-secret", "retrieves a stored secret from PowerShell SecretManagement vault", "powershell", "read secret", R_CRED, 3),
        ("get-secretinfo", "lists secret metadata in SecretManagement vaults", "powershell", "list secrets", R_RO | R_CRED, 1),
        ("get-psreadlineoption", "displays PSReadLine shell history and editing options", "powershell", "inspect readline", R_RO, 0),
        ("get-error", "displays detailed diagnostics for recent PowerShell errors", "powershell", "inspect errors", R_RO, 0),
        ("get-runspace", "lists active PowerShell runspaces", "powershell", "list runspaces", R_RO, 0),
        ("get-verb", "lists approved PowerShell cmdlet verbs", "powershell", "list verbs", R_RO, 0),
        ("get-markdownoption", "inspects PowerShell terminal Markdown rendering options", "powershell", "inspect markdown", R_RO, 0),
        ("select-object", "selects specified object properties or slices first/last items", "powershell", "select properties", R_RO | R_TEXT, 0),
        ("where-object", "filters pipeline objects using a predicate expression", "powershell", "filter objects", R_RO | R_TEXT, 0),
        ("foreach-object", "iterates and executes a scriptblock over each pipeline item", "powershell", "iterate objects", R_RO | R_EXEC, 0),
        ("sort-object", "sorts pipeline objects by property values", "powershell", "sort objects", R_RO | R_TEXT, 0),
        ("group-object", "groups pipeline objects sharing a property value", "powershell", "group objects", R_RO | R_TEXT, 0),
        ("measure-object", "computes counts, sums, averages, or line/word counts", "powershell", "measure objects", R_RO | R_TEXT, 0),
        ("compare-object", "compares two sets of objects or file lines", "powershell", "compare objects", R_RO | R_TEXT, 0),
        ("tee-object", "sends pipeline output to both a file/variable and stdout", "powershell", "tee output", R_WR, 1),
        ("format-table", "formats pipeline output as an aligned text table", "powershell", "format table", R_RO | R_TEXT, 0),
        ("format-list", "formats pipeline output as a property list", "powershell", "format list", R_RO | R_TEXT, 0),
        ("format-wide", "formats objects as a multi-column wide table", "powershell", "format wide", R_RO | R_TEXT, 0),
        ("format-hex", "displays files or bytes in hexadecimal format", "powershell", "dump hex", R_RO, 0),
        ("format-custom", "formats objects using a custom view definition", "powershell", "format custom", R_RO, 0),
        ("out-string", "converts PowerShell objects into plain strings", "powershell", "convert to string", R_RO | R_TEXT, 0),
        ("out-null", "discards pipeline output silently", "powershell", "discard output", R_RO, 0),
        ("out-host", "writes pipeline output to the terminal host", "powershell", "print output", R_RO, 0),
        ("out-default", "sends pipeline output to the default formatter", "powershell", "print output", R_RO, 0),
        ("write-output", "writes objects to the PowerShell success output stream", "powershell", "write output", R_RO, 0),
        ("write-host", "prints text directly to the terminal console", "powershell", "print console", R_RO, 0),
        ("write-verbose", "writes text to the verbose output stream", "powershell", "print verbose", R_RO, 0),
        ("write-debug", "writes text to the debug output stream", "powershell", "print debug", R_RO, 0),
        ("write-warning", "writes a warning message to the warning stream", "powershell", "print warning", R_RO, 0),
        ("write-error", "writes a non-terminating error to the error stream", "powershell", "write error", R_RO, 0),
        ("write-information", "writes metadata to the information stream", "powershell", "write info", R_RO, 0),
        ("write-progress", "renders a terminal progress indicator bar", "powershell", "show progress", R_RO, 0),
        ("read-host", "reads a line of user input from the terminal", "powershell", "read input", R_RO, 0),
        ("convertfrom-json", "parses JSON text into PowerShell objects", "powershell", "parse JSON", R_RO | R_TEXT, 0),
        ("convertto-json", "serializes PowerShell objects into JSON text", "powershell", "encode JSON", R_RO | R_TEXT, 0),
        ("convertfrom-csv", "parses CSV lines into PowerShell objects", "powershell", "parse CSV", R_RO | R_TEXT, 0),
        ("convertto-csv", "serializes PowerShell objects into CSV text", "powershell", "encode CSV", R_RO | R_TEXT, 0),
        ("convertfrom-stringdata", "converts key=value strings into a hashtable", "powershell", "parse key-values", R_RO | R_TEXT, 0),
        ("convertfrom-markdown", "converts Markdown text into HTML or VT100 terminal tokens", "powershell", "render Markdown", R_RO | R_TEXT, 0),
        ("convertto-html", "renders PowerShell objects as an HTML document", "powershell", "render HTML", R_RO | R_TEXT, 0),
        ("convertto-xml", "serializes PowerShell objects into XML", "powershell", "encode XML", R_RO | R_TEXT, 0),
        ("convertto-securestring", "converts plaintext or encrypted text into a SecureString", "powershell", "convert secret", R_CRYPTO | R_CRED, 1),
        ("convertfrom-securestring", "exports a SecureString into encrypted text", "powershell", "export secret", R_CRYPTO | R_CRED, 2),
        ("import-csv", "reads a CSV file into PowerShell objects", "powershell", "read CSV", R_RO, 0),
        ("export-csv", "writes PowerShell objects to a CSV file", "powershell", "write CSV", R_WR, 1),
        ("import-clixml", "deserializes a PowerShell CLIXML file (may hold encrypted creds)", "powershell", "read CLIXML", R_RO | R_CRED, 1),
        ("export-clixml", "serializes PowerShell objects or credentials to CLIXML", "powershell", "write CLIXML", R_WR | R_CRED, 1),
        ("import-localizeddata", "imports localized .psd1 data strings", "powershell", "import data", R_RO, 0),
        ("import-powershelldatafile", "safely parses a static .psd1 PowerShell data file", "powershell", "parse psd1", R_RO, 0),
        ("test-path", "checks whether a file or directory path exists", "powershell", "check path", R_RO, 0),
        ("test-json", "validates JSON text optionally against a JSON Schema", "powershell", "validate JSON", R_RO, 0),
        ("test-connection", "sends ICMP ping probes to test host connectivity", "powershell", "ping host", R_RO | R_NSEND, 0),
        ("test-netconnection", "tests TCP port connectivity and traces routes", "powershell", "test TCP port", R_RO | R_NSEND, 0),
        ("resolve-path", "resolves wildcards into canonical filesystem paths", "powershell", "resolve path", R_RO, 0),
        ("join-path", "combines path segments into a single path", "powershell", "join path", R_RO, 0),
        ("split-path", "extracts parent or leaf components from a file path", "powershell", "split path", R_RO, 0),
        ("convert-path", "converts a PowerShell provider path to a filesystem path", "powershell", "convert path", R_RO, 0),
        ("show-markdown", "renders Markdown files cleanly in the terminal", "powershell", "show Markdown", R_RO, 0),
        ("select-xml", "queries XML documents using XPath expressions", "powershell", "query XML", R_RO | R_TEXT, 0),
        ("measure-command", "benchmarks execution time of a PowerShell scriptblock", "powershell", "benchmark script", R_EXEC, 0),
        ("trace-command", "traces PowerShell parameter binding and expression evaluation", "powershell", "trace command", R_EXEC, 0),
        # Filesystem, state, environment, and process control
        ("set-location", "changes the current working directory", "powershell", "change directory", R_RO, 0),
        ("push-location", "pushes the current directory onto the stack and switches", "powershell", "push directory", R_RO, 0),
        ("pop-location", "returns to the previous directory on the stack", "powershell", "pop directory", R_RO, 0),
        ("copy-item", "copies files or directories to a destination", "powershell", "copy item", R_WR, 1),
        ("move-item", "moves or renames files or directories", "powershell", "move item", R_WR, 1),
        ("rename-item", "renames a file or directory in place", "powershell", "rename item", R_WR, 1),
        ("clear-content", "erases all content inside a file without deleting the file", "powershell", "truncate file", R_DEST | R_WR, 2),
        ("clear-item", "clears the value of a variable, alias, or item", "powershell", "clear item", R_WR, 1),
        ("clear-host", "clears the visible terminal display", "powershell", "clear terminal", R_RO, 0),
        ("clear-history", "deletes entries from PowerShell command history", "powershell", "wipe history", R_DEST, 3),
        ("clear-variable", "clears the value stored in a PowerShell variable", "powershell", "clear variable", R_RO, 0),
        ("set-item", "sets the value of a provider item (Env:, Alias:, Function:)", "powershell", "set item", R_WR, 1),
        ("set-itemproperty", "sets a property value on a file or provider item", "powershell", "set property", R_WR, 1),
        ("remove-itemproperty", "deletes a property from an item", "powershell", "remove property", R_WR, 1),
        ("set-variable", "assigns a value to a PowerShell variable", "powershell", "set variable", R_RO, 0),
        ("new-variable", "creates a new PowerShell variable", "powershell", "create variable", R_RO, 0),
        ("remove-variable", "deletes a PowerShell variable", "powershell", "remove variable", R_RO, 0),
        ("set-alias", "creates or redefines a PowerShell command alias", "powershell", "set alias", R_RO, 0),
        ("new-alias", "creates a new PowerShell command alias", "powershell", "create alias", R_RO, 0),
        ("remove-alias", "removes a PowerShell command alias", "powershell", "remove alias", R_RO, 0),
        ("export-alias", "exports PowerShell aliases to a file", "powershell", "export aliases", R_WR, 1),
        ("import-alias", "imports PowerShell aliases from a file", "powershell", "import aliases", R_RO, 1),
        ("set-clipboard", "copies text into the system clipboard", "powershell", "write clipboard", R_WR, 1),
        ("set-acl", "modifies security permissions/ACLs on a file or resource", "powershell", "modify ACL", R_PRIV | R_WR, 2),
        ("unblock-file", "removes download Zone.Identifier safety marks from files", "powershell", "unblock file", R_WR, 2),
        ("stop-process", "terminates running OS processes by name or PID", "powershell", "kill process", R_ADMIN, 2),
        ("wait-process", "waits for running processes to exit", "powershell", "wait process", R_RO, 0),
        ("debug-process", "attaches a debugger to a running process", "powershell", "debug process", R_PRIV, 2),
        ("start-sleep", "pauses PowerShell execution for a duration", "powershell", "sleep", R_RO, 0),
        ("start-service", "starts a system service", "powershell", "start service", R_ADMIN, 2),
        ("stop-service", "stops a running system service", "powershell", "stop service", R_ADMIN, 2),
        ("restart-service", "restarts a system service", "powershell", "restart service", R_ADMIN, 2),
        ("set-service", "modifies service startup type or configuration", "powershell", "configure service", R_ADMIN | R_PERSIST, 2),
        ("new-service", "creates a new persistent system service", "powershell", "create service", R_ADMIN | R_PERSIST | R_PRIV, 3),
        ("remove-service", "deletes a registered system service", "powershell", "remove service", R_ADMIN | R_DEST | R_PRIV, 3),
        # Objects, modules, remoting, jobs, persistence, security
        ("new-object", "instantiates a .NET class (such as Net.WebClient or Sockets.TCPClient)", "powershell", "create .NET object", R_EXEC, 1),
        ("add-type", "compiles and loads inline C#/.NET code or native P/Invoke into memory", "powershell", "compile inline .NET", R_EXEC, 3),
        ("import-module", "loads a PowerShell module into the current session", "powershell", "import module", R_EXEC, 1),
        ("remove-module", "unloads a PowerShell module from the session", "powershell", "unload module", R_RO, 0),
        ("install-module", "downloads and installs a module from PowerShell Gallery", "powershell", "install module", R_PKG | R_NFETCH, 2),
        ("update-module", "downloads and updates an installed PowerShell module", "powershell", "update module", R_PKG | R_NFETCH, 2),
        ("uninstall-module", "removes an installed PowerShell module", "powershell", "uninstall module", R_PKG | R_DEST, 2),
        ("save-module", "downloads a PowerShell module locally without installing", "powershell", "download module", R_PKG | R_NFETCH, 1),
        ("find-module", "searches PowerShell Gallery for modules (read-only)", "powershell", "search modules", R_RO | R_NFETCH, 0),
        ("install-script", "downloads and installs a script from PowerShell Gallery", "powershell", "install script", R_PKG | R_NFETCH, 2),
        ("register-psrepository", "registers a custom PowerShell module repository", "powershell", "add PS repo", R_PKG | R_PERSIST, 2),
        ("set-psrepository", "changes trust/installation policy of a PowerShell repository", "powershell", "configure PS repo", R_PKG, 2),
        ("start-job", "launches a PowerShell scriptblock as a background job", "powershell", "start job", R_EXEC, 1),
        ("start-threadjob", "launches a PowerShell task in a background thread", "powershell", "start thread job", R_EXEC, 1),
        ("receive-job", "retrieves output from a PowerShell background job", "powershell", "read job output", R_RO, 0),
        ("stop-job", "stops a running PowerShell background job", "powershell", "stop job", R_RO, 0),
        ("remove-job", "deletes a PowerShell background job", "powershell", "remove job", R_RO, 0),
        ("wait-job", "waits for PowerShell background jobs to complete", "powershell", "wait job", R_RO, 0),
        ("enter-pssession", "starts an interactive remote PowerShell session (SSH/WinRM)", "powershell", "enter remote session", R_NSEND | R_EXEC, 2),
        ("new-pssession", "opens a persistent remote PowerShell connection", "powershell", "open remote session", R_NSEND, 2),
        ("remove-pssession", "closes a remote PowerShell session", "powershell", "close remote session", R_RO, 0),
        ("exit-pssession", "exits an interactive remote PowerShell session", "powershell", "exit remote session", R_RO, 0),
        ("new-psdrive", "maps a new temporary or persistent PowerShell provider drive", "powershell", "map PSDrive", R_WR, 1),
        ("remove-psdrive", "unmaps a PowerShell provider drive", "powershell", "unmap PSDrive", R_WR, 1),
        ("start-transcript", "records all PowerShell session commands and output to a file", "powershell", "record session", R_WR, 1),
        ("stop-transcript", "stops PowerShell session transcript logging", "powershell", "stop transcript", R_RO, 0),
        ("register-scheduledjob", "registers a persistent scheduled PowerShell background job", "powershell", "schedule persistent job", R_PERSIST | R_EXEC, 3),
        ("register-scheduledtask", "creates a persistent OS scheduled task", "powershell", "schedule persistent task", R_PERSIST | R_EXEC, 3),
        ("register-engineevent", "registers a PowerShell event action hook", "powershell", "register event hook", R_PERSIST | R_EXEC, 2),
        ("register-objectevent", "subscribes a PowerShell scriptblock to a .NET object event", "powershell", "register event hook", R_EXEC, 2),
        ("enable-psremoting", "enables inbound remote PowerShell execution on the host", "powershell", "enable remoting", R_NLISTEN | R_PRIV | R_ADMIN, 3),
        ("disable-psremoting", "disables inbound PowerShell remoting", "powershell", "disable remoting", R_ADMIN, 1),
        ("set-mppreference", "modifies Windows Defender exclusions or real-time protection", "powershell", "alter AV settings", R_PRIV | R_ADMIN, 4),
        ("add-mppreference", "adds Defender scan exclusions (common defense-evasion step)", "powershell", "add AV exclusion", R_PRIV | R_ADMIN, 4),
        ("invoke-item", "opens a file or executes a program with its default handler", "powershell", "open or run item", R_EXEC, 2),
        ("invoke-history", "re-executes a command from PowerShell history", "powershell", "replay history", R_EXEC, 1),
        ("protect-cmsmessage", "encrypts content using Cryptographic Message Syntax (CMS)", "powershell", "encrypt CMS", R_CRYPTO, 1),
        ("unprotect-cmsmessage", "decrypts CMS-encrypted messages", "powershell", "decrypt CMS", R_CRYPTO, 1),
        ("get-authenticodesignature", "inspects digital Authenticode code signatures on files", "powershell", "verify signature", R_RO | R_CRYPTO, 0),
        ("set-authenticodesignature", "signs a script or binary with an Authenticode certificate", "powershell", "sign script", R_CRYPTO | R_WR, 2),
        ("send-mailmessage", "sends an email message via SMTP", "powershell", "send email", R_NSEND, 2),
        ("set-secret", "stores a secret in PowerShell SecretManagement vault", "powershell", "store secret", R_CRED, 2),
        ("remove-secret", "deletes a secret from PowerShell SecretManagement vault", "powershell", "delete secret", R_CRED | R_DEST, 2),
        ("new-guid", "generates a new globally unique identifier (UUID/GUID)", "powershell", "generate GUID", R_RO, 0),
        ("new-temporaryfile", "creates an empty temporary file", "powershell", "create temp file", R_WR, 1),
        ("new-timespan", "creates a TimeSpan duration object", "powershell", "create timespan", R_RO, 0),
        ("add-member", "adds custom properties or script methods to a PowerShell object", "powershell", "extend object", R_RO, 0),
        ("update-formatdata", "reloads PowerShell formatting definition files", "powershell", "update format data", R_RO, 0),
        ("update-typedata", "extends PowerShell .NET type definitions", "powershell", "update type data", R_RO, 0),
        ("set-strictmode", "enables strict PowerShell scripting checks", "powershell", "set strict mode", R_RO, 0),
        ("set-psdebug", "toggles PowerShell script tracing and stepping", "powershell", "debug script", R_RO, 0),
        ("set-psreadlineoption", "configures PSReadLine history saving or editing behavior", "powershell", "configure readline", R_WR, 1),
        ("export-modulemember", "exports functions/variables from a PowerShell module", "powershell", "export module API", R_RO, 0),
        ("restart-computer", "reboots the local or remote host", "powershell", "reboot host", R_ADMIN | R_PRIV, 2),
        ("stop-computer", "shuts down the local or remote host", "powershell", "shut down host", R_ADMIN | R_PRIV, 2),
    ])


def _register_ps_aliases(b: CatalogBuilder) -> None:
    """Register canonical PowerShell built-in aliases (non-colliding with Linux coreutils)."""
    b.add_simple([
        ("icm", "runs scriptblocks locally or remotely (PowerShell Invoke-Command alias)", "powershell", "invoke command", R_EXEC | R_NSEND, 2),
        ("saps", "starts a new OS process (PowerShell Start-Process alias)", "powershell", "start process", R_EXEC, 1),
        ("spps", "terminates running processes (PowerShell Stop-Process alias)", "powershell", "kill process", R_ADMIN, 2),
        ("gci", "lists files or provider items (PowerShell Get-ChildItem alias)", "powershell", "list items", R_RO, 0),
        ("gc", "reads file contents (PowerShell Get-Content alias)", "powershell", "read file", R_RO, 0),
        ("sc", "writes file content (PowerShell Set-Content alias)", "powershell", "write file", R_WR, 1),
        ("ac", "appends text to a file (PowerShell Add-Content alias)", "powershell", "append file", R_WR, 1),
        ("ri", "deletes files or directories (PowerShell Remove-Item alias)", "powershell", "delete item", R_DEST | R_WR, 2),
        ("mi", "moves or renames files (PowerShell Move-Item alias)", "powershell", "move item", R_WR, 1),
        ("ci", "copies files or directories (PowerShell Copy-Item alias)", "powershell", "copy item", R_WR, 1),
        ("ni", "creates a new file or folder (PowerShell New-Item alias)", "powershell", "create item", R_WR, 1),
        ("sl", "changes working directory (PowerShell Set-Location alias)", "powershell", "change directory", R_RO, 0),
        ("gl", "prints working directory (PowerShell Get-Location alias)", "powershell", "show location", R_RO, 0),
        ("gps", "lists running processes (PowerShell Get-Process alias)", "powershell", "list processes", R_RO, 0),
        ("gsv", "lists system services (PowerShell Get-Service alias)", "powershell", "list services", R_RO, 0),
        ("sasv", "starts system services (PowerShell Start-Service alias)", "powershell", "start service", R_ADMIN, 2),
        ("spsv", "stops system services (PowerShell Stop-Service alias)", "powershell", "stop service", R_ADMIN, 2),
        ("gi", "inspects an item (PowerShell Get-Item alias)", "powershell", "inspect item", R_RO, 0),
        ("gp", "reads item properties (PowerShell Get-ItemProperty alias)", "powershell", "inspect property", R_RO, 0),
        ("gpv", "reads a specific property value (PowerShell Get-ItemPropertyValue alias)", "powershell", "read property", R_RO, 0),
        ("sp", "sets item properties (PowerShell Set-ItemProperty alias)", "powershell", "set property", R_WR, 1),
        ("rp", "removes item properties (PowerShell Remove-ItemProperty alias)", "powershell", "remove property", R_WR, 1),
        ("gal", "lists command aliases (PowerShell Get-Alias alias)", "powershell", "list aliases", R_RO, 0),
        ("sal", "defines a command alias (PowerShell Set-Alias alias)", "powershell", "set alias", R_RO, 0),
        ("nal", "creates a command alias (PowerShell New-Alias alias)", "powershell", "create alias", R_RO, 0),
        ("gcm", "resolves commands (PowerShell Get-Command alias)", "powershell", "lookup command", R_RO, 0),
        ("gm", "inspects .NET object members (PowerShell Get-Member alias)", "powershell", "inspect object", R_RO, 0),
        ("gv", "reads shell variables (PowerShell Get-Variable alias)", "powershell", "read variables", R_RO, 0),
        ("sv", "sets a shell variable (PowerShell Set-Variable alias)", "powershell", "set variable", R_RO, 0),
        ("rv", "removes a shell variable (PowerShell Remove-Variable alias)", "powershell", "remove variable", R_RO, 0),
        ("clv", "clears a variable value (PowerShell Clear-Variable alias)", "powershell", "clear variable", R_RO, 0),
        ("sls", "searches text patterns (PowerShell Select-String alias)", "powershell", "search text", R_RO | R_TEXT, 0),
        ("epcsv", "exports objects to CSV (PowerShell Export-Csv alias)", "powershell", "write CSV", R_WR, 1),
        ("ipcsv", "imports CSV file into objects (PowerShell Import-Csv alias)", "powershell", "read CSV", R_RO, 0),
        ("ipmo", "loads a PowerShell module (PowerShell Import-Module alias)", "powershell", "import module", R_EXEC, 1),
        ("rmo", "unloads a PowerShell module (PowerShell Remove-Module alias)", "powershell", "unload module", R_RO, 0),
        ("gmo", "lists PowerShell modules (PowerShell Get-Module alias)", "powershell", "list modules", R_RO, 0),
        ("sajb", "starts a background job (PowerShell Start-Job alias)", "powershell", "start job", R_EXEC, 1),
        ("rcjb", "receives background job output (PowerShell Receive-Job alias)", "powershell", "read job output", R_RO, 0),
        ("spjb", "stops a background job (PowerShell Stop-Job alias)", "powershell", "stop job", R_RO, 0),
        ("rjb", "removes a background job (PowerShell Remove-Job alias)", "powershell", "remove job", R_RO, 0),
        ("gjb", "lists background jobs (PowerShell Get-Job alias)", "powershell", "list jobs", R_RO, 0),
        ("wjb", "waits for background jobs (PowerShell Wait-Job alias)", "powershell", "wait job", R_RO, 0),
        ("tnc", "tests TCP network connectivity (PowerShell Test-NetConnection alias)", "powershell", "test TCP port", R_RO | R_NSEND, 0),
        ("oh", "prints output to host (PowerShell Out-Host alias)", "powershell", "print output", R_RO, 0),
        ("ft", "formats output as a table (PowerShell Format-Table alias)", "powershell", "format table", R_RO | R_TEXT, 0),
        ("fl", "formats output as a list (PowerShell Format-List alias)", "powershell", "format list", R_RO | R_TEXT, 0),
        ("fw", "formats output wide (PowerShell Format-Wide alias)", "powershell", "format wide", R_RO | R_TEXT, 0),
        ("ghy", "views command history (PowerShell Get-History alias)", "powershell", "view history", R_RO, 0),
        ("ihy", "re-executes history command (PowerShell Invoke-History alias)", "powershell", "replay history", R_EXEC, 1),
        ("clhy", "clears PowerShell command history (Clear-History alias)", "powershell", "wipe history", R_DEST, 3),
        ("etsn", "enters remote PSSession (Enter-PSSession alias)", "powershell", "enter remote session", R_NSEND | R_EXEC, 2),
        ("exsn", "exits remote PSSession (Exit-PSSession alias)", "powershell", "exit remote session", R_RO, 0),
        ("nsn", "creates remote PSSession (New-PSSession alias)", "powershell", "open remote session", R_NSEND, 2),
        ("gsn", "lists remote PSSessions (Get-PSSession alias)", "powershell", "list sessions", R_RO, 0),
        ("rsn", "closes remote PSSession (Remove-PSSession alias)", "powershell", "close remote session", R_RO, 0),
        ("gdr", "lists PowerShell drives (Get-PSDrive alias)", "powershell", "list drives", R_RO, 0),
        ("ndr", "maps a PowerShell drive (New-PSDrive alias)", "powershell", "map PSDrive", R_WR, 1),
        ("rdr", "removes a PowerShell drive (Remove-PSDrive alias)", "powershell", "unmap PSDrive", R_WR, 1),
        ("clc", "clears file contents (PowerShell Clear-Content alias)", "powershell", "truncate file", R_DEST | R_WR, 2),
        ("cli", "clears an item value (PowerShell Clear-Item alias)", "powershell", "clear item", R_WR, 1),
        ("gu", "deduplicates sorted input (PowerShell Get-Unique alias)", "powershell", "deduplicate", R_RO | R_TEXT, 0),
        ("cls", "clears the terminal screen (PowerShell Clear-Host alias)", "powershell", "clear terminal", R_RO, 0),
        ("epal", "exports aliases to file (PowerShell Export-Alias alias)", "powershell", "export aliases", R_WR, 1),
        ("ipal", "imports aliases from file (PowerShell Import-Alias alias)", "powershell", "import aliases", R_RO, 1),
        ("ii", "invokes default handler on file (PowerShell Invoke-Item alias)", "powershell", "open or run item", R_EXEC, 2),
        ("fhx", "displays hex dump (PowerShell Format-Hex alias)", "powershell", "dump hex", R_RO, 0),
        ("rni", "renames an item (PowerShell Rename-Item alias)", "powershell", "rename item", R_WR, 1),
        ("si", "sets an item value (PowerShell Set-Item alias)", "powershell", "set item", R_WR, 1),
        ("nv", "creates a variable (PowerShell New-Variable alias)", "powershell", "create variable", R_RO, 0),
    ])


def _enrich_powershell_flags(b: CatalogBuilder) -> None:
    """Attach genuine PowerShell parameter flags across core cmdlets for H4 flag lowering."""
    b.add_flags(("get-process", "gps"), [
        ("-name", "filters running processes by name", F_VAL, 0, 1, "name"),
        ("-id", "filters running processes by PID", F_VAL, 0, 1, "pid"),
    ])
    b.add_flags(("stop-process", "spps"), [
        ("-name", "terminates processes matching name", F_VAL, 2, 1, "name"),
        ("-id", "terminates process with specified PID", F_VAL, 2, 1, "pid"),
        ("-force", "forces termination without confirmation", F_FORCE, 2, 0, ""),
    ])
    b.add_flags(("copy-item", "ci", "move-item", "mi"), [
        ("-path", "specifies source file or folder path", F_VAL | F_PREAD, 0, 1, "path"),
        ("-destination", "specifies target destination path", F_VAL | F_PWRITE, 1, 1, "dest"),
        ("-recurse", "operates recursively across subdirectories", F_REC, 1, 0, ""),
        ("-force", "overwrites read-only or existing destination files", F_FORCE, 1, 0, ""),
    ])
    b.add_flags("select-object", [
        ("-property", "selects specific object properties", F_VAL, 0, 1, "props"),
        ("-expandproperty", "expands the value of a single property", F_VAL, 0, 1, "prop"),
        ("-first", "returns only the first N pipeline objects", F_VAL, 0, 1, "count"),
        ("-last", "returns only the last N pipeline objects", F_VAL, 0, 1, "count"),
        ("-unique", "removes duplicate objects", 0, 0, 0, ""),
    ])
    b.add_flags("sort-object", [
        ("-property", "sorts objects by property name", F_VAL, 0, 1, "prop"),
        ("-descending", "sorts in descending order", 0, 0, 0, ""),
        ("-unique", "eliminates duplicate sorted entries", 0, 0, 0, ""),
    ])
    b.add_flags("measure-object", [
        ("-line", "counts lines of text", 0, 0, 0, ""),
        ("-word", "counts words of text", 0, 0, 0, ""),
        ("-character", "counts characters of text", 0, 0, 0, ""),
        ("-sum", "sums numeric property values", 0, 0, 0, ""),
    ])
    b.add_flags(("format-table", "ft", "format-list", "fl"), [
        ("-autosize", "sizes output columns automatically", 0, 0, 0, ""),
        ("-wrap", "wraps long column values across lines", 0, 0, 0, ""),
        ("-property", "displays selected properties only", F_VAL, 0, 1, "props"),
    ])
    b.add_flags(("convertfrom-json", "convertto-json"), [
        ("-depth", "sets maximum JSON object serialization depth", F_VAL, 0, 1, "depth"),
        ("-compress", "omits whitespace producing compact JSON", 0, 0, 0, ""),
        ("-ashashtable", "converts JSON object to a PowerShell hashtable", 0, 0, 0, ""),
    ])
    b.add_flags(("import-csv", "ipcsv", "export-csv", "epcsv"), [
        ("-path", "specifies CSV file path", F_VAL, 0, 1, "csv_file"),
        ("-delimiter", "sets custom CSV field delimiter", F_VAL, 0, 1, "delim"),
        ("-notypeinformation", "omits the .NET type header line in exported CSV", 0, 0, 0, ""),
    ])
    b.add_flags("test-json", [
        ("-schemafile", "validates JSON against a JSON Schema file", F_VAL | F_PREAD, 0, 1, "schema_file"),
        ("-schema", "validates JSON against an inline JSON Schema string", F_VAL, 0, 1, "schema"),
    ])
    b.add_flags("get-date", [
        ("-format", "formats date/time with custom format specifier", F_VAL, 0, 1, "format"),
        ("-uformat", "formats date/time using Unix strftime specifiers", F_VAL, 0, 1, "format"),
    ])
    b.add_flags(("get-psdrive", "gdr"), [
        ("-psprovider", "filters drives by provider (FileSystem, Env, Alias)", F_VAL, 0, 1, "provider"),
    ])
    b.add_flags(("test-netconnection", "tnc"), [
        ("-computername", "specifies remote host to probe", F_VAL, 0, 1, "host"),
        ("-port", "specifies remote TCP port to test", F_VAL, 0, 1, "port"),
        ("-traceroute", "traces network hops to the target", 0, 0, 0, ""),
    ])
    b.add_flags(("import-module", "ipmo", "install-module"), [
        ("-name", "specifies module name or path", F_VAL, 1, 1, "module"),
        ("-force", "reloads or installs without confirmation", F_FORCE, 1, 0, ""),
        ("-scope", "installs for CurrentUser or AllUsers", F_VAL, 1, 1, "scope"),
        ("-allowclobber", "allows overwriting existing cmdlet names", F_WEAK, 2, 0, ""),
    ])
    b.add_flags("new-object", [
        ("-typename", "specifies .NET class name to instantiate", F_VAL, 1, 1, "dotnet_type"),
        ("-argumentlist", "passes constructor arguments to the .NET class", F_VAL, 1, 1, "args"),
    ])
    b.add_flags("add-type", [
        ("-typedefinition", "compiles inline C# source code into the running process", F_VAL | F_EXEC, 3, 1, "csharp_code"),
        ("-memberdefinition", "compiles inline P/Invoke native method wrappers", F_VAL | F_EXEC, 3, 1, "pinvoke_code"),
        ("-path", "compiles C# source files from disk", F_VAL | F_PREAD | F_EXEC, 2, 1, "cs_file"),
    ])
    b.add_flags(("set-mppreference", "add-mppreference"), [
        ("-exclusionpath", "adds a path excluded from antivirus scanning!", F_VAL | F_WEAK | F_PRIV, 4, 1, "path"),
        ("-exclusionextension", "excludes a file extension from antivirus scanning!", F_VAL | F_WEAK | F_PRIV, 4, 1, "ext"),
        ("-disablerealtimemonitoring", "disables real-time antivirus monitoring!", F_VAL | F_WEAK | F_PRIV, 4, 1, "bool"),
    ])
    b.add_flags("register-scheduledtask", [
        ("-taskname", "sets the name of the persistent scheduled task", F_VAL, 2, 1, "task_name"),
        ("-action", "specifies the command/executable run by the scheduled task", F_VAL | F_EXEC, 3, 1, "action"),
        ("-trigger", "specifies schedule trigger (AtLogon, AtStartup, Daily)", F_VAL, 2, 1, "trigger"),
    ])
    b.add_flags(("enter-pssession", "etsn", "new-pssession", "nsn"), [
        ("-computername", "connects to remote host over WinRM", F_VAL, 2, 1, "host"),
        ("-hostname", "connects to remote Linux/Windows host over SSH", F_VAL, 2, 1, "host"),
        ("-username", "authenticates as remote username", F_VAL, 1, 1, "user"),
        ("-keyfilepath", "uses SSH private key for PowerShell remoting", F_VAL | F_PREAD, 1, 1, "key_file"),
    ])
    b.add_flags("tee-object", [
        ("-filepath", "writes pipeline output to file while passing through", F_VAL | F_PWRITE, 1, 1, "output_file"),
        ("-append", "appends output to file instead of overwriting", 0, 0, 0, ""),
        ("-variable", "stores pipeline output in a variable", F_VAL, 0, 1, "var"),
    ])
    b.add_flags("convertto-securestring", [
        ("-asplaintext", "converts plaintext string directly into a SecureString", 0, 1, 0, ""),
        ("-force", "skips plaintext conversion warning", F_FORCE, 1, 0, ""),
        ("-key", "uses an explicit AES encryption key", F_VAL, 1, 1, "aes_key"),
    ])


def register(builder: CatalogBuilder) -> None:
    """Register all PowerShell-on-Linux hosts, cmdlets, flags, and aliases."""
    _register_hosts_and_core_cmdlets(builder)
    _register_ps_cmdlet_library(builder)
    _register_ps_aliases(builder)
    _enrich_powershell_flags(builder)
