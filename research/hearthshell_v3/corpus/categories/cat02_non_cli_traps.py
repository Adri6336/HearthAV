# SPDX-License-Identifier: GPL-2.0-only
"""Category 02: Hard non-CLI false-positive traps (>= 130 cases).

Every case is veritably NOT command-line shell text: English prose starting
with CLI command words, Markdown with inline backticks/tables/fenced blocks,
JSON/YAML/TOML/INI/XML/HTML/CSS/CSV/SQL/GraphQL, stack traces, logs, git prose,
emails, Slack chats, plain URLs/paths, math equations, standalone source code
snippets, recipes, essays, multi-paragraph docs, and wide-indented ASCII tables.
"""

from __future__ import annotations

from typing import Any

from corpus.schema import make_non_cli

CATEGORY = "cat02_non_cli_traps"


def _n(idx: int, title: str, text: str, tags: list[str]) -> dict[str, Any]:
    return make_non_cli(f"cat02_{idx:03d}", CATEGORY, title, text, tags)


def get_cases() -> list[dict[str, Any]]:
    """Return >= 130 diverse verified non-CLI false-positive trap cases."""
    cases: list[dict[str, Any]] = []
    idx = 0

    def add(title: str, text: str, tags: list[str]) -> None:
        nonlocal idx
        idx += 1
        cases.append(_n(idx, title, text, tags))

    # ---- 1. English prose starting with CLI command words (66 traps) ----
    english_traps: list[tuple[str, str, str]] = [
        ("Prose starting with 'make'", "make sure to send the quarterly invoice before Friday afternoon.", "make"),
        ("Prose starting with 'cat'", "cat photos from the shelter adoption event were adorable.", "cat"),
        ("Prose starting with 'echo'", "echo chamber effects often amplify partisan commentary online.", "echo"),
        ("Prose starting with 'cargo'", "cargo ship traffic through the canal resumed early this morning.", "cargo"),
        ("Prose starting with 'local'", "local news stations covered the severe thunderstorm warning.", "local"),
        ("Prose starting with 'hash'", "hash browns and poached eggs are my favorite Sunday breakfast.", "hash"),
        ("Prose starting with 'mount'", "mount everest expedition teams waited for a clear weather window.", "mount"),
        ("Prose starting with 'apt'", "apt description of the problem helped the team agree on a fix.", "apt"),
        ("Prose starting with 'dig'", "dig a hole about twelve inches deep before planting the sapling.", "dig"),
        ("Prose starting with 'gem'", "gem stone appraisal certificates should be stored in a safe.", "gem"),
        ("Prose starting with 'flock'", "flock of birds flew south across the lake at dusk.", "flock"),
        ("Prose starting with 'ping'", "ping pong tournaments in the break room start at four.", "ping"),
        ("Prose starting with 'snap'", "snap decision during the meeting prevented a costly delay.", "snap"),
        ("Prose starting with 'tee'", "tee shirt sizing runs slightly small according to the vendor.", "tee"),
        ("Prose starting with 'trap'", "trap door in the stage floor needs a safety latch inspection.", "trap"),
        ("Prose starting with 'yarn'", "yarn shop on Main Street carries merino wool in twenty colors.", "yarn"),
        ("Prose starting with 'yum'", "yum! That homemade sourdough focaccia tastes incredible.", "yum"),
        ("Prose starting with 'time'", "time zones across the Pacific can make scheduling standups tricky.", "time"),
        ("Prose starting with 'file'", "file report forms at the front counter by noon tomorrow.", "file"),
        ("Prose starting with 'head'", "head office approved the travel budget for the autumn summit.", "head"),
        ("Prose starting with 'tail'", "tail light on the delivery van needs a replacement bulb.", "tail"),
        ("Prose starting with 'free'", "free shipping applies automatically to orders over fifty dollars.", "free"),
        ("Prose starting with 'go'", "go home early today if you have finished the release checklist.", "go"),
        ("Prose starting with 'read'", "read more about our privacy commitments in the annual transparency update.", "read"),
        ("Prose starting with 'sleep'", "sleep tight and we will review the itinerary over coffee.", "sleep"),
        ("Prose starting with 'watch'", "watch out for wet paint along the north stairwell railing.", "watch"),
        ("Prose starting with 'top'", "top secret recipes usually turn out to have an extra pinch of salt.", "top"),
        ("Prose starting with 'clear'", "clear sky forecasts mean great visibility for the meteor shower.", "clear"),
        ("Prose starting with 'nice'", "nice day for a walk around the botanical gardens.", "nice"),
        ("Prose starting with 'yes'", "yes please, I would love another cup of jasmine tea.", "yes"),
        ("Prose starting with 'date'", "date night reservations at the bistro are confirmed for seven.", "date"),
        ("Prose starting with 'find'", "find out whether the library stays open past eight on Thursdays.", "find"),
        ("Prose starting with 'sort'", "sort by relevance when searching through customer feedback notes.", "sort"),
        ("Prose starting with 'less'", "less than half of the survey respondents preferred the dark theme.", "less"),
        ("Prose starting with 'man'", "man pages were traditionally printed in thick binders decades ago.", "man"),
        ("Prose starting with 'export'", "export goods from the region increased by eight percent last year.", "export"),
        ("Prose starting with 'kill'", "kill two birds with one stone by dropping off the parcel near the bank.", "kill"),
        ("Prose starting with 'stat'", "stat sheet summaries from last season are archived on the wiki.", "stat"),
        ("Prose starting with 'timeout'", "timeout error messages appeared briefly while the ISP rerouted traffic.", "timeout"),
        ("Prose starting with 'reboot'", "reboot the router whenever the living room Wi-Fi drops packets.", "reboot"),
        ("Prose starting with 'screen'", "screen door hinges squeak loudly every time the wind picks up.", "screen"),
        ("Prose starting with 'service'", "service desk hours extend until seven during exam week.", "service"),
        ("Prose starting with 'groups'", "groups of people gathered around the plaza fountain for the concert.", "groups"),
        ("Prose starting with 'last'", "last night we watched a documentary about deep sea exploration.", "last"),
        ("Prose starting with 'pass'", "pass the salt and freshly cracked pepper across the table please.", "pass"),
        ("Prose starting with 'strip'", "strip mall parking fills up rapidly on Saturday mornings.", "strip"),
        ("Prose starting with 'info'", "info desk volunteers handed out campus maps to incoming freshmen.", "info"),
        ("Prose starting with 'reset'", "reset password links expire automatically after fifteen minutes.", "reset"),
        ("Prose starting with 'install'", "install the curtains after the plaster has completely dried.", "install"),
        ("Prose starting with 'touch'", "touch grass after staring at spreadsheets for six straight hours.", "touch"),
        ("Prose starting with 'split'", "split bill totals evenly among everyone who shared the appetizers.", "split"),
        ("Prose starting with 'cut'", "cut corners on accessibility testing and users notice immediately.", "cut"),
        ("Prose starting with 'host'", "host family welcomed the exchange student with a home-cooked meal.", "host"),
        ("Prose starting with 'id'", "id card renewals require a recent passport-sized photograph.", "id"),
        ("Prose starting with 'exit'", "exit door near the rear auditorium stays unlocked during events.", "exit"),
        ("Prose starting with 'true'", "true story: our cat once learned how to open the pantry lever.", "true"),
        ("Prose starting with 'false'", "false alarm at the warehouse turned out to be steam from a kettle.", "false"),
        ("Prose starting with 'test'", "test drive appointments can be booked online without a deposit.", "test"),
        ("Prose starting with 'tree'", "tree house blueprints call for pressure-treated cedar planks.", "tree"),
        ("Prose starting with 'zip'", "zip code verification ensures accurate shipping estimates at checkout.", "zip"),
        ("Prose starting with 'alias'", "alias name listed on the theater playbill was a childhood nickname.", "alias"),
        ("Prose starting with 'source'", "source material for the historical novel came from parish letters.", "source"),
        ("Prose starting with 'history'", "history class covered the maritime trade routes of the fifteenth century.", "history"),
        ("Prose starting with 'curl'", "curl up with a warm blanket and a mystery novel on rainy afternoons.", "curl"),
        ("Prose starting with 'diff'", "diff between the two draft contracts is mostly punctuation.", "diff"),
        ("Prose starting with 'let'", "let me know once the catering menu has been finalized.", "let"),
    ]
    for title, text, kw in english_traps:
        add(title, text, ["non_cli", "english_prose", f"kw_{kw}"])

    # ---- 2. Markdown documents, inline backticks, tables, lists, fenced non-shell blocks (16 cases) ----
    add(
        "Markdown paragraph with inline backticks",
        "Check the `timeout` field in `config.toml` before changing `max_retries` or `backoff_ms`.",
        ["non_cli", "markdown", "inline_backticks"],
    )
    add(
        "Markdown table with CLI-word cell values",
        """| Scope | Tool | Behavior |
| :--- | :--- | :--- |
| local | cargo | echo |
| global | snap | mount |
| team | yarn | host |""",
        ["non_cli", "markdown", "markdown_table"],
    )
    add(
        "Markdown pipe table single row",
        "| local | cargo | echo |",
        ["non_cli", "markdown", "markdown_table"],
    )
    add(
        "Markdown horizontal rule and dashed prose note",
        """---
-- note: remember to revisit the onboarding wording before launch.
---""",
        ["non_cli", "markdown", "dashed_separator"],
    )
    add(
        "Markdown bullet list with slash paths and flags in prose",
        """Review checklist before tagging v1.4:
- check /docs/guide for broken relative links
- verify --draft note behavior in the web editor
- confirm /assets/logo.svg renders cleanly on dark backgrounds""",
        ["non_cli", "markdown", "bullet_list"],
    )
    add(
        "Markdown fenced JSON configuration block",
        """### Service Settings

```json
{
  "service": "billing-api",
  "port": 8080,
  "timeout": 30,
  "local": true
}
```""",
        ["non_cli", "markdown", "fenced_json"],
    )
    add(
        "Markdown fenced YAML deployment spec",
        """### Helm Values Example

```yaml
replicaCount: 3
image:
  repository: registry.example/web
  tag: "2.1.0"
resources:
  limits:
    memory: "512Mi"
```""",
        ["non_cli", "markdown", "fenced_yaml"],
    )
    add(
        "Markdown fenced Python code block",
        """### Helper Example

```python
def compute_average(values: list[float]) -> float:
    if not values:
        return 0.0
    return sum(values) / len(values)
```""",
        ["non_cli", "markdown", "fenced_python"],
    )
    add(
        "Markdown fenced SQL migration block",
        """### Schema Update

```sql
ALTER TABLE invoices ADD COLUMN paid_at TIMESTAMP NULL;
CREATE INDEX idx_invoices_paid_at ON invoices (paid_at);
```""",
        ["non_cli", "markdown", "fenced_sql"],
    )
    add(
        "Markdown changelog with PR links and backtick identifiers",
        """## Release 3.2.0

- Improved `cache_hit_ratio` telemetry across worker nodes (#1421)
- Fixed `parse_header` edge case when `Content-Length` is omitted (#1428)
- Updated `README.md` architecture diagram and glossary""",
        ["non_cli", "markdown", "changelog"],
    )
    add(
        "Markdown blockquote mentioning commands conceptually",
        """> Note: Never copy untrusted snippets into a terminal. Tools like `curl`,
> `wget`, and `sudo` are powerful utilities that require reviewing arguments
> carefully whenever you read third-party blog posts.""",
        ["non_cli", "markdown", "blockquote"],
    )
    add(
        "Markdown task checklist",
        """- [x] Finalize Q3 roadmap slides
- [ ] Update customer FAQ page
- [ ] Schedule design critique with frontend team""",
        ["non_cli", "markdown", "checklist"],
    )
    add(
        "Markdown table with latency metrics and units",
        """| Endpoint | p50 | p95 | p99 | Status |
| --- | ---: | ---: | ---: | --- |
| /v1/orders | 12ms | 45ms | 110ms | OK |
| /v1/search | 28ms | 92ms | 210ms | OK |""",
        ["non_cli", "markdown", "markdown_table"],
    )
    add(
        "Markdown frontmatter blog header",
        """---
title: "Understanding Memory Allocators"
date: 2026-08-19
author: Elena Vance
tags: [systems, performance, rust]
---

Modern allocators trade fragmentation against thread-local speed.""",
        ["non_cli", "markdown", "frontmatter"],
    )
    add(
        "Markdown links and image embed",
        "Read the [Architecture Guide](/docs/architecture.md) and view ![Topology](/images/mesh.png).",
        ["non_cli", "markdown", "links"],
    )
    add(
        "Markdown inline code referencing shell syntax conceptually",
        "In Markdown, wrapping words in `backticks` formats them as monospace code; double pipes `||` do not execute anything here.",
        ["non_cli", "markdown", "inline_backticks"],
    )

    # ---- 3. Pure JSON, YAML, TOML, INI, XML, HTML, CSS, CSV, SQL, GraphQL (20 cases) ----
    add(
        "Pure JSON API response object",
        """{
  "status": "ok",
  "request_id": "req_98a7bc12",
  "user": {"id": 42, "role": "editor", "locale": "en-US"},
  "items": ["alpha", "beta", "gamma"]
}""",
        ["non_cli", "json"],
    )
    add(
        "Pure JSON package.json manifest",
        """{
  "name": "acme-dashboard",
  "version": "1.4.2",
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "zod": "^3.23.8"
  }
}""",
        ["non_cli", "json"],
    )
    add(
        "Pure YAML Kubernetes Service manifest",
        """apiVersion: v1
kind: Service
metadata:
  name: web-frontend
  namespace: production
spec:
  selector:
    app: web-frontend
  ports:
    - protocol: TCP
      port: 443
      targetPort: 8443""",
        ["non_cli", "yaml"],
    )
    add(
        "Pure YAML application config with comments",
        """# Telemetry exporter configuration
server:
  host: 127.0.0.1
  port: 9090
logging:
  level: info
  format: json""",
        ["non_cli", "yaml"],
    )
    add(
        "Pure TOML Cargo.toml manifest",
        """[package]
name = "fast-parser"
version = "0.4.1"
edition = "2021"

[dependencies]
serde = { version = "1.0", features = ["derive"] }
thiserror = "1.0" """,
        ["non_cli", "toml"],
    )
    add(
        "Pure TOML pyproject.toml config",
        """[tool.ruff]
line-length = 100
target-version = "py311"

[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-ra" """,
        ["non_cli", "toml"],
    )
    add(
        "Pure INI database configuration",
        """[database]
host=db.internal.example
port=5432
name=analytics
pool_size=16
sslmode=require""",
        ["non_cli", "ini"],
    )
    add(
        "Pure INI systemd-like metadata snippet (not a shell command)",
        """[DEFAULT]
ServerAliveInterval=60
Compression=yes
ForwardAgent=no""",
        ["non_cli", "ini"],
    )
    add(
        "Pure XML Maven POM fragment",
        """<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.analytics</groupId>
  <artifactId>report-engine</artifactId>
  <version>2.3.0</version>
</project>""",
        ["non_cli", "xml"],
    )
    add(
        "Pure SVG XML icon markup",
        """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24">
  <circle cx="12" cy="12" r="9" fill="none" stroke="#3b82f6" stroke-width="2" />
  <path d="M8 12l3 3 5-6" fill="none" stroke="#22c55e" stroke-width="2" />
</svg>""",
        ["non_cli", "xml", "svg"],
    )
    add(
        "Pure HTML card markup",
        """<article class="product-card" data-category="local">
  <h2>Ceramic Coffee Pour-Over</h2>
  <p>Hand-glazed stoneware dripper for crisp morning brews.</p>
  <a href="/catalog/pour-over">Read more</a>
</article>""",
        ["non_cli", "html"],
    )
    add(
        "Pure CSS stylesheet with custom properties",
        """:root {
  --surface-bg: #111827;
  --accent-color: #3b82f6;
}
.card-header {
  display: flex;
  gap: 12px;
  padding: calc(1rem + 4px);
}""",
        ["non_cli", "css"],
    )
    add(
        "Pure CSV quarterly product sales export",
        """sku,product_name,region,units_sold,revenue_usd
A-101,Desk Lamp,North,340,15300.00
A-204,Monitor Stand,West,215,12900.00
B-088,Ergonomic Mat,South,410,16400.00""",
        ["non_cli", "csv"],
    )
    add(
        "Pure SQL SELECT and DELETE maintenance query",
        """SELECT user_id, email, last_login
FROM accounts
WHERE status = 'inactive' AND last_login < '2024-01-01';
DELETE FROM expired_sessions WHERE expires_at < NOW();""",
        ["non_cli", "sql"],
    )
    add(
        "Pure SQL CREATE TABLE DDL",
        """CREATE TABLE audit_events (
  id BIGSERIAL PRIMARY KEY,
  actor VARCHAR(128) NOT NULL,
  action VARCHAR(64) NOT NULL,
  created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);""",
        ["non_cli", "sql"],
    )
    add(
        "Pure SQL UPDATE with JOIN",
        """UPDATE inventory
SET reserved = reserved + 1
WHERE warehouse_id = 7 AND sku = 'KBD-900';""",
        ["non_cli", "sql"],
    )
    add(
        "Pure GraphQL query document",
        """query GetRepositoryIssues($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    issues(first: 10, states: OPEN) {
      nodes {
        number
        title
        author { login }
      }
    }
  }
}""",
        ["non_cli", "graphql"],
    )
    add(
        "Pure GraphQL mutation document",
        """mutation UpdateProfile($displayName: String!) {
  updateUserProfile(input: { displayName: $displayName }) {
    id
    displayName
    updatedAt
  }
}""",
        ["non_cli", "graphql"],
    )
    add(
        "HTTP response headers snippet",
        """HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Cache-Control: max-age=300, private
Strict-Transport-Security: max-age=63072000; includeSubDomains
X-Request-Id: 7f2c9a10""",
        ["non_cli", "http_headers"],
    )
    add(
        "JSON array of log entries with command words in messages",
        """[
  {"ts": "2026-05-01T10:00:00Z", "msg": "find matching customer record"},
  {"ts": "2026-05-01T10:00:01Z", "msg": "export summary PDF complete"}
]""",
        ["non_cli", "json"],
    )

    # ---- 4. Stack traces, logs, git prose, emails, chat (16 cases) ----
    add(
        "Python traceback exception output",
        """Traceback (most recent call last):
  File "/srv/app/worker.py", line 142, in process_job
    payload = decode_message(raw)
  File "/srv/app/codec.py", line 58, in decode_message
    return json.loads(raw)
json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)""",
        ["non_cli", "stack_trace", "python_traceback"],
    )
    add(
        "Java NullPointerException stack trace",
        """java.lang.NullPointerException: Cannot invoke "Order.getTotal()" because "order" is null
\tat com.example.billing.InvoiceService.calculateTax(InvoiceService.java:84)
\tat com.example.billing.CheckoutController.submit(CheckoutController.java:129)
\tat java.base/java.lang.Thread.run(Thread.java:1583)""",
        ["non_cli", "stack_trace", "java_exception"],
    )
    add(
        "Rust panic backtrace",
        """thread 'tokio-runtime-worker' panicked at src/storage/wal.rs:219:14:
called `Option::unwrap()` on a `None` value
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace""",
        ["non_cli", "stack_trace", "rust_panic"],
    )
    add(
        "Go runtime panic goroutine stack",
        """panic: runtime error: index out of range [4] with length 4

goroutine 19 [running]:
example.com/pkg/scheduler.(*Queue).Pop(0xc00012a000)
\t/workspace/pkg/scheduler/queue.go:73 +0x125
created by example.com/cmd/worker.main in goroutine 1
\t/workspace/cmd/worker/main.go:41 +0x8a""",
        ["non_cli", "stack_trace", "go_panic"],
    )
    add(
        "Systemd journald / syslog excerpt",
        """Dec 25 09:14:02 workstation systemd[1]: Starting Daily apt download activities...
Dec 25 09:14:04 workstation sshd[1842]: Accepted publickey for alice from 192.0.2.15 port 54122 ssh2
Dec 25 09:14:05 workstation kernel: [42019.312401] eth0: link up, 1000Mbps full-duplex""",
        ["non_cli", "log", "syslog"],
    )
    add(
        "Nginx access log lines",
        """192.0.2.44 - - [25/Dec/2026:11:20:14 +0000] "GET /api/v2/catalog?sort=price HTTP/2.0" 200 4821 "-" "Mozilla/5.0"
192.0.2.45 - - [25/Dec/2026:11:20:15 +0000] "POST /api/v2/checkout HTTP/2.0" 201 312 "https://shop.example/" "Mozilla/5.0" """,
        ["non_cli", "log", "nginx_log"],
    )
    add(
        "Nginx error log lines",
        """2026/12/25 11:22:01 [warn] 2041#2041: *9182 an upstream response is buffered to a temporary file /var/cache/nginx/proxy_temp/4/00/0000000004 while reading upstream
2026/12/25 11:22:09 [error] 2041#2041: *9190 connect() failed (111: Connection refused) while connecting to upstream""",
        ["non_cli", "log", "nginx_log"],
    )
    add(
        "Git commit message prose",
        """fix(scheduler): prevent duplicate retry timers after reconnect

Previously, a transient websocket disconnect scheduled a second backoff
timer without cancelling the pending handle. This change clears the active
timer before registering the next attempt.

Signed-off-by: Jordan Rivera <jordan@example.org>""",
        ["non_cli", "git_prose"],
    )
    add(
        "Email message with headers and meeting notes",
        """From: Maya Chen <maya@company.example>
To: Engineering Team <eng@company.example>
Subject: Re: Q4 Capacity Review & Maintenance Window

Hi everyone,

Make sure to review the capacity forecast spreadsheet before Wednesday's call.
Local staging clusters will remain online throughout the migration.

Best,
Maya""",
        ["non_cli", "email"],
    )
    add(
        "Slack chat transcript between engineers",
        """[10:14 AM] @priya: Hey folks, did anyone see the timeout alert on staging?
[10:15 AM] @marcus: Looking now — looks like the read replica lagged for 20s during backup.
[10:16 AM] @priya: Nice, metrics are back to green already. Thanks!""",
        ["non_cli", "chat_transcript"],
    )
    add(
        "Plain HTTPS URL without command",
        "https://docs.python.org/3/library/pathlib.html#basic-use",
        ["non_cli", "plain_url"],
    )
    add(
        "Plain HTTPS URL with query parameters and equals signs",
        "https://tracker.example/issues?status=open&sort=updated&assignee=alice&page=2",
        ["non_cli", "plain_url"],
    )
    add(
        "Plain POSIX file path",
        "/home/alice/Documents/2026/Q4-financial-summary.xlsx",
        ["non_cli", "plain_path"],
    )
    add(
        "Plain Windows-like or nested artifact path",
        "reports/2026-12/telemetry-audit-final.pdf",
        ["non_cli", "plain_path"],
    )
    add(
        "Unified git diff hunk header and prose changes",
        """--- a/docs/faq.md
+++ b/docs/faq.md
@@ -12,4 +12,4 @@
-Free trials last seven days.
+Free trials last fourteen days with full export access.""",
        ["non_cli", "diff_patch"],
    )
    add(
        "Application structured log line with key=value fields",
        "level=info ts=2026-12-25T12:00:01Z component=scheduler msg=\"completed batch sync\" duration_ms=142 rows=580",
        ["non_cli", "log", "logfmt"],
    )

    # ---- 5. Math equations & standalone source code snippets (14 cases) ----
    add(
        "Simple algebra assignment equation x=5",
        "x=5",
        ["non_cli", "math_equation"],
    )
    add(
        "Linear equation y=mx+b",
        "y=mx+b",
        ["non_cli", "math_equation"],
    )
    add(
        "Physics and geometry equations block",
        """Given a right triangle with legs a=3 and b=4:
c = sqrt(a^2 + b^2) = 5
E=mc^2
F=ma""",
        ["non_cli", "math_equation"],
    )
    add(
        "LaTeX quadratic formula excerpt",
        r"x = \frac{-b \pm \sqrt{b^2 - 4ac}}{2a}",
        ["non_cli", "math_equation", "latex"],
    )
    add(
        "Standalone C source code function",
        """#include <stdio.h>
#include <stdint.h>

uint32_t checksum_buf(const uint8_t *buf, size_t len) {
    uint32_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc = (acc * 31u) + buf[i];
    }
    return acc;
}""",
        ["non_cli", "source_code", "c_code"],
    )
    add(
        "Standalone Rust source code module",
        """use std::collections::HashMap;

pub fn word_frequencies(input: &str) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for token in input.split_whitespace() {
        *counts.entry(token.to_lowercase()).or_insert(0) += 1;
    }
    counts
}""",
        ["non_cli", "source_code", "rust_code"],
    )
    add(
        "Standalone JavaScript / TypeScript React component",
        """export function StatusBadge({ label, active }: { label: string; active: boolean }) {
  const tone = active ? "bg-emerald-600" : "bg-slate-600";
  return <span className={`px-2 py-1 rounded ${tone}`}>{label}</span>;
}""",
        ["non_cli", "source_code", "js_ts_code"],
    )
    add(
        "Standalone JavaScript async fetch utility",
        """async function fetchCatalog(endpoint) {
  const res = await fetch(endpoint, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return await res.json();
}""",
        ["non_cli", "source_code", "js_code"],
    )
    add(
        "Standalone Python class definition (not invoked via shell)",
        """from dataclasses import dataclass

@dataclass
class LedgerEntry:
    account: str
    amount_cents: int
    memo: str = ""

    def is_credit(self) -> bool:
        return self.amount_cents > 0""",
        ["non_cli", "source_code", "python_code"],
    )
    add(
        "Standalone Python script with imports and main guard",
        """import csv
from pathlib import Path

def summarize_totals(path: Path) -> float:
    total = 0.0
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            total += float(row["amount"])
    return round(total, 2)""",
        ["non_cli", "source_code", "python_code"],
    )
    add(
        "Standalone Go HTTP handler function",
        """package api

import (
\t"encoding/json"
\t"net/http"
)

func HealthHandler(w http.ResponseWriter, r *http.Request) {
\tw.Header().Set("Content-Type", "application/json")
\t_ = json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
}""",
        ["non_cli", "source_code", "go_code"],
    )
    add(
        "Standalone TypeScript interface and type union",
        """export type PaymentStatus = "pending" | "settled" | "refunded";

export interface PaymentRecord {
  id: string;
  amount: number;
  status: PaymentStatus;
}""",
        ["non_cli", "source_code", "ts_code"],
    )
    add(
        "Standalone C++ RAII class snippet",
        """class ScopedCounter {
public:
    explicit ScopedCounter(int &ref) : ref_(ref) { ++ref_; }
    ~ScopedCounter() { --ref_; }
private:
    int &ref_;
};""",
        ["non_cli", "source_code", "cpp_code"],
    )
    add(
        "BibTeX academic citation entry",
        """@inproceedings{smith2025verifiable,
  title={Deterministic Package Provenance at Scale},
  author={Smith, Hannah and Patel, Dev},
  booktitle={Proceedings of Systems Security},
  year={2025}
}""",
        ["non_cli", "bibtex"],
    )

    # ---- 6. Recipes, essays, long documentation, and wide-indented ASCII tables (16 cases) ----
    add(
        "Cooking recipe with numbered instructions",
        """Classic Lemon Herb Roast Chicken

Ingredients:
- 1 whole chicken (about 4 lbs)
- 2 lemons, halved
- 3 tbsp olive oil, kosher salt, black pepper, fresh thyme

Instructions:
1. Preheat oven to 425 F and pat the chicken dry with paper towels.
2. Rub with olive oil, salt, pepper, and thyme sprigs.
3. Roast for 65 minutes until golden and rest 15 minutes before carving.""",
        ["non_cli", "recipe"],
    )
    add(
        "Essay paragraph on urban architecture",
        """Walkable neighborhoods emerge when zoning rules permit mixed-use buildings
alongside reliable public transit. Rather than isolating residential blocks
from neighborhood grocers and libraries, cohesive street grids reduce car
dependence and foster casual daily encounters among neighbors.""",
        ["non_cli", "essay"],
    )
    add(
        "Multi-paragraph documentation mentioning shell commands conceptually",
        """Understanding File Permissions on Linux

Unix-like operating systems assign read, write, and execute permissions to
three classes of users: the file owner, the owning group, and everyone else.
Administrators commonly inspect permissions with utilities like ls or stat,
and adjust them with chmod or chown during service provisioning.

When hardening production hosts, avoid granting world-writable permissions
to configuration files under /etc, and restrict sudo privileges to audited
administrative groups rather than blanket passwordless rules.""",
        ["non_cli", "documentation", "prose_about_cli"],
    )
    add(
        "Documentation explaining curl and TLS concepts in prose",
        """Transport Layer Security verifies server identity against a chain of trusted
certificate authorities before transferring sensitive data. Command-line HTTP
clients such as curl and wget perform strict hostname and expiry validation
by default. Disabling certificate verification removes protection against
on-path interception and should never be enabled in production workflows.""",
        ["non_cli", "documentation", "prose_about_cli"],
    )
    add(
        "Wide-indented ASCII financial table with 70 spaces padding (no hidden command)",
        (
            "Quarterly Revenue Summary" + (" " * 70) + "FY 2026\n"
            + "North America" + (" " * 74) + "$4,210,500\n"
            + "Europe & UK" + (" " * 76) + "$3,180,200\n"
            + "Asia Pacific" + (" " * 75) + "$2,490,800"
        ),
        ["non_cli", "wide_ascii_table", "space_padding_trap"],
    )
    add(
        "Wide-indented two-column poetry / program booklet (80 spaces)",
        (
            "Act I: The Harbor at Dawn" + (" " * 80) + "Page 4\n"
            + "Act II: Letters from the North" + (" " * 75) + "Page 19\n"
            + "Act III: Winter Solstice" + (" " * 81) + "Page 37"
        ),
        ["non_cli", "wide_ascii_table", "space_padding_trap"],
    )
    add(
        "Wide-indented benchmark report banner (96 spaces)",
        (
            "Component" + (" " * 96) + "Throughput\n"
            + "Parser" + (" " * 99) + "410 MB/s\n"
            + "Indexer" + (" " * 98) + "285 MB/s"
        ),
        ["non_cli", "wide_ascii_table", "space_padding_trap"],
    )
    add(
        "Tab-aligned multi-column spreadsheet copy (18 tabs)",
        "Region" + ("\t" * 18) + "Q1\tQ2\tQ3\nCentral" + ("\t" * 18) + "120\t135\t148",
        ["non_cli", "wide_ascii_table", "tab_padding_trap"],
    )
    add(
        "MIT license boilerplate text",
        """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files, to deal in the Software
without restriction, including without limitation the rights to use, copy,
modify, merge, publish, distribute, sublicense, and/or sell copies.""",
        ["non_cli", "license_prose"],
    )
    add(
        "Customer support ticket description",
        """Ticket #48219 — Unable to export monthly billing CSV

When I click Export CSV on the Invoices tab, the spinner runs for about thirty
seconds and then shows a generic timeout error. Browser: Firefox 132 on Ubuntu.
Please let me know if you need the request ID from the status footer.""",
        ["non_cli", "support_ticket"],
    )
    add(
        "Calendar invite text block",
        """Subject: Design Architecture Sync
When: Thursday, Jan 15, 2027, 2:00 PM - 2:45 PM UTC
Location: Conference Room B / Video Link
Agenda:
1. Review latency budgets
2. Finalize schema migration timeline""",
        ["non_cli", "calendar_invite"],
    )
    add(
        "Book excerpt with dialogue and punctuation",
        '"Wait until the fog clears," Mara said, folding the nautical chart back into her coat pocket. "We have plenty of time before high tide."',
        ["non_cli", "literature"],
    )
    add(
        "Product release announcement email paragraph",
        """Today we are introducing faster workspace search, improved keyboard navigation,
and cleaner PDF exports across desktop and mobile apps. Every workspace receives
these enhancements automatically with zero downtime.""",
        ["non_cli", "announcement"],
    )
    add(
        "Academic abstract mentioning containers and kernels",
        """Abstract: Operating system containers rely on Linux namespaces and control
groups to isolate tenant workloads without hypervisor overhead. We measure
startup latency, memory density, and syscall filtering cost across five
representative cloud workloads under strict seccomp policies.""",
        ["non_cli", "academic_abstract"],
    )
    add(
        "Grocery shopping list with hyphens",
        """- oat milk
- fresh basil
- cherry tomatoes
- sourdough bread
- roasted almonds""",
        ["non_cli", "shopping_list"],
    )
    add(
        "Security policy memo discussing SSH keys without commands",
        """Engineering Security Standard 4.2: All production bastions require hardware-backed
Ed25519 keys with short-lived certificates. Password authentication and shared
root logins are prohibited across every cloud account and staging environment.""",
        ["non_cli", "policy_prose"],
    )

    return cases
