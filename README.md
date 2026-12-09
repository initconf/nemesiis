# nemesiis

Zeek detection for CVE-2026-142748 ("NemesIIS"), an ASP.NET code-injection flaw reached through the
URL path of a request to IIS.

## What it detects

The public exploit closes the `#ExternalSource("...")` line that the ASP.NET Visual Basic code
generator writes, by putting a line separator (U+2028) and curly quotes into the URL path, and
reaches the vulnerable page through a legacy `/.../` traversal. U+200A (hair space) has also been
used in place of U+2028. The package flags an HTTP request from a non-local client to a local server
(as decided by `Site::is_local_addr`, see Install) whose decoded **path** (the part before the first literal `?`)
contains all three of:

- a separator-class character: U+2000–U+200A, U+2028, U+2029 or U+0085;
- a curly or full-width double quote: U+201C, U+201D or U+FF02;
- a noncanonical dot directory: `/.../` (three or more dots) or `/.. /` (two dots and spaces),
  with either slash direction.

Separator characters alone are common in ordinary URLs (typographic spaces in file names), so they
are not flagged without the other two.

The path is decoded from the request target as sent (not from Zeek's `unescaped_URI`), in up to
`decode_passes` rounds of `%XX` and `%uXXXX` decoding, with `%uXXXX` converted to UTF-8. Double- and
triple-encoded forms are therefore seen.

Every separator-class character counts, not only U+2028; every request on a connection is
inspected; the reply is followed (`Separator_URI_2xx`); and each flagged request is written to
`nemesiis.log`.

| Notice | When | Default |
|---|---|---|
| `NemesIIS::Separator_URI` | the request is seen | notice.log only; suppressed 10 min per client/server pair |
| `NemesIIS::Separator_URI_2xx` | the server answers that request with 2xx | notice.log only |

`nemesiis.log` has one line per flagged request, written when its reply is complete, or at
connection end if no reply came:

| Field | Meaning |
|---|---|
| `ts`, `uid`, `id`, `trans_depth` | request time, connection, request number within the connection |
| `method`, `host`, `uri` | request line and Host header; `uri` as sent (not unescaped), whole |
| `separators` | code points found in the decoded path, sorted, e.g. `U+200A,U+2028` |
| `chain` | the decoded path also has a marker of the public exploit path: `winsxs`, `aspnet_webadmin` or a cookieless `/(X(` segment |
| `decode_rounds` | decoding rounds that changed the path; 2 or more means nested encoding |
| `limited` | only part of the path was inspected (longer than `max_path_bytes`, or still encoded after `decode_passes`) |
| | a request that is *not* flagged for that reason has no line here; it raises the weird `nemesiis_path_partly_inspected` in `weird.log` |
| `status_code`, `resp_len` | reply status and body length; unset if no reply |

Example, from the test trace (`tests/Traces/make-trace.py`):

```
id.orig_h      trans_depth separators chain decode_rounds status_code
198.51.100.3   1           U+200A     T     1             400
198.51.100.5   1           U+2028     T     2             404
198.51.100.8   2           U+2028     F     1             200
198.51.100.10  1           U+2028     F     1             -
```

No built-in log is changed. All state is per connection, so a cluster needs no extra messages.

## Install

    zkg install https://github.com/initconf/nemesiis

zkg loads installed packages through `@load packages` in `local.zeek`. Without zkg, clone the
repository as `nemesiis` inside a directory that is on `ZEEKPATH` and add to `local.zeek`:

    @load nemesiis/scripts

Nothing is compiled. The package needs Zeek 8.1.1 or later.

Only requests from a non-local client to a local server are examined, as decided by
`Site::is_local_addr`:

- Web servers on public addresses must be covered by `Site::local_nets`, or their requests are
  not examined.
- By default Zeek treats private address space as local
  (`Site::private_address_space_is_local = T`). Clients with private addresses are then never
  flagged, which includes every client seen behind a load balancer or proxy that rewrites the
  source address.

## Tuning (all `&redef` or `option`)

| Name | Default | Purpose |
|---|---|---|
| `NemesIIS::email_notes` | `{}` | notice types that get `ACTION_EMAIL` |
| `NemesIIS::drop_notes` | `{}` | notice types that get `ACTION_DROP` (non-local, non-exempt source only); needs a NetControl backend to have an effect |
| `NemesIIS::exempt_clients` | `{}` | client subnets never flagged, e.g. your own scanners |
| `NemesIIS::suppress` | `10 min` | `Separator_URI` suppression per client/server pair (`redef` only) |
| `NemesIIS::decode_passes` | `4` | decoding rounds applied to the path |
| `NemesIIS::max_path_bytes` | `32768` | path bytes inspected; a longer path is cut and marked `limited` |
| `NemesIIS::sep_bytes`, `quote_bytes`, `dot_dir`, `chain_marks` | see `scripts/main.zeek` | the patterns (`redef` only) |

The package's own notice policy is `scripts/notice-policy.zeek`. It only adds the actions named in
`email_notes` and `drop_notes`; a `Notice::policy` hook in your site configuration can act on the
two notice types as well.

## Site configuration

The package runs as installed, with the defaults above (log only). There are three ways to set
the options for your site.

1. **A config file next to the package** (a clone of the repository). Copy
   `scripts/site/site.cfg.example` to `scripts/site/site.cfg` and edit it. Loading the package is
   then enough, with no further line in `local.zeek`: the package's `__load__.zeek` sees the file,
   registers it with Zeek's Config framework and loads Zeek's drop action
   (`frameworks/notice/actions/drop`). `site.cfg` is ignored by git, and the public package never
   contains one. The file has to exist when Zeek starts.
2. **A config file kept elsewhere** (the way to go with `zkg`, because `zkg upgrade` replaces the
   installed package directory and a `site.cfg` inside it is lost). Copy the example, which a zkg
   install puts in `<zkg script_dir>/packages/nemesiis/site/`, to a place of your own and add to
   `local.zeek`:

       redef Config::config_files += { "/etc/zeek/nemesiis.cfg" };
       @load frameworks/notice/actions/drop     # only if the file sets drop_notes

3. **`redef`s in `local.zeek`**, after the package is loaded:

       redef NemesIIS::email_notes += { NemesIIS::Separator_URI_2xx };
       redef NemesIIS::exempt_clients += { 192.0.2.0/24 };

What to know about a config file:

- It can set the options: `email_notes`, `drop_notes`, `exempt_clients`, `decode_passes` and
  `max_path_bytes`. `suppress` and the patterns are constants and need a `redef`.
- A value in the file **replaces** the option's value, including one set by `redef`. Do not set
  the same option in both places, or in two config files.
- A line that is added or changed takes effect within seconds, without a restart. A line that is
  removed or commented out does not: the option keeps its last value until Zeek restarts.
- Format: option name, a TAB, the value. Full names for notice types
  (`NemesIIS::Separator_URI`), a prefix length on every subnet (`192.0.2.7/32`), no space after
  the commas in a list of notice types, no comment after a value. A line that cannot be read is
  skipped with a warning in `reporter.log`, and the option keeps its previous value: check
  `config.log` after a change.
- The file is read at startup: a notice raised in the first moments, before it has been read,
  gets the defaults.
- A drop needs a NetControl backend. Without one, Zeek's drop action logs an error for every
  drop it cannot carry out.

## Blocking

`NemesIIS::Separator_URI` is the notice to block on. `Separator_URI_2xx` is only raised for a
request that already raised `Separator_URI` from the same client, so it never names a client the
first notice missed. A reasonable split is to drop on the first and send mail on the second. In
a config file (see Site configuration) that is:

    NemesIIS::drop_notes	NemesIIS::Separator_URI
    NemesIIS::email_notes	NemesIIS::Separator_URI_2xx

or, with `redef`s in `local.zeek`:

    @load frameworks/notice/actions/drop
    redef NemesIIS::drop_notes += { NemesIIS::Separator_URI };
    redef NemesIIS::email_notes += { NemesIIS::Separator_URI_2xx };

`ACTION_DROP` is carried out by Zeek's `frameworks/notice/actions/drop` script through NetControl,
so it needs that script loaded and a NetControl backend configured. The package adds the action
only for a non-local source that is not in `exempt_clients`. If you block through your own
`Notice::policy` hook instead, match on `n$note == NemesIIS::Separator_URI`.

What blocking does not do:

- It is reactive. The exploit is one request, and that request has reached the server when the
  notice is raised. The block stops later requests from that address.
- A request that could be inspected only in part and was not flagged raises the weird
  `nemesiis_path_partly_inspected`, not a notice, so nothing is blocked. Watch `weird.log` for it.
- `Separator_URI` is suppressed for `NemesIIS::suppress` (10 minutes) per client/server pair, and
  Zeek does not run the notice policy for a suppressed notice. If your blocks expire sooner than
  that, a repeat inside the window is not blocked again: lower `NemesIIS::suppress` with a `redef`
  (it cannot be set in a config file).

## Blind spots

- Only cleartext HTTP to a monitored address. Requests over TLS, including everything fronted by a
  CDN or reverse proxy that terminates TLS, are not visible.
- Packet loss can drop a single-request attack entirely.
- A 2xx is a status code, not proof of code execution: a catch-all page also answers 200. The
  reverse also holds: injected code can run before ASP.NET returns an error, so a 4xx or 5xx does
  not show that the attempt failed.
- An exploit variant that reaches its target without a `/.../`-style dot directory, or without a
  curly quote, is not flagged.
- Separators in the query string are not inspected.
- A path longer than `max_path_bytes`, or encoded more than `decode_passes` times, is inspected
  only in part. If the inspected part does not show the exploit structure, the request is not
  flagged; `weird.log` gets `nemesiis_path_partly_inspected`.
- Dot-directory and quote variants other than those listed above are not matched, for example a
  tab instead of the space in `/.. /`, or a quote written in a single-byte code page.
- Other characters that a vulnerable server might accept as a line break are not covered.
- A raw separator in `uri` is written by the ASCII writer as UTF-8 (it is valid UTF-8, so it is not
  `\x`-escaped).

## Verification

- Synthetic traces cover: raw, %-encoded, %u-encoded and double-encoded U+2028, U+200A, U+0085 with
  a full-width quote, two separators in one path, both dot-directory forms, keep-alive connections
  (the 2xx notice must follow the matching request), a `100 Continue` before the final reply, a
  request with no reply, an outbound request, an exempt client, a benign request, and requests that
  must stay silent: typographic spaces in a file name, a traversal probe with a separator but no
  quote, a separator only in the query, and the exploit shape without a dot directory or without a
  quote.
- The trace also holds cases that Corelight's CVE-2026-142748 package, at its default settings,
  reports at a lower level or not at all; this was checked by running it on the same trace:
  a POST with U+200A in every line-separator position and inert VB structure (its
  `Suspicious_Path` only; the same request with U+2028 is its `Code_Injection_Path`), the exploit
  shape as the 4th request on a keep-alive connection (no notice: it inspects the first three), and
  U+2000–U+2009 and U+2029 in the line-separator position (`Suspicious_Path` only).
- A separate test calls `NemesIIS::inspect()` directly: paths longer than 10,000 bytes, a
  separator on an internal search boundary, absolute-form targets with either slash direction,
  five rounds of encoding and a path longer than `max_path_bytes`.
- A test of the site configuration: a copy of the package with `site.cfg.example` saved as
  `site.cfg` is loaded with one `@load`, with and without the drop line, and without the file.
- Tests: standalone, site options, and a real cluster (manager as logger, proxy, two workers) on both
  the ZeroMQ and the Broker backends.
- The tests pass on Zeek 8.1.1, 8.2.1 and 9.0.0-dev. `depends` names the oldest of these.
- Zeek 7.x and 8.0.x are untested: the scripts have not been run there.
- False positives: the rule was run over a set of real request records selected because they
  contained exploit markers, separators or curly quotes. It flagged the same requests as Corelight's
  package, and none of the requests that had separators without the exploit structure (typographic
  spaces in file names, traversal probes). Measure on your own traffic before turning on
  `ACTION_EMAIL` or `ACTION_DROP`.

## Relation to Corelight's package

Corelight publishes its own detection for this CVE,
[corelight/cve-2026-142748](https://github.com/corelight/cve-2026-142748). The comparison below is
with its commit 27b611c, at default settings.

**What this package does that Corelight's does not**

| | nemesiis | Corelight's package |
|---|---|---|
| Line-separator characters | every separator-class character counts (U+2000–U+200A, U+2028, U+2029, U+0085), and the ones found are named in the log | only U+2028 raises the higher-level notice |
| Requests inspected | every request on a connection | the first three (an option) |
| Direction | only requests from a non-local client to a local server | every request |
| The server's answer | followed: `Separator_URI_2xx` when the reply is 2xx; status and body length logged; an interim `100 Continue` is skipped; a request with no reply is still logged | not looked at |
| Own log | `nemesiis.log`, one line per flagged request | notices only |
| A path longer than `max_path_bytes` | the first `max_path_bytes` are inspected | not inspected; a notice says so |
| Site controls | exempt client subnets; options naming the notices to mail or drop; a site config file read with the package | notice suppression and context options |

**What Corelight's package has that this one does not**

- `Suspicious_Path`: a quote and a dot directory in one path are reported even without a
  separator. Here a separator is required as well.
- `Code_Injection_Path`: a higher-level notice when the path also holds Visual Basic code
  structure.
- `Inspection_Limit`: a notice when a limit prevented full inspection. Here that is a weird
  (`nemesiis_path_partly_inspected`).
- Suricata rules and an HTTP/2 adapter.
- A bound on how much of the URI is copied into a notice.

**What is adapted from it**

Two parts of `scripts/main.zeek`, about 50 of its 265 lines:

- the routine that decodes the request path: `decode_token` and the decoding steps in `inspect()`
  (path taken from the request target as sent, cut at the first `?`, decoded in rounds), with the
  `decode_passes` and `max_path_bytes` options and their defaults;
- the two patterns for a Unicode double quote and a noncanonical dot directory, and the idea of
  requiring both in the same path.

Everything else is this package's own: the separator rule, direction, reply tracking, the log, the
notice policy, the site configuration, and all tests and traces.

Corelight's code is Copyright (c) 2026, Corelight, Inc., and used under the BSD 3-Clause License;
the licence text is in [`COPYING.corelight`](COPYING.corelight). Corelight has not reviewed or
endorsed this package.
