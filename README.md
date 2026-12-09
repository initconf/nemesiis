# nemesiis

Zeek detection for CVE-2026-142748 ("NemesIIS"), an ASP.NET code-injection flaw reached through the
URL path of a request to IIS.

## What it detects

The public exploit closes the `#ExternalSource("...")` line that the ASP.NET Visual Basic code
generator writes, by putting a line separator (U+2028) and curly quotes into the URL path. U+200A
(hair space) has also been used in its place. The package flags an HTTP request from a non-local
client to a local server (as defined by `Site::local_nets`) whose URI contains any of:

- U+2000–U+200A, U+2028, U+2029 or U+0085, raw or %-encoded (matched on Zeek's `unescaped_URI`,
  where `%E2%80%A8` is already decoded to bytes);
- the same code points written as `%uXXXX` (matched on `original_URI`: Zeek decodes `%u` escapes
  as UTF-16, so `%u2028` becomes the bytes `20 28` in `unescaped_URI`).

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
| `separators` | code points found, sorted, e.g. `U+200A,U+2028` |
| `chain` | the URI also has a marker of the public exploit path: `winsxs`, `aspnet_webadmin`, a cookieless `/(X(` segment or `/.../` |
| `status_code`, `resp_len` | reply status and body length; unset if no reply |

Example, from the test trace (`tests/Traces/make-trace.py`):

```
id.orig_h      trans_depth uri                                         separators chain status_code
198.51.100.3   1           /(X(A))/a%E2%80%9D%E2%80%8Ax/dummy.aspx     U+200A     T     400
198.51.100.8   2           /b%E2%80%A8c                                U+2028     F     200
198.51.100.10  1           /d%E2%80%A8e                                U+2028     F     -
```

No built-in log is changed. All state is per connection, so a cluster needs no extra messages.

## Install

    zkg install https://github.com/initconf/nemesiis

zkg loads installed packages through `@load packages` in `local.zeek`. Without zkg, clone the
repository into a directory on `ZEEKPATH` and add to `local.zeek`:

    @load nemesiis/scripts

Nothing is compiled. The package needs Zeek 8.1.1 or later.

`Site::local_nets` must cover the web servers to watch: only requests from an address outside it
to an address inside it are examined. If it is not set, nothing is flagged.

## Tuning (all `&redef` or `option`)

| Name | Default | Purpose |
|---|---|---|
| `NemesIIS::email_notes` | `{}` | notice types that get `ACTION_EMAIL` |
| `NemesIIS::drop_notes` | `{}` | notice types that get `ACTION_DROP` (non-local, non-exempt source only); needs a NetControl backend to have an effect |
| `NemesIIS::exempt_clients` | `{}` | client subnets never flagged, e.g. your own scanners |
| `NemesIIS::suppress` | `10 min` | `Separator_URI` suppression per client/server pair |
| `NemesIIS::sep_bytes`, `sep_u`, `chain_marks` | see `scripts/main.zeek` | the patterns |

Example site file, loaded after the package:

    redef NemesIIS::email_notes += { NemesIIS::Separator_URI_2xx };
    redef NemesIIS::exempt_clients += { 192.0.2.0/24 };

## Blind spots

- Only cleartext HTTP to a monitored address. Requests over TLS, including everything fronted by a
  CDN or reverse proxy that terminates TLS, are not visible.
- Packet loss can drop a single-request attack entirely.
- A 2xx is a status code, not proof of code execution: a catch-all page also answers 200.
- Double-encoded URIs (`%25E2%80%A8`) are decoded once by Zeek and are not matched.
- Other characters that a vulnerable server might accept as a line break are not covered.
- A raw separator in `uri` is written by the ASCII writer as UTF-8 (it is valid UTF-8, so it is not
  `\x`-escaped).

## Verification

- Synthetic traces cover: raw, %-encoded and %u-encoded U+2028, U+200A, U+0085, two separators in
  one URI, keep-alive connections (the 2xx notice must follow the matching request), a `100 Continue`
  before the final reply, a request with no reply, an outbound request, an exempt client and a benign request.
- Tests: standalone, site options, and a real cluster (manager as logger, proxy, two workers) on both
  the ZeroMQ and the Broker backends.
- The tests pass on Zeek 8.1.1, 8.2.1 and 9.0.0-dev. `depends` names the oldest of these.
- Zeek 7.x and 8.0.x are untested. `unescape_URI()`, which the main match relies on, has the same
  source in Zeek 7.2.1, 8.0.1 and 8.1.1, and every function and event the scripts use is present
  in 7.2.1 and 8.0.1, but the scripts have not been run there.
- False positives: the raw and %-encoded separator pattern was checked against several days of
  real inbound HTTP traffic and matched no benign request. That check used logged (already
  unescaped) URIs, so the `%uXXXX` pattern, which is matched on the original URI, has no
  false-positive measurement. Requests to outside web sites do contain these characters, which
  is why only inbound requests are flagged. Measure on your own traffic before turning on
  `ACTION_EMAIL` or `ACTION_DROP`.
