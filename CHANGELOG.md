# Changelog

Releases are git tags. Each section below is the public release note for that tag.

## 0.2.1

Documentation only: the README has a section on blocking (which notice to block on, what the drop
action needs, what blocking does not cover) and says where site settings belong.

## 0.2.0

Detection rule changed: a request is flagged only when its decoded path has a separator-class
character, a curly or full-width double quote and a noncanonical dot directory (`/.../`, `/.. /`).
Separators alone appear in ordinary URLs and are no longer flagged.

- The path is decoded from the request target as sent, in up to `decode_passes` (4) rounds of
  `%XX`/`%uXXXX` decoding, so nested encodings are seen and `%uXXXX` is read as UTF-8.
  `NemesIIS::sep_u` is removed.
- Only the path is inspected, not the query string.
- `nemesiis.log`: new columns `decode_rounds` and `limited`. `chain` no longer counts `/.../`.
- New options `decode_passes` and `max_path_bytes`; new patterns `quote_bytes` and `dot_dir`.
- A request whose path could be inspected only in part and was not flagged raises the weird
  `nemesiis_path_partly_inspected`.
- New function `NemesIIS::inspect()`, which decodes and inspects one request target.

## 0.1.0

First version: `NemesIIS::Separator_URI` and `NemesIIS::Separator_URI_2xx` notices and
`nemesiis.log`. An interim 1xx reply is skipped, so a request answered `100 Continue` and then
2xx is logged with the final status and raises `Separator_URI_2xx`.
