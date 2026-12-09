# Changelog

Releases are git tags. Each section below is the public release note for that tag.

## 0.1.0

First version: `NemesIIS::Separator_URI` and `NemesIIS::Separator_URI_2xx` notices and
`nemesiis.log`. An interim 1xx reply is skipped, so a request answered `100 Continue` and then
2xx is logged with the final status and raises `Separator_URI_2xx`.
