# @TEST-DOC: Standalone over the 24-connection synthetic trace plus a benign tail connection (Traces/make-trace.py).
# A request is flagged when its decoded path has a separator, a curly or full-width quote and a dot directory.
# Flagged (Separator_URI): 198.51.100.1 enc U+2028, .2 raw U+2028 (200), .3 enc U+200A, .4 %u-encoded,
# .5 double-encoded (2 decode rounds), .8 keep-alive 2nd request (200), .9 keep-alive 1st request (404, 2nd benign
# 200), .10 no reply, .12 U+0085 with full-width quote, .13 U+200A+U+2028, .14 answered 100 Continue then 200,
# .20 "/.. /" dot directory, .21 POST with U+200A in every line-separator position and inert VB structure,
# .22 the shape as the 4th keep-alive request, .23 U+2000-U+2009 and U+2029 (one notice, 11 log lines: notices
# are suppressed per client/server), .24 the .21 request with U+2028.
# Separator_URI_2xx: .2, .8 and .14 only (.9 must NOT get one: its 200 is the benign request; .14 must be
# logged with 200, not with the interim 100).
# Silent: .6 benign, 10.0.0.20 outbound, .11 exempt, .15 typographic spaces in a file name, .16 traversal probe
# with U+2000 but no quote, .17 separator only in the query, .18 no dot directory, .19 no quote.
# Default policy: log only, no EMAIL, no DROP.
#
# @TEST-EXEC: zeek -C -r $TRACES/nemesiis-synthetic.pcap $PACKAGE %INPUT
# @TEST-EXEC: zeek-cut note src actions msg < notice.log > notices.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: zeek-cut id.orig_h id.resp_h trans_depth method host uri separators chain decode_rounds limited status_code resp_len < nemesiis.log > nemesiis.out
# @TEST-EXEC: btest-diff nemesiis.out
# @TEST-EXEC: test "$(grep -c 'Separator_URI	' notices.out)" = "16"
# @TEST-EXEC: test "$(grep -c Separator_URI_2xx notices.out)" = "3"
# @TEST-EXEC: test "$(grep Separator_URI_2xx notices.out | cut -f2 | sort | tr '\n' ' ')" = "198.51.100.14 198.51.100.2 198.51.100.8 "
# @TEST-EXEC: ! grep -qE '198\.51\.100\.(6|11|15|16|17|18|19|99)	|10\.0\.0\.20' notices.out nemesiis.out
# @TEST-EXEC: ! grep -qE 'ACTION_EMAIL|ACTION_DROP' notices.out
# @TEST-EXEC: test "$(grep '^198.51.100.5	' nemesiis.out | cut -f9)" = "2"
# @TEST-EXEC: test "$(wc -l < nemesiis.out)" = "26"
# Cases a U+2028-only, first-3-requests detector misses or downgrades:
# @TEST-EXEC: grep -q '^198.51.100.21	.*	POST	.*	U+200A	T	' nemesiis.out
# @TEST-EXEC: test "$(grep '^198.51.100.22	' nemesiis.out | cut -f3)" = "4"
# @TEST-EXEC: test "$(grep '^198.51.100.23	' nemesiis.out | cut -f7 | tr '\n' ' ')" = "U+2000 U+2001 U+2002 U+2003 U+2004 U+2005 U+2006 U+2007 U+2008 U+2009 U+2029 "

# A site config file (scripts/site/site.cfg) may exist next to the package; these tests check the
# package defaults, so it is not read.
@load base/frameworks/config
redef Config::config_files = {};

redef Site::local_nets = { 10.0.0.0/8 };
redef Site::private_address_space_is_local = F;
redef NemesIIS::exempt_clients = { 198.51.100.11/32 };
