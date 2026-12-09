# @TEST-DOC: Standalone over the 14-connection synthetic trace plus a benign tail connection (Traces/make-trace.py).
# Flagged (Separator_URI): 198.51.100.1 enc U+2028, .2 raw U+2028 (200), .3 enc U+200A, .4 %u2028, .5 WinSxS,
# .8 keep-alive 2nd request (200), .9 keep-alive 1st request (404, 2nd benign 200), .10 no reply, .12 U+0085,
# .13 U+200A+U+2028, .14 answered 100 Continue then 200. Separator_URI_2xx: .2, .8 and .14 only (.9 must NOT get
# one: its 200 is the benign request; .14 must be logged with 200, not with the interim 100).
# Silent: .6 benign, 10.0.0.20 outbound, .11 exempt. Default policy: log only, no EMAIL, no DROP.
#
# @TEST-EXEC: zeek -C -r $TRACES/nemesiis-synthetic.pcap $PACKAGE %INPUT
# @TEST-EXEC: zeek-cut note src actions msg < notice.log > notices.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: zeek-cut id.orig_h id.resp_h trans_depth method host uri separators chain status_code resp_len < nemesiis.log > nemesiis.out
# @TEST-EXEC: btest-diff nemesiis.out
# @TEST-EXEC: test "$(grep -c 'Separator_URI	' notices.out)" = "11"
# @TEST-EXEC: test "$(grep -c Separator_URI_2xx notices.out)" = "3"
# @TEST-EXEC: test "$(grep Separator_URI_2xx notices.out | cut -f2 | sort | tr '\n' ' ')" = "198.51.100.14 198.51.100.2 198.51.100.8 "
# @TEST-EXEC: ! grep -qE '198\.51\.100\.(6|11|99)	|10\.0\.0\.20' notices.out nemesiis.out
# @TEST-EXEC: ! grep -qE 'ACTION_EMAIL|ACTION_DROP' notices.out
# @TEST-EXEC: test "$(wc -l < nemesiis.out)" = "11"

redef Site::local_nets = { 10.0.0.0/8 };
redef Site::private_address_space_is_local = F;
redef NemesIIS::exempt_clients = { 198.51.100.11/32 };
