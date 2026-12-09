# @TEST-DOC: Escalation from site config: email_notes gets ACTION_EMAIL on Separator_URI_2xx only; drop_notes
# gets ACTION_DROP on Separator_URI for non-local, non-exempt sources only.
#
# @TEST-EXEC: zeek -C -r $TRACES/nemesiis-synthetic.pcap $PACKAGE %INPUT
# @TEST-EXEC: zeek-cut note src actions < notice.log > notices.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: test "$(grep Separator_URI_2xx notices.out | grep -c ACTION_EMAIL)" = "3"
# @TEST-EXEC: test "$(grep 'Separator_URI	' notices.out | grep -c ACTION_DROP)" = "11"
# @TEST-EXEC: ! grep 'Separator_URI	' notices.out | grep -q ACTION_EMAIL
# @TEST-EXEC: ! grep Separator_URI_2xx notices.out | grep -q ACTION_DROP

redef Site::local_nets = { 10.0.0.0/8 };
redef Site::private_address_space_is_local = F;
redef NemesIIS::exempt_clients = { 198.51.100.11/32 };
redef NemesIIS::email_notes += { NemesIIS::Separator_URI_2xx };
redef NemesIIS::drop_notes += { NemesIIS::Separator_URI };
