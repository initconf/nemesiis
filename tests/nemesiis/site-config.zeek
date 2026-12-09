# @TEST-DOC: Site configuration is picked up by loading the package alone. In a copy of the scripts directory:
# with site/site.cfg.example saved as site/site.cfg, one load of the package registers the file, and
# Separator_URI_2xx gets ACTION_EMAIL while nothing gets ACTION_DROP (the drop line is commented out in the
# example). With the drop line uncommented, every Separator_URI gets ACTION_DROP and no Separator_URI_2xx
# does. Without site/site.cfg, the same load registers no config file and everything is log only.
#
# @TEST-EXEC: cp -r $PACKAGE pkg && cp pkg/site/site.cfg.example pkg/site/site.cfg
# @TEST-EXEC: zeek -C -r $TRACES/nemesiis-synthetic.pcap ./pkg %INPUT > registered-example.out
# @TEST-EXEC: zeek-cut note src actions < notice.log | sort > actions-example.out
# @TEST-EXEC: btest-diff actions-example.out
# @TEST-EXEC: test "$(cat registered-example.out)" = "config files: 1"
# @TEST-EXEC: test "$(grep Separator_URI_2xx actions-example.out | grep -c ACTION_EMAIL)" = "4"
# @TEST-EXEC: ! grep -q ACTION_DROP actions-example.out
#
# @TEST-EXEC: rm -f *.log && sed 's/^#\(NemesIIS::drop_notes\)/\1/' pkg/site/site.cfg.example > pkg/site/site.cfg
# @TEST-EXEC: zeek -C -r $TRACES/nemesiis-synthetic.pcap ./pkg %INPUT 2>stderr.txt >/dev/null
# @TEST-EXEC: zeek-cut note src actions < notice.log | sort > actions-drop.out
# @TEST-EXEC: btest-diff actions-drop.out
# @TEST-EXEC: test "$(grep 'Separator_URI	' actions-drop.out | grep -c ACTION_DROP)" = "17"
# @TEST-EXEC: ! grep Separator_URI_2xx actions-drop.out | grep -q ACTION_DROP
#
# @TEST-EXEC: rm -f *.log pkg/site/site.cfg
# @TEST-EXEC: zeek -C -r $TRACES/nemesiis-synthetic.pcap ./pkg %INPUT > registered-none.out
# @TEST-EXEC: zeek-cut note src actions < notice.log | sort > actions-none.out
# @TEST-EXEC: test "$(cat registered-none.out)" = "config files: 0"
# @TEST-EXEC: ! grep -qE 'ACTION_EMAIL|ACTION_DROP' actions-none.out
# @TEST-EXEC: test "$(wc -l < actions-none.out)" = "21"

@load base/frameworks/config

redef Site::local_nets = { 10.0.0.0/8 };
redef Site::private_address_space_is_local = F;

# A trace is read faster than a config file: hold the packets until the file has been read.
event zeek_init()
	{
	print fmt("config files: %d", |Config::config_files|);
	if ( |Config::config_files| > 0 )
		suspend_processing();
	}

event Input::end_of_data(name: string, source: string)
	{
	if ( /^config-/ in name )
		continue_processing();
	}
