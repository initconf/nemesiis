# @TEST-DOC: Real cluster on ZeroMQ (manager-as-logger, 1 proxy, 2 workers). worker-1 reads the full
# synthetic trace, worker-2 a benign-only trace. The manager must get exactly what standalone produces:
# 16 Separator_URI, 3 Separator_URI_2xx (198.51.100.2, .8, .14), 26 nemesiis.log lines, log only.
#
# @TEST-REQUIRES: have-zeromq
# @TEST-GROUP: cluster
#
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: rm -rf ./manager ./proxy ./worker-1 ./worker-2
# @TEST-EXEC: chmod +x ./check-log.sh
# The nodes run in subdirectories with ".." on ZEEKPATH: make the package loadable from there by a
# fixed name, whatever the checkout directory is called.
# @TEST-EXEC: ln -s $PACKAGE package-under-test
#
# @TEST-EXEC: btest-bg-run manager  "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=manager  zeek -b ../manager.zeek >out"
# @TEST-EXEC: btest-bg-run proxy    "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=proxy    zeek -b ../node.zeek >out"
# @TEST-EXEC: btest-bg-run worker-1 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-1 zeek -b -C -r $TRACES/nemesiis-synthetic.pcap ../node.zeek >out"
# @TEST-EXEC: btest-bg-run worker-2 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-2 zeek -b -C -r $TRACES/benign-only.pcap ../node.zeek >out"
#
# @TEST-EXEC: btest-bg-wait 90
#
# @TEST-EXEC: zeek-cut note src actions < manager/notice.log | sort > notices.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: zeek-cut id.orig_h trans_depth uri separators chain status_code < manager/nemesiis.log | sort > nemesiis.out
# @TEST-EXEC: btest-diff nemesiis.out
# @TEST-EXEC: test "$(grep -c 'Separator_URI	' notices.out)" = "16"
# @TEST-EXEC: test "$(grep -c Separator_URI_2xx notices.out)" = "3"
# @TEST-EXEC: test "$(wc -l < nemesiis.out)" = "26"
# @TEST-EXEC: ! grep -qE 'ACTION_EMAIL|ACTION_DROP' notices.out

# @TEST-START-FILE cluster-layout.zeek
# Manager doubles as logger; one proxy, two workers, all on localhost.
redef Cluster::manager_is_logger = T;

redef Cluster::nodes = {
	["manager"] = [$node_type=Cluster::MANAGER, $ip=127.0.0.1, $p=to_port(getenv("LOG_PULL_PORT"))],
	["proxy"] = [$node_type=Cluster::PROXY, $ip=127.0.0.1],
	["worker-1"] = [$node_type=Cluster::WORKER, $ip=127.0.0.1],
	["worker-2"] = [$node_type=Cluster::WORKER, $ip=127.0.0.1],
};
# @TEST-END-FILE

# @TEST-START-FILE zeromq-test-bootstrap.zeek
# Point the ZeroMQ cluster backend at the XPUB/XSUB ports btest allocated.
@load frameworks/cluster/backend/zeromq

redef Cluster::Backend::ZeroMQ::listen_xpub_endpoint = fmt("tcp://127.0.0.1:%d", port_to_count(to_port(getenv("XPUB_PORT"))));
redef Cluster::Backend::ZeroMQ::listen_xsub_endpoint = fmt("tcp://127.0.0.1:%d", port_to_count(to_port(getenv("XSUB_PORT"))));
redef Cluster::Backend::ZeroMQ::connect_xpub_endpoint = fmt("tcp://127.0.0.1:%d", port_to_count(to_port(getenv("XSUB_PORT"))));
redef Cluster::Backend::ZeroMQ::connect_xsub_endpoint = fmt("tcp://127.0.0.1:%d", port_to_count(to_port(getenv("XPUB_PORT"))));
@load ./cluster-layout
# @TEST-END-FILE

# @TEST-START-FILE common.zeek
@load ./zeromq-test-bootstrap
@load base/frameworks/cluster
@load base/frameworks/notice
@load base/protocols/conn
@load base/protocols/http

@load package-under-test

# A site config file (scripts/site/site.cfg) may exist next to the package; these tests check the
# package defaults, so it is not read.
@load base/frameworks/config
redef Config::config_files = {};

redef Site::local_nets = { 10.0.0.0/8 };
redef Site::private_address_space_is_local = F;
redef NemesIIS::exempt_clients = { 198.51.100.11/32 };

redef Log::default_rotation_interval = 0sec;
redef Log::flush_interval = 0.01sec;

global finish: event() &is_used;
global go: event() &is_used;
# @TEST-END-FILE

# @TEST-START-FILE manager.zeek
@load ./common.zeek

global nodes_down: set[string] = { "manager" };
global nodes_up: set[string] = { "manager" };
global done = F;

event check_log()
	{
	if ( ! done && file_size("DONE") < 0 )
		system("../check-log.sh");
	if ( file_size("DONE") >= 0 )
		done = T;
	if ( done )
		{
		Cluster::publish(Cluster::worker_topic, finish);
		Cluster::publish(Cluster::proxy_topic, finish);
		}
	schedule 0.2sec { check_log() };
	}

event send_go()
	{
	Cluster::publish(Cluster::worker_topic, go);
	if ( file_size("DONE") < 0 )
		schedule 0.5sec { send_go() };
	}

event Cluster::node_up(name: string, id: string)
	{
	add nodes_up[name];
	if ( |nodes_up| == |Cluster::nodes| )
		schedule 1sec { send_go() };
	}

event Cluster::node_down(name: string, id: string)
	{
	add nodes_down[name];
	if ( |nodes_down| == |Cluster::nodes| )
		terminate();
	}

event zeek_init()
	{
	schedule 0.2sec { check_log() };
	}
# @TEST-END-FILE

# @TEST-START-FILE node.zeek
@load ./common.zeek

event finish()
	{
	terminate();
	}

# Workers hold the trace until the manager sends `go`, 1 s after every node is up: node_up reports
# pub/sub peering only, the log connection can lag it, and writes sent before it is up are lost.
@if ( Cluster::local_node_type() == Cluster::WORKER )
global resumed = F;

event zeek_init()
	{
	suspend_processing();
	}

event go()
	{
	if ( ! resumed )
		{
		resumed = T;
		continue_processing();
		}
	}
@endif
# @TEST-END-FILE

# @TEST-START-FILE check-log.sh
#!/bin/sh
# Touch DONE once the manager has all 19 notices and all 26 nemesiis.log lines. The no-reply line is
# written when its connection is removed; the trace's tail connection advances time past
# tcp_close_delay so that happens while the trace is read, not at shutdown.
[ -f DONE ] && exit 0
[ -f notice.log ] && [ -f nemesiis.log ] || exit 0
if [ "$(grep -c NemesIIS:: notice.log)" -ge 19 ] && [ "$(grep -vc '^#' nemesiis.log)" -ge 26 ]; then
	sleep 2
	echo "DONE" > DONE
fi
exit 0
# @TEST-END-FILE
