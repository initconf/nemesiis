##! NemesIIS (CVE-2026-142748): line-separator-class characters in inbound HTTP request URIs.
##!
##! The public exploit for this ASP.NET flaw ends the #ExternalSource("...") line that the VB code
##! generator writes, by putting U+2028 (with curly quotes) in the URL path. U+200A has also been used
##! in its place. Zeek's unescape_URI() turns %E2%80%A8 into raw bytes, so one byte pattern on
##! unescaped_URI covers raw and %-encoded forms. %uXXXX is decoded as UTF-16 (%u2028 -> 0x20 0x28),
##! so those forms are matched on original_URI instead.
##!
##! Output: notice.log (Separator_URI, Separator_URI_2xx) and nemesiis.log (one line per flagged
##! request, keyed by uid and trans_depth). All state is per connection: no cluster messages.

@load base/frameworks/notice
@load base/protocols/http

module NemesIIS;

export {
	redef enum Log::ID += { LOG };
	global log_policy: Log::PolicyHook;

	redef enum Notice::Type += {
		## Inbound request URI holds a line-separator-class character (raw, %-encoded or %u-encoded).
		Separator_URI,
		## The server answered such a request with a 2xx status.
		Separator_URI_2xx,
	};

	type Info: record {
		ts:          time    &log;
		uid:         string  &log;
		id:          conn_id &log;
		trans_depth: count   &log;
		method:      string  &log;
		host:        string  &log &optional;
		## The URI as sent (not unescaped), whole.
		uri:         string  &log;
		## Separator code points found, sorted, e.g. "U+200A,U+2028".
		separators:  string  &log;
		## URI also carries a marker of the public WinSxS chain (winsxs, aspnet_webadmin, /(X(, /.../).
		chain:       bool    &log;
		status_code: count   &log &optional;
		resp_len:    count   &log &optional;
	};

	## U+2000-U+200A, U+2028, U+2029 as UTF-8 bytes, and U+0085; applied to unescaped_URI.
	const sep_bytes = /\xe2\x80[\x80-\x8a\xa8\xa9]|\xc2\x85/ &redef;
	## %u forms of the same characters; applied to original_URI.
	const sep_u = /%[uU](200[0-9aA]|202[89]|0085)/ &redef;
	## Markers of the public chain; they only set the chain flag.
	const chain_marks = /[wW][iI][nN][sS][xX][sS]|[aA][sS][pP][nN][eE][tT]_[wW][eE][bB][aA][dD][mM][iI][nN]|\/\([xX]\(|\/\.\.\.\// &redef;
	## Separator_URI suppression per (client, server).
	const suppress = 10 min &redef;
	## Clients never flagged (for example the site's own vulnerability scanners).
	option exempt_clients: set[subnet] = {};
}

redef record connection += {
	nemesiis: table[count] of Info &optional;
};

# UTF-8 byte sequence (hex) -> code point name.
global cp_names: table[string] of string = {
	["e28080"] = "U+2000", ["e28081"] = "U+2001", ["e28082"] = "U+2002", ["e28083"] = "U+2003",
	["e28084"] = "U+2004", ["e28085"] = "U+2005", ["e28086"] = "U+2006", ["e28087"] = "U+2007",
	["e28088"] = "U+2008", ["e28089"] = "U+2009", ["e2808a"] = "U+200A",
	["e280a8"] = "U+2028", ["e280a9"] = "U+2029", ["c285"] = "U+0085",
};

## Sorted, comma-joined code points found in the URI ("%u" forms reported as U+XXXX too).
function names(unescaped: string, original: string): string
	{
	local out: set[string];
	for ( m in find_all(unescaped, sep_bytes) )
		{
		local h = bytestring_to_hexstr(m);
		add out[h in cp_names ? cp_names[h] : "0x" + h];
		}
	for ( m in find_all(original, sep_u) )
		add out["U+" + to_upper(m[2:])];
	local v: vector of string;
	for ( x in out )
		v += x;
	sort(v, strcmp);
	return join_string_vec(v, ",");
	}

event zeek_init() &priority=5
	{
	Log::create_stream(LOG, [$columns=Info, $path="nemesiis", $policy=log_policy]);
	}

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	if ( Site::is_local_addr(c$id$orig_h) || ! Site::is_local_addr(c$id$resp_h) )
		return;
	if ( sep_bytes !in unescaped_URI && sep_u !in original_URI )
		return;
	if ( c$id$orig_h in exempt_clients )
		return;

	local depth = c?$http ? c$http$trans_depth : 0;
	local chain = chain_marks in unescaped_URI;
	local seps = names(unescaped_URI, original_URI);
	local i = Info($ts=network_time(), $uid=c$uid, $id=c$id, $trans_depth=depth, $method=method,
	               $uri=original_URI, $separators=seps, $chain=chain);
	if ( ! c?$nemesiis )
		c$nemesiis = table();
	c$nemesiis[depth] = i;

	NOTICE([$note=Separator_URI, $conn=c,
	        $msg=fmt("NemesIIS separator %s in URI (%s) %s -> %s:%s %s", seps,
	                 chain ? "chain path" : "no chain path", c$id$orig_h, c$id$resp_h, c$id$resp_p, method),
	        $sub=original_URI,
	        $identifier=cat(c$id$orig_h, c$id$resp_h), $suppress_for=suppress]);
	}

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
	{
	if ( ! c?$nemesiis || ! c?$http || c$http$trans_depth !in c$nemesiis )
		return;
	local i = c$nemesiis[c$http$trans_depth];
	if ( is_orig )
		{
		if ( c$http?$host )
			i$host = c$http$host;
		return;
		}
	if ( ! c$http?$status_code )
		return;
	# An interim 1xx reply is not the answer to the request: wait for the final one, as the base
	# HTTP script does. Otherwise "100 Continue" would be logged and a following 2xx missed.
	if ( c$http$status_code >= 100 && c$http$status_code <= 199 )
		return;
	i$status_code = c$http$status_code;
	i$resp_len = stat$body_length;
	Log::write(LOG, i);
	delete c$nemesiis[c$http$trans_depth];

	if ( i$status_code >= 200 && i$status_code <= 299 )
		NOTICE([$note=Separator_URI_2xx, $conn=c,
		        $msg=fmt("NemesIIS separator request answered %d (%s) by %s:%s, %d body bytes",
		                 i$status_code, i$chain ? "chain path" : "no chain path",
		                 c$id$resp_h, c$id$resp_p, i$resp_len),
		        $sub=i$uri,
		        $identifier=cat(c$uid, i$trans_depth)]);
	}

# Requests that never got a complete reply are logged without status.
event connection_state_remove(c: connection)
	{
	if ( ! c?$nemesiis )
		return;
	for ( d, i in c$nemesiis )
		Log::write(LOG, i);
	}
