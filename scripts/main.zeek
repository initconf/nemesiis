##! NemesIIS (CVE-2026-142748): line-separator-class characters in the path of an inbound HTTP request
##! that also has the exploit's structure.
##!
##! The public exploit for this ASP.NET flaw ends the #ExternalSource("...") line that the VB code
##! generator writes, by putting a line separator (U+2028) and curly quotes into the URL path, and
##! reaches the vulnerable page through a legacy "/.../" traversal. U+200A has also been used in place
##! of U+2028, so every separator-class character counts here, not only U+2028.
##!
##! A request is flagged when its decoded path (the part before the first literal "?") contains:
##!   - a separator: U+2000-U+200A, U+2028, U+2029 or U+0085, AND
##!   - a curly or full-width double quote (U+201C, U+201D, U+FF02), AND
##!   - a noncanonical dot directory ("/.../" or "/.. /", either slash direction).
##! Separators alone are common in ordinary URLs (typographic spaces in file names), so they are not
##! flagged without the other two.
##!
##! The path is decoded from the original request target, not from Zeek's unescaped_URI: up to
##! decode_passes rounds of %XX and %uXXXX decoding (%uXXXX becomes UTF-8), so double-encoded forms are
##! seen too.
##!
##! Output: notice.log (Separator_URI, Separator_URI_2xx) and nemesiis.log (one line per flagged
##! request, keyed by uid and trans_depth). All state is per connection: no cluster messages.
##!
##! Credit: two parts of this file are adapted from Corelight's CVE-2026-142748 package,
##! https://github.com/corelight/cve-2026-142748 (commit 27b611c), Copyright (c) 2026, Corelight, Inc.,
##! BSD 3-Clause License (text in COPYING.corelight): the path decoding (escape_re, decode_token, the
##! path extraction, decode loop and limited check in inspect(), the decode_passes / max_path_bytes
##! options), and the quote_bytes and dot_dir patterns with the idea of requiring both in one path.

@load base/frameworks/notice
@load base/protocols/http

module NemesIIS;

export {
	redef enum Log::ID += { LOG };
	global log_policy: Log::PolicyHook;

	redef enum Notice::Type += {
		## Inbound request path has a separator-class character, a curly quote and a dot directory.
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
		## The URI as sent (not decoded), whole.
		uri:         string  &log;
		## Separator code points found in the decoded path, sorted, e.g. "U+200A,U+2028".
		separators:  string  &log;
		## The decoded path also has a marker of the public WinSxS chain (winsxs, aspnet_webadmin, /(X().
		chain:       bool    &log;
		## Decoding rounds that changed the path (2 or more means nested encoding).
		decode_rounds: count &log;
		## The path was longer than max_path_bytes or still encoded after decode_passes: only part of it
		## was inspected. A request that is not flagged for that reason has no line here; it raises the
		## weird "nemesiis_path_partly_inspected".
		limited:     bool    &log;
		status_code: count   &log &optional;
		resp_len:    count   &log &optional;
	};

	## Separator-class characters as UTF-8 bytes: U+2000-U+200A, U+2028, U+2029, U+0085.
	const sep_bytes = /\xe2\x80[\x80-\x8a\xa8\xa9]|\xc2\x85/ &redef;
	## Curly and full-width double quotes: U+201C, U+201D, U+FF02.
	const quote_bytes = /\xe2\x80[\x9c\x9d]|\xef\xbc\x82/ &redef;
	## Noncanonical dot directory: three or more dots, or two dots followed by spaces.
	const dot_dir = /[\/\\](\.{3,}\x20*|\.\.\x20+)[\/\\]/ &redef;
	## Markers of the public chain; they only set the chain flag.
	const chain_marks = /[wW][iI][nN][sS][xX][sS]|[aA][sS][pP][nN][eE][tT]_[wW][eE][bB][aA][dD][mM][iI][nN]|\/\([xX]\(/ &redef;
	## Decoding rounds applied to the path.
	option decode_passes = 4;
	## Path bytes inspected; a longer path is inspected up to this length and marked limited.
	option max_path_bytes = 32768;
	## Separator_URI suppression per (client, server).
	const suppress = 10 min &redef;
	## Clients never flagged (for example the site's own vulnerability scanners).
	option exempt_clients: set[subnet] = {};

	## Result of inspecting one request target.
	type Verdict: record {
		separators: string;
		quote:      bool;
		dots:       bool;
		chain:      bool;
		rounds:     count;
		limited:    bool;
	};

	## Decode and inspect a request target (the original URI). Exported for tests and hunting.
	global inspect: function(target: string): Verdict;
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

# escape_re, decode_token and the decoding in inspect() are adapted from Corelight's CVE-2026-142748
# package (Copyright (c) 2026, Corelight, Inc., BSD 3-Clause License; see COPYING.corelight).
const escape_re = /%([uU][0-9a-fA-F]{4}|[0-9a-fA-F]{2})/;

# One escape token ("%XX" or "%uXXXX") to bytes; %uXXXX becomes UTF-8. Lone UTF-16 surrogates are kept
# as written.
function decode_token(tok: string): string
	{
	if ( |tok| == 3 )
		return hexstr_to_bytestring(tok[1:3]);
	local cp = bytestring_to_count(hexstr_to_bytestring(tok[2:6]));
	if ( cp >= 0xd800 && cp <= 0xdfff )
		return tok;
	if ( cp < 0x80 )
		return hexstr_to_bytestring(fmt("%02x", cp));
	if ( cp < 0x800 )
		return hexstr_to_bytestring(fmt("%02x%02x", 0xc0 + cp / 64, 0x80 + cp % 64));
	return hexstr_to_bytestring(fmt("%02x%02x%02x", 0xe0 + cp / 4096, 0x80 + (cp / 64) % 64, 0x80 + cp % 64));
	}

function inspect(target: string): Verdict
	{
	local v = Verdict($separators="", $quote=F, $dots=F, $chain=F, $rounds=0, $limited=F);

	# Path only: cut at the first literal "?" before decoding, and drop an absolute-form authority.
	local path = split_string1(target, /\?/)[0];
	path = sub(path, /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\/\\?#]*/, "");
	if ( |path| > max_path_bytes )
		{
		path = path[0:max_path_bytes];
		v$limited = T;
		}

	while ( v$rounds < decode_passes && escape_re in path )
		{
		local parts = split_string_all(path, escape_re);
		for ( i in parts )
			if ( i % 2 == 1 )
				parts[i] = decode_token(parts[i]);
		local decoded = join_string_vec(parts, "");
		if ( decoded == path )
			break;
		path = decoded;
		++v$rounds;
		}
	if ( v$rounds == decode_passes && escape_re in path )
		{
		# Only a limit if one more round would still change something.
		local rest = split_string_all(path, escape_re);
		for ( j in rest )
			if ( j % 2 == 1 && decode_token(rest[j]) != rest[j] )
				v$limited = T;
		}

	# find_all() returns nothing for a string longer than max_find_all_string_length (10000 by
	# default), so the path is searched in pieces. The pieces overlap by two bytes, so a three-byte
	# character on a boundary is still found.
	local found: set[string];
	local off = 0;
	while ( off < |path| )
		{
		for ( m in find_all(path[off:off + 8002], sep_bytes) )
			{
			local h = bytestring_to_hexstr(m);
			add found[h in cp_names ? cp_names[h] : "0x" + h];
			}
		off += 8000;
		}
	local names: vector of string;
	for ( x in found )
		names += x;
	sort(names, strcmp);
	v$separators = join_string_vec(names, ",");
	v$quote = quote_bytes in path;
	v$dots = dot_dir in path;
	v$chain = chain_marks in path;
	return v;
	}

event zeek_init() &priority=5
	{
	Log::create_stream(LOG, [$columns=Info, $path="nemesiis", $policy=log_policy]);
	}

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	if ( Site::is_local_addr(c$id$orig_h) || ! Site::is_local_addr(c$id$resp_h) )
		return;
	if ( c$id$orig_h in exempt_clients )
		return;

	local v = inspect(original_URI);
	if ( v$separators == "" || ! v$quote || ! v$dots )
		{
		# Not flagged, but not fully inspected either: leave a trace in weird.log.
		if ( v$limited )
			Reporter::conn_weird("nemesiis_path_partly_inspected", c);
		return;
		}

	local depth = c?$http ? c$http$trans_depth : 0;
	local i = Info($ts=network_time(), $uid=c$uid, $id=c$id, $trans_depth=depth, $method=method,
	               $uri=original_URI, $separators=v$separators, $chain=v$chain,
	               $decode_rounds=v$rounds, $limited=v$limited);
	if ( ! c?$nemesiis )
		c$nemesiis = table();
	c$nemesiis[depth] = i;

	NOTICE([$note=Separator_URI, $conn=c,
	        $msg=fmt("NemesIIS separator %s with quote and dot directory in path (%s) %s -> %s:%s %s",
	                 v$separators, v$chain ? "chain path" : "no chain path",
	                 c$id$orig_h, c$id$resp_h, c$id$resp_p, method),
	        $sub=original_URI,
	        $identifier=fmt("%s-%s", c$id$orig_h, c$id$resp_h), $suppress_for=suppress]);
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
