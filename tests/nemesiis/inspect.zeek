# @TEST-DOC: NemesIIS::inspect() called directly, for inputs that are awkward to put in a trace: paths longer
# than find_all()'s 10000-byte limit (padding after and before the exploit shape), a separator that lies on
# the boundary between two searched pieces, absolute-form targets with either slash direction, five rounds of
# encoding (one more than decode_passes: limited, not seen) and a path longer than max_path_bytes (limited).
#
# @TEST-EXEC: zeek -b $PACKAGE %INPUT > out
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: test "$(grep -c 'separators=U+2028 quote=T dots=T' out)" = "6"
# @TEST-EXEC: test "$(grep -c 'limited=T' out)" = "2"

# A site config file (scripts/site/site.cfg) may exist next to the package; these tests check the
# package defaults, so it is not read.
@load base/frameworks/config
redef Config::config_files = {};

function show(label: string, target: string)
	{
	local v = NemesIIS::inspect(target);
	print fmt("%s: separators=%s quote=%s dots=%s chain=%s rounds=%d limited=%s", label, v$separators,
	          v$quote, v$dots, v$chain, v$rounds, v$limited);
	}

function pad(n: count): string
	{
	local s = "";
	local chunk = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	while ( |s| + 100 <= n )
		s += chunk;
	return s + chunk[0:n - |s|];
	}

event zeek_init()
	{
	local shape = "/b%E2%80%9D%E2%80%A8c/.../dummy/x.aspx/";
	show("shape", shape);
	show("shape, then 12000 bytes", shape + pad(12000));
	show("12000 bytes, then shape", "/" + pad(12000) + shape);
	# Decoded, the separator occupies bytes 7999-8001: the end of the first searched piece.
	show("separator on a piece boundary", "/" + pad(7993) + shape + pad(4000));
	show("absolute-form", "http://www.example.org" + shape);
	show("absolute-form, backslashes", "http://www.example.org\\b%E2%80%9D%E2%80%A8c\\...\\dummy\\x.aspx");
	show("five rounds of encoding", gsub(shape, /%/, "%25252525"));
	show("longer than max_path_bytes", "/" + pad(33000) + shape);
	show("benign", "/products/index.aspx");
	}
