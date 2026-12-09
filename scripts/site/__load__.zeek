##! nemesiis: site add-on. Loaded by the package's __load__.zeek when site.cfg exists next to this
##! file; nothing else has to be loaded. To use a config file kept somewhere else instead, load the
##! add-on is not needed: register the file in local.zeek, and load the drop action if it sets
##! drop_notes:
##!
##!     redef Config::config_files += { "/path/to/nemesiis.cfg" };
##!     @load frameworks/notice/actions/drop
##!
##! It does two things:
##!   1. Registers site.cfg (Zeek Config framework), which sets the package's options:
##!      NemesIIS::drop_notes, NemesIIS::email_notes, NemesIIS::exempt_clients, NemesIIS::decode_passes
##!      and NemesIIS::max_path_bytes. site.cfg.example is the template: copy it to site.cfg and fill
##!      it in. git ignores *.cfg, so a site file is not committed by accident. A line that is added
##!      or changed takes effect without a restart; a line that is removed does not. Never set the
##!      same option in two config files: the Config framework does not order files.
##!   2. Loads Zeek's drop action (policy/frameworks/notice/actions/drop), so that ACTION_DROP on a
##!      NemesIIS notice is carried out through NetControl. A NetControl backend must be configured
##!      for a drop to happen.
##!
##! Which notices are mailed or dropped is decided by the package's own notice policy
##! (../notice-policy.zeek) from those options; the add-on adds no policy of its own.

@load base/frameworks/config
@load policy/frameworks/notice/actions/drop
@load ../main
@load ../notice-policy

@if ( file_size(fmt("%s/site.cfg", @DIR)) >= 0 )
redef Config::config_files += { fmt("%s/site.cfg", @DIR) };
@endif
