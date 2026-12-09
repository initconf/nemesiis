##! Escalation policy for NemesIIS notices. Every notice goes to notice.log (ACTION_LOG) whatever
##! is set here. Defaults: no EMAIL and no DROP for either notice type.
##!
##! Escalate from site config without editing the package, e.g.:
##!   redef NemesIIS::email_notes += { NemesIIS::Separator_URI_2xx };
##!   redef NemesIIS::drop_notes  += { NemesIIS::Separator_URI };
##! A drop is only added for a non-local src that is not in exempt_clients.
##!
##! ACTION_DROP has an effect only if a NetControl backend is configured.

@load base/frameworks/notice
@load ./main.zeek

module NemesIIS;

export {
	## Notice types that get Notice::ACTION_EMAIL.
	option email_notes: set[Notice::Type] = {};
	## Notice types that get Notice::ACTION_DROP.
	option drop_notes: set[Notice::Type] = {};
}

hook Notice::policy(n: Notice::Info)
	{
	if ( n$note in email_notes )
		add n$actions[Notice::ACTION_EMAIL];

	if ( n$note in drop_notes && n?$src && ! Site::is_local_addr(n$src) &&
	     n$src !in exempt_clients )
		add n$actions[Notice::ACTION_DROP];
	}
