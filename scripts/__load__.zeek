@load ./main.zeek
@load ./notice-policy.zeek

# Site configuration, picked up without a second @load: if scripts/site/site.cfg exists, the site
# add-on is loaded and registers it (Zeek Config framework). The package ships only
# site/site.cfg.example, so a fresh install runs with the defaults (log only).

@if ( file_size(fmt("%s/site/site.cfg", @DIR)) >= 0 )
@load ./site
@endif
