package filter

import "strings"

// SettingBlockedServices is the settings table key holding the JSON array of globally blocked service IDs.
const SettingBlockedServices = "blocked_services"

// CatalogEntry describes a curated, one-click remote blocklist or allowlist subscription.
type CatalogEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Format      string `json:"format"`    // "adblock", "hosts", "domains"
	ListType    string `json:"list_type"` // "block" or "allow"
	Category    string `json:"category"`  // "general", "privacy", "security", "annoyances", "allowlist"
	Description string `json:"description"`
	Homepage    string `json:"homepage"`
	Recommended bool   `json:"recommended,omitempty"`
}

// ServiceDefinition describes an individual internet service that can be blocked with one click.
type ServiceDefinition struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"` // "video", "social", "messaging", "gaming", "ai", "shopping"
	DomainCount int      `json:"domain_count"`
	Domains     []string `json:"-"`
}

var builtinBlocklistCatalog = []CatalogEntry{
	{
		ID:          "adguard_dns",
		Name:        "AdGuard DNS Filter",
		URL:         "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
		Format:      "adblock",
		ListType:    "block",
		Category:    "general",
		Description: "Balanced general-purpose filter blocking ads, trackers, and mobile ad networks.",
		Homepage:    "https://github.com/AdguardTeam/AdguardSDNSFilter",
		Recommended: true,
	},
	{
		ID:          "hagezi_multi_normal",
		Name:        "HaGeZi Multi NORMAL",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
		Format:      "adblock",
		ListType:    "block",
		Category:    "general",
		Description: "All-round protection against ads, affiliate links, tracking, telemetry, and phishing.",
		Homepage:    "https://github.com/hagezi/dns-blocklists",
		Recommended: true,
	},
	{
		ID:          "hagezi_multi_pro",
		Name:        "HaGeZi Multi PRO",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
		Format:      "adblock",
		ListType:    "block",
		Category:    "general",
		Description: "Extended protection with stricter blocking of trackers, metrics, and badware.",
		Homepage:    "https://github.com/hagezi/dns-blocklists",
	},
	{
		ID:          "oisd_small",
		Name:        "OISD Small",
		URL:         "https://small.oisd.nl/domainswild",
		Format:      "domains",
		ListType:    "block",
		Category:    "general",
		Description: "Low-false-positive curated blocklist prioritizing compatibility on everyday networks.",
		Homepage:    "https://oisd.nl",
		Recommended: true,
	},
	{
		ID:          "oisd_big",
		Name:        "OISD Big",
		URL:         "https://big.oisd.nl/domainswild",
		Format:      "domains",
		ListType:    "block",
		Category:    "general",
		Description: "Comprehensive OISD blocklist covering ads, trackers, and malicious domains.",
		Homepage:    "https://oisd.nl",
	},
	{
		ID:          "stevenblack_unified",
		Name:        "StevenBlack Unified Hosts",
		URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
		Format:      "hosts",
		ListType:    "block",
		Category:    "general",
		Description: "Classic consolidated hosts file blocking adware and malware domains.",
		Homepage:    "https://github.com/StevenBlack/hosts",
	},
	{
		ID:          "peter_lowe",
		Name:        "Peter Lowe's Ad & Tracking List",
		URL:         "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
		Format:      "hosts",
		ListType:    "block",
		Category:    "privacy",
		Description: "Compact, long-running curated list of ad servers and tracking domains.",
		Homepage:    "https://pgl.yoyo.org/adservers/",
	},
	{
		ID:          "hagezi_native_winoffice",
		Name:        "HaGeZi Windows & Office Telemetry",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.winoffice.txt",
		Format:      "adblock",
		ListType:    "block",
		Category:    "privacy",
		Description: "Blocks native Windows OS and Microsoft Office diagnostic telemetry.",
		Homepage:    "https://github.com/hagezi/dns-blocklists",
	},
	{
		ID:          "hagezi_native_apple",
		Name:        "HaGeZi Apple Telemetry",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.apple.txt",
		Format:      "adblock",
		ListType:    "block",
		Category:    "privacy",
		Description: "Blocks native Apple iOS and macOS analytics and telemetry endpoints.",
		Homepage:    "https://github.com/hagezi/dns-blocklists",
	},
	{
		ID:          "hagezi_tif",
		Name:        "HaGeZi Threat Intelligence Feeds",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt",
		Format:      "adblock",
		ListType:    "block",
		Category:    "security",
		Description: "Blocks malware, cryptojacking, phishing, scam, and command-and-control domains.",
		Homepage:    "https://github.com/hagezi/dns-blocklists",
		Recommended: true,
	},
	{
		ID:          "urlhaus_malware",
		Name:        "URLHaus Malicious Domains",
		URL:         "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh-online.txt",
		Format:      "adblock",
		ListType:    "block",
		Category:    "security",
		Description: "Frequently updated feed of active malware distribution hosts from abuse.ch URLHaus.",
		Homepage:    "https://urlhaus.abuse.ch/",
	},
	{
		ID:          "phishing_army",
		Name:        "Phishing Army Extended",
		URL:         "https://phishing.army/download/phishing_army_blocklist_extended.txt",
		Format:      "domains",
		ListType:    "block",
		Category:    "security",
		Description: "Dedicated anti-phishing domain list aggregated from PhishTank and OpenPhish.",
		Homepage:    "https://phishing.army/",
	},
	{
		ID:          "hagezi_gambling",
		Name:        "HaGeZi Gambling Blocklist",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.txt",
		Format:      "adblock",
		ListType:    "block",
		Category:    "annoyances",
		Description: "Blocks online casinos, sports betting, and gambling websites.",
		Homepage:    "https://github.com/hagezi/dns-blocklists",
	},
	{
		ID:          "hagezi_referral_allow",
		Name:        "HaGeZi Referral Allowlist",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/whitelist-referral.txt",
		Format:      "adblock",
		ListType:    "allow",
		Category:    "allowlist",
		Description: "Allowlist subscription that unblocks common shopping and deal referral links.",
		Homepage:    "https://github.com/hagezi/dns-blocklists",
	},
}

var builtinServices = []ServiceDefinition{
	// Video & Streaming
	{ID: "youtube", Name: "YouTube", Category: "video", Domains: []string{"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com", "yt3.ggpht.com", "yt.be"}},
	{ID: "netflix", Name: "Netflix", Category: "video", Domains: []string{"netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxext.com", "nflxso.net"}},
	{ID: "twitch", Name: "Twitch", Category: "video", Domains: []string{"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "ext-twitch.tv"}},
	{ID: "disneyplus", Name: "Disney+", Category: "video", Domains: []string{"disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com", "disney-portal.my.onetrust.com"}},
	{ID: "spotify", Name: "Spotify", Category: "video", Domains: []string{"spotify.com", "scdn.co", "spotifycdn.com", "spoti.fi", "audio-ak-spotify-com.akamaized.net"}},
	{ID: "primevideo", Name: "Prime Video", Category: "video", Domains: []string{"primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "atv-ps.amazon.com", "atv-ext.amazon.com"}},
	{ID: "hulu", Name: "Hulu", Category: "video", Domains: []string{"hulu.com", "huluim.com", "hulustream.com", "hulu.jp"}},
	{ID: "vimeo", Name: "Vimeo", Category: "video", Domains: []string{"vimeo.com", "vimeocdn.com", "vhx.tv"}},
	{ID: "dailymotion", Name: "Dailymotion", Category: "video", Domains: []string{"dailymotion.com", "dmcdn.net", "dai.ly"}},

	// Social
	{ID: "tiktok", Name: "TikTok", Category: "social", Domains: []string{"tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "musical.ly", "byteoversea.com", "ibytedtos.com", "ttwstatic.com"}},
	{ID: "instagram", Name: "Instagram", Category: "social", Domains: []string{"instagram.com", "cdninstagram.com", "ig.me", "instagr.am"}},
	{ID: "facebook", Name: "Facebook", Category: "social", Domains: []string{"facebook.com", "fb.com", "fb.me", "fbcdn.net", "fbsbx.com", "messenger.com", "m.me"}},
	{ID: "twitter", Name: "X (Twitter)", Category: "social", Domains: []string{"twitter.com", "x.com", "twimg.com", "t.co", "twttr.com", "tweetdeck.com"}},
	{ID: "reddit", Name: "Reddit", Category: "social", Domains: []string{"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "redditinc.com"}},
	{ID: "snapchat", Name: "Snapchat", Category: "social", Domains: []string{"snapchat.com", "sc-cdn.net", "snap-dev.net", "snapkit.co", "snapads.com"}},
	{ID: "pinterest", Name: "Pinterest", Category: "social", Domains: []string{"pinterest.com", "pinimg.com", "pin.it"}},
	{ID: "linkedin", Name: "LinkedIn", Category: "social", Domains: []string{"linkedin.com", "licdn.com", "lnkd.in"}},
	{ID: "tumblr", Name: "Tumblr", Category: "social", Domains: []string{"tumblr.com", "tmblr.co"}},
	{ID: "9gag", Name: "9GAG", Category: "social", Domains: []string{"9gag.com", "9cache.com"}},

	// Messaging
	{ID: "discord", Name: "Discord", Category: "messaging", Domains: []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordstatus.com"}},
	{ID: "whatsapp", Name: "WhatsApp", Category: "messaging", Domains: []string{"whatsapp.com", "whatsapp.net", "wa.me"}},
	{ID: "telegram", Name: "Telegram", Category: "messaging", Domains: []string{"telegram.org", "t.me", "telegram.me", "tdesktop.com", "telegra.ph", "telesco.pe"}},
	{ID: "signal", Name: "Signal", Category: "messaging", Domains: []string{"signal.org", "whispersystems.org"}},
	{ID: "skype", Name: "Skype", Category: "messaging", Domains: []string{"skype.com", "skypeassets.com"}},
	{ID: "viber", Name: "Viber", Category: "messaging", Domains: []string{"viber.com", "vb.me"}},

	// Gaming
	{ID: "roblox", Name: "Roblox", Category: "gaming", Domains: []string{"roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"}},
	{ID: "steam", Name: "Steam", Category: "gaming", Domains: []string{"steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steam-chat.com", "steamgames.com"}},
	{ID: "epic_games", Name: "Epic Games", Category: "gaming", Domains: []string{"epicgames.com", "epicgames.dev", "unrealengine.com", "fortnite.com", "helpshift.com"}},
	{ID: "minecraft", Name: "Minecraft", Category: "gaming", Domains: []string{"minecraft.net", "mojang.com", "minecraftservices.com", "minecraft-services.net"}},
	{ID: "riot_games", Name: "Riot Games", Category: "gaming", Domains: []string{"riotgames.com", "leagueoflegends.com", "playvalorant.com", "riotcdn.net", "pvp.net"}},
	{ID: "playstation", Name: "PlayStation", Category: "gaming", Domains: []string{"playstation.com", "playstation.net", "sonyentertainmentnetwork.com"}},
	{ID: "xbox", Name: "Xbox Live", Category: "gaming", Domains: []string{"xbox.com", "xboxlive.com", "xboxservices.com", "xboxab.com"}},
	{ID: "ea", Name: "Electronic Arts", Category: "gaming", Domains: []string{"ea.com", "origin.com", "tnt-ea.com"}},
	{ID: "battle_net", Name: "Battle.net", Category: "gaming", Domains: []string{"battle.net", "blizzard.com", "blizzard.cn"}},

	// AI & Productivity
	{ID: "openai", Name: "OpenAI (ChatGPT)", Category: "ai", Domains: []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"}},
	{ID: "claude", Name: "Claude (Anthropic)", Category: "ai", Domains: []string{"claude.ai", "anthropic.com"}},

	// Shopping & Other
	{ID: "amazon", Name: "Amazon", Category: "shopping", Domains: []string{"amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.in", "amzn.to", "media-amazon.com", "ssl-images-amazon.com"}},
	{ID: "ebay", Name: "eBay", Category: "shopping", Domains: []string{"ebay.com", "ebayimg.com", "ebaystatic.com", "ebaycdn.net"}},
	{ID: "tinder", Name: "Tinder", Category: "shopping", Domains: []string{"tinder.com", "gotinder.com", "tindersparks.com"}},
}

var serviceIndex map[string]ServiceDefinition

func init() {
	serviceIndex = make(map[string]ServiceDefinition, len(builtinServices))
	for i := range builtinServices {
		builtinServices[i].DomainCount = len(builtinServices[i].Domains)
		serviceIndex[builtinServices[i].ID] = builtinServices[i]
	}
}

// BlocklistCatalog returns a copy of the curated one-click blocklist/allowlist catalog.
func BlocklistCatalog() []CatalogEntry {
	out := make([]CatalogEntry, len(builtinBlocklistCatalog))
	copy(out, builtinBlocklistCatalog)
	return out
}

// FindCatalogEntry looks up a curated blocklist entry by ID.
func FindCatalogEntry(id string) (CatalogEntry, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, e := range builtinBlocklistCatalog {
		if e.ID == id {
			return e, true
		}
	}
	return CatalogEntry{}, false
}

// ServiceCatalog returns a copy of the built-in blockable services catalog.
func ServiceCatalog() []ServiceDefinition {
	out := make([]ServiceDefinition, len(builtinServices))
	copy(out, builtinServices)
	return out
}

// FindService looks up a blockable service definition by ID.
func FindService(id string) (ServiceDefinition, bool) {
	svc, ok := serviceIndex[strings.ToLower(strings.TrimSpace(id))]
	return svc, ok
}

func compileServiceSets(ids []string) (map[string]*DomainSet, []string, int) {
	if len(ids) == 0 {
		return nil, nil, 0
	}
	seen := make(map[string]struct{}, len(ids))
	sets := make(map[string]*DomainSet, len(ids))
	normalized := make([]string, 0, len(ids))
	domainTotal := 0
	for _, raw := range ids {
		id := strings.ToLower(strings.TrimSpace(raw))
		if _, dup := seen[id]; dup {
			continue
		}
		svc, ok := serviceIndex[id]
		if !ok {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		ds := NewDomainSet(len(svc.Domains))
		for _, d := range svc.Domains {
			ds.Add(d)
		}
		sets[id] = ds
		domainTotal += ds.Len()
	}
	if len(sets) == 0 {
		return nil, nil, 0
	}
	return sets, normalized, domainTotal
}
