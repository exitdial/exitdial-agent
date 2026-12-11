package plan

import "strings"

// allowed is the destination allowlist: the only hosts a plan step may request. It is part of the binary, so the
// service cannot point an agent at a new host; adding a built-in service needs a release (by design). Redirects are
// the destination's own choice and are followed as a browser would.
var allowed = map[string]bool{
	// streaming
	"www.netflix.com": true, "www.disneyplus.com": true, "www.hulu.com": true, "www.max.com": true,
	"www.primevideo.com": true, "www.paramountplus.com": true, "www.peacocktv.com": true,
	"open.live.bbc.co.uk": true, "simulcast.itv.com": true, "startup.core.indazn.com": true,
	"www.youtube.com": true, "www.spotify.com": true,
	// AI web apps and APIs
	"chatgpt.com": true, "api.openai.com": true, "claude.ai": true, "api.anthropic.com": true,
	"gemini.google.com": true, "copilot.microsoft.com": true, "www.perplexity.ai": true, "grok.com": true,
	"api.deepseek.com": true,
	// the AI-API pack (opt-in: --pack ai-api)
	"generativelanguage.googleapis.com": true, "api.mistral.ai": true, "api.groq.com": true, "api.x.ai": true,
	"api.cohere.com": true, "api.together.xyz": true,
	// social
	"www.tiktok.com": true, "www.instagram.com": true, "x.com": true, "discord.com": true, "www.reddit.com": true,
	// other
	"www.google.com": true, "www.bing.com": true, "en.wikipedia.org": true, "store.steampowered.com": true,
	// more streaming (0.4.0)
	"10.com.au": true, "7plus.com.au": true, "api.abema.io": true, "api.arte.tv": true, "mediapolis.rai.it": true,
	"pluto.tv": true, "psapi.nrk.no": true, "tubitv.com": true, "viaplay.com": true, "www.channel5.com": true,
	"www.crunchyroll.com": true, "www.fubo.tv": true, "www.nowtv.com": true, "www.rtve.es": true,
	"www.sling.com": true, "www.viu.com": true, "www.vix.com": true,
	// music (0.4.0)
	"api.deezer.com": true, "www.pandora.com": true,
	// more AI apps and APIs (0.4.0)
	"api.cerebras.ai": true, "api.dev.runwayml.com": true, "api.elevenlabs.io": true, "api.fireworks.ai": true,
	"api.githubcopilot.com": true, "api.moonshot.ai": true, "api.perplexity.ai": true, "api.replicate.com": true,
	"dashscope-intl.aliyuncs.com": true, "huggingface.co": true, "notebooklm.google.com": true, "openrouter.ai": true,
	// developer tools: registries and code hosts (0.4.0)
	"api.github.com": true, "auth.docker.io": true, "ghcr.io": true, "gitlab.com": true, "index.crates.io": true,
	"proxy.golang.org": true, "pypi.org": true, "raw.githubusercontent.com": true, "registry-1.docker.io": true,
	"registry.npmjs.org": true, "releases.hashicorp.com": true,
	// more social and messaging (0.4.0)
	"signal.org": true, "t.me": true, "vk.com": true, "web.whatsapp.com": true, "www.facebook.com": true,
	"www.linkedin.com": true, "www.pinterest.com": true, "www.snapchat.com": true,
	// games (0.4.0)
	"battle.net": true, "store.playstation.com": true, "www.epicgames.com": true, "www.nintendo.com": true,
	"www.roblox.com": true, "www.xbox.com": true,
	// shopping, payments and exchanges (0.4.0)
	"api.binance.com": true, "api.bybit.com": true, "polymarket.com": true, "www.aliexpress.com": true,
	"www.okx.com": true, "www.paypal.com": true, "www.temu.com": true,
	// more search and other (0.4.0)
	"html.duckduckgo.com": true, "play.google.com": true,
	// streaming in the Americas (0.4.2)
	"curiositystream.com": true, "kick.com": true, "mubi.com": true, "nebula.tv": true, "tv.apple.com": true,
	"www.amcplus.com": true, "www.britbox.com": true, "www.cwtv.com": true, "www.flosports.tv": true,
	"www.hidive.com": true, "www.mgmplus.com": true, "www.mlb.com": true, "www.nfl.com": true, "www.shudder.com": true,
	"www.twitch.tv": true, "www.ufc.com": true, "www.vudu.com": true,
	// streaming in Western Europe (0.4.2)
	"ssl.zdf.de": true, "www.skyshowtime.com": true, "www.tf1.fr": true, "www.wowtv.de": true,
	// streaming in Northern and Eastern Europe (0.4.2)
	"www.svtplay.se": true,
	// streaming in Asia-Pacific, the Middle East and Africa (0.4.2)
	"wetv.vip": true, "www.bilibili.tv": true, "www.coupangplay.com": true, "www.iq.com": true, "www.kktv.me": true,
	"www.nicovideo.jp": true, "www.viki.com": true,
	// music, audio and video platforms (0.4.2)
	"rumble.com": true, "www.joox.com": true,
	// more AI apps and APIs (0.4.2)
	"aistudio.google.com": true, "api-free.deepl.com": true, "api-singapore.klingai.com": true, "api.minimax.io": true,
	"api.stability.ai": true, "api.v0.dev": true, "api.z.ai": true, "bolt.new": true, "chat.qwen.ai": true,
	"chat.z.ai": true, "cursor.com": true, "hailuoai.com": true, "ideogram.ai": true, "kling.ai": true,
	"lumalabs.ai": true, "manus.im": true, "pika.art": true, "replit.com": true, "suno.com": true, "v0.app": true,
	"www.grammarly.com": true, "www.heygen.com": true, "www.kimi.com": true, "www.udio.com": true, "you.com": true,
	// more social, messaging and dating (0.4.2)
	"9gag.com": true, "badoo.com": true, "botim.me": true, "bsky.app": true, "bumble.com": true, "hinge.co": true,
	"imo.im": true, "line.me": true, "medium.com": true, "slack.com": true, "substack.com": true, "tinder.com": true,
	"truthsocial.com": true, "web.wechat.com": true, "www.flickr.com": true, "www.kakaocorp.com": true,
	"www.patreon.com": true, "www.quora.com": true, "www.threads.com": true, "www.tumblr.com": true,
	"www.xiaohongshu.com": true, "zoom.us": true,
	// search, mail, storage, travel (0.4.2)
	"account.proton.me": true, "drive.google.com": true, "mail.google.com": true, "mega.nz": true,
	"onedrive.live.com": true, "outlook.live.com": true, "search.brave.com": true, "web.archive.org": true,
	"wetransfer.com": true, "www.adobe.com": true, "www.airbnb.com": true, "www.baidu.com": true, "www.canva.com": true,
	"www.dropbox.com": true, "www.ecosia.org": true, "www.figma.com": true, "www.icloud.com": true,
	"www.kayak.com": true, "www.naver.com": true, "www.notion.com": true, "www.office.com": true,
	"www.skyscanner.net": true, "www.speedtest.net": true, "www.tripadvisor.com": true, "www.uber.com": true,
	"www.wolframalpha.com": true, "www.yahoo.com": true,
	// marketplaces and retail (0.4.2)
	"glovo.com": true, "rozetka.com.ua": true, "shopee.com": true, "wish.shop": true, "world.taobao.com": true,
	"www.alibaba.com": true, "www.asos.com": true, "www.flipkart.com": true, "www.hepsiburada.com": true,
	"www.ikea.com": true, "www.lazada.com": true, "www.mercadolibre.com": true, "www.nike.com": true,
	"www.olx.ua": true, "www.otto.de": true, "www.rakuten.co.jp": true, "www.shein.com": true, "www.target.com": true,
	"www.tokopedia.com": true, "www.trendyol.com": true, "www.ubereats.com": true, "www.walmart.com": true,
	"www.zalando.com": true,
	// payments, brokers and crypto (0.4.2)
	"api-pub.bitfinex.com": true, "api.bitget.com": true, "api.bitso.com": true, "api.bitvavo.com": true,
	"api.coinbase.com": true, "api.crypto.com": true, "api.elections.kalshi.com": true, "api.gateio.ws": true,
	"api.gemini.com": true, "api.huobi.pro": true, "api.kraken.com": true, "api.kucoin.com": true,
	"api.lbkex.com": true, "api.mexc.com": true, "api.phemex.com": true, "api.poloniex.com": true, "cash.app": true,
	"indexer.dydx.trade": true, "open-api.bingx.com": true, "venmo.com": true, "wise.com": true, "www.bitmex.com": true,
	"www.bitstamp.net": true, "www.deribit.com": true,
	// betting (0.4.2)
	"1xbet.com": true, "ggpoker.com": true, "www.coral.co.uk": true, "www.ladbrokes.com": true,
	"www.paddypower.com": true, "www.skybet.com": true, "www.sportybet.com": true, "www.vbet.com": true,
	// more games (0.4.2)
	"apps.microsoft.com": true, "bethesda.net": true, "embed.gog.com": true, "warthunder.com": true,
	"www.humblebundle.com": true,
	// more developer tools (0.4.2)
	"api.nuget.org": true, "archive.ubuntu.com": true, "bitbucket.org": true, "cdn.jsdelivr.net": true,
	"cloud.google.com": true, "cloud.r-project.org": true, "conda.anaconda.org": true, "deb.debian.org": true,
	"dl-cdn.alpinelinux.org": true, "formulae.brew.sh": true, "gallery.ecr.aws": true, "gitee.com": true,
	"hex.pm": true, "mcr.microsoft.com": true, "open-vsx.org": true, "pub.dev": true, "quay.io": true,
	"registry.terraform.io": true, "repo.packagist.org": true, "repo1.maven.org": true, "rubygems.org": true,
	"unpkg.com": true, "vercel.com": true, "www.atlassian.com": true, "www.kaggle.com": true,
	// games2 (0.4.2)
	"itch.io": true, "krafton.com": true, "lichess.org": true, "modrinth.com": true, "steamcommunity.com": true,
	"supercell.com": true, "www.chess.com": true, "www.curseforge.com": true, "www.digitalocean.com": true,
	"www.ea.com": true, "www.eneba.com": true, "www.fanatical.com": true, "www.garena.com": true,
	"www.greenmangaming.com": true, "www.heroku.com": true, "www.hetzner.com": true, "www.hoyoverse.com": true,
	"www.ign.com": true, "www.linode.com": true, "www.minecraft.net": true, "www.netlify.com": true,
	"www.nexon.com": true, "www.nexusmods.com": true, "www.riotgames.com": true, "www.rockstargames.com": true,
	"www.speedrun.com": true, "www.ubisoft.com": true,
	// media2 (0.4.2)
	"audioboom.com": true, "audiomack.com": true, "bandcamp.com": true, "genius.com": true, "music.amazon.com": true,
	"music.apple.com": true, "music.youtube.com": true, "odysee.com": true, "pocketcasts.com": true,
	"podcastaddict.com": true, "read.amazon.com": true, "soundcloud.com": true, "tunein.com": true, "vimeo.com": true,
	"www.dailymotion.com": true, "www.iheart.com": true, "www.last.fm": true, "www.mixcloud.com": true,
	"www.reverbnation.com": true, "www.scribd.com": true, "www.storytel.com": true, "www.wattpad.com": true,
	// tvgeoeu (0.4.2)
	"api.atresplayer.com": true, "il.srgssr.ch": true, "megogo.net": true, "npo.nl": true, "player.pl": true,
	"sweet.tv": true, "vod.tvp.pl": true, "www.dr.dk": true, "www.rte.ie": true,
	// tvgeoap (0.4.2)
	"api.iview.abc.net.au": true, "api.stan.com.au": true, "apiv2.sonyliv.com": true, "login.nine.com.au": true,
	"sunapi.catchplay.com": true, "us1-prod-direct.discoveryplus.com": true, "www.mytvsuper.com": true,
	"www.sbs.com.au": true,
}

// Allowed reports whether a plan step may request host.
func Allowed(host string) bool {
	return allowed[strings.TrimSuffix(strings.ToLower(host), ".")]
}

// Hosts lists the allowlist (for `plan --show` and the security page).
func Hosts() []string {
	out := make([]string, 0, len(allowed))
	for h := range allowed {
		out = append(out, h)
	}
	return out
}
