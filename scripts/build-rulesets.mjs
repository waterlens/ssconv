#!/usr/bin/env node
// Build ssconv-frontend/rulesets.json from the curated catalog below.
//
// Usage:
//   node scripts/build-rulesets.mjs             verify every slug upstream, then write rulesets.json
//   node scripts/build-rulesets.mjs --check     verify only; exit 1 if rulesets.json would change
//   node scripts/build-rulesets.mjs --missing   list members of v2fly's category-* lists that the catalog leaves out
//
// Options:
//   --meta <ref>   MetaCubeX/meta-rules-dat commit or branch      (default: meta)
//   --dlc <ref>    v2fly/domain-list-community commit or branch   (default: master)
//
// Needs Node 18+ and no packages. Set GITHUB_TOKEN if GitHub's anonymous API limit (60/hour) gets in the way;
// one run makes four API calls. The commits used are recorded in the output, so passing them back
// through --meta and --dlc reproduces the same file.
//
// What is checked:
//   - every slug has both a .yaml (provider and inline mode) and a .mrs (MRS mode) file in meta-rules-dat;
//   - every geosite slug comes from a list in domain-list-community, or is one of META_ONLY;
//   - no source is listed twice, and names and categories are consistent.

import { readFileSync, writeFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

const OUT = fileURLToPath(new URL('../ssconv-frontend/rulesets.json', import.meta.url));
const META = 'MetaCubeX/meta-rules-dat';
const DLC = 'v2fly/domain-list-community';

// The ssconv backend refuses to inline a rule file larger than this.
const INLINE_LIMIT = 3 * 1024 * 1024;

// geosite sets that meta-rules-dat adds on top of domain-list-community.
const META_ONLY = new Set(['apple-cn', 'biliintl', 'gfw', 'google-cn', 'sharepoint', 'tracker', 'win-extra', 'win-spy', 'win-update']);

// Sets so broad that a more specific rule has to come before them to have any effect.
const CATCH_ALL = new Set(['geosite:cn', 'geosite:geolocation-cn', 'geosite:geolocation-!cn', 'geosite:gfw',
  'geosite:tld-cn', 'geosite:tld-!cn', 'geoip:cn-without-bgp']);

// ---------------------------------------------------------------------------
// Catalog
//
// One rule per line:   [*] <geosite slug> [options] | Name | search words | note
//
//   *             featured
//   ip=<slug>     geoip set for the same service; use "-" as the geosite slug for an IP-only rule
//   both          Site and IP are both on by default (otherwise Site only)
//   DIRECT ...    default policy when it differs from the category's
//
// geosite and geoip slugs are paired by hand on purpose: geosite:hm is H&M, geoip:hm is Heard Island.
// ---------------------------------------------------------------------------

const CATALOG = [
  ['Bundles', 'Proxy', 'Ready-made rule sets by topic', `
* category-ai-!cn         | AI Services (Global)      | llm chatbot openai claude gemini grok copilot mistral cohere openrouter midjourney suno ollama langchain lmstudio qwen kimi lovable v0 bolt devin kiro dify novelai | Includes Mistral, Cohere, OpenRouter, Midjourney, etc.
* category-entertainment  | Global Media              | globalmedia entertainment streaming media video music movie tv qobuz
* category-games-!cn      | Games (Global)            | gaming
  category-games          | Games (All)               | gaming
* category-social-media-!cn | Social Media (Global)   | mastodon truthsocial onlyfans facebook twitter
  category-communication  | Messaging Apps            | chat im communication email
* category-scholar-!cn    | Global Scholar            | globalscholar academic paper journal university arxiv nature science acm wiley jstor researchgate pubmed
* category-dev            | Developer Services        | development programming code
  category-companies      | Global Companies          | enterprise corporate civitai acer canon lg msi gigabyte panasonic motorola westerndigital salesforce broadcom hpe autodesk
  category-media          | News Media (Global)       | press newspaper washingtonpost axios
  category-forums         | Forums (Global)           | bbs community v2ex
  category-orgs           | Organizations             | ngo ietf iana itu
  category-porn           | Adult Sites               | nsfw porn
* geolocation-!cn         | Sites (Global)            | foreign overseas abroad global non-china outside
* gfw                     | GFW List                  | gfwlist blocked censored
  tld-!cn                 | Non-Chinese Domain Endings | tld
`],

  ['AI & LLM', 'Proxy', 'Chatbots, coding assistants, model hosts and AI tools', `
* openai              | OpenAI                    | gpt sora codex chatgpt
* anthropic           | Anthropic                 | claude claudecode
* google-gemini       | Google Gemini             | bard aistudio notebooklm
  google-deepmind     | Google DeepMind           | gemma aistudio | Same domains as Google Gemini
* xai                 | xAI                       | grok x.ai grokipedia
* perplexity          | Perplexity                | pplx search
* github-copilot      | GitHub Copilot            | coding
* cursor              | Cursor                    | coding editor ide
  windsurf            | Windsurf                  | codeium coding editor ide
  jetbrains-ai        | JetBrains AI              | grazie coding
  freebuff            | Codebuff                  | freebuff coding
  meta-ai             | Meta AI                   | llama muse
  huggingface         | Hugging Face              | models hf
  poe                 | Poe                       | quora chatbot
  groq                | Groq                      | inference
  cerebras            | Cerebras                  | inference
  elevenlabs          | ElevenLabs                | voice tts speech
  comfy               | ComfyUI                   | image diffusion workflow
  manus               | Manus                     | agent
  youmind             | YouMind                   | writing notes
  bytedance-ai-!cn    | ByteDance AI (Global)     | coze trae marscode dola
  dola                | Dola                      | cici bytedance chatbot
  apple-intelligence  | Apple Intelligence        | siri private relay
  kaggle              | Kaggle                    | datasets notebooks machine learning
  category-ai-ru      | AI Services (Russia)      | alice gigachat yandex
  deepseek DIRECT     | DeepSeek                  | chatbot
  doubao DIRECT       | Doubao                    | 豆包 bytedance coze chatbot
  trae DIRECT         | Trae (China)              | bytedance coding ide marscode
  xiaomi-ai DIRECT    | Xiaomi MiMo               | 小爱 xiaoai
  iflytek DIRECT      | iFlytek                   | 讯飞 xunfei spark voice
  aixcoder DIRECT     | aiXcoder                  | coding
  askdiandian DIRECT  | Diandian                  | rednote ai 点点 xiaohongshu search
`],

  ['Big Tech', 'Proxy', 'Platform companies and hardware makers', `
* google ip=google both | Google                    | search gmail maps drive android
  alphabet            | Alphabet                  | google waymo
  google-play         | Google Play               | playstore android apps
  googlefcm           | Google FCM Push           | firebase push notification mtalk
* apple               | Apple                     | appstore ios macos siri findmy testflight
* icloud              | iCloud                    | apple mail
  icloudprivaterelay  | iCloud Private Relay      | apple mask
  itunes              | iTunes                    | apple store
  apple-update        | Apple Software Update     | firmware ios macos systemota
* microsoft           | Microsoft                 | windows office azure outlook teams skype xbox edge
  onedrive            | OneDrive                  | microsoft storage 1drv
  sharepoint          | SharePoint                | microsoft office
  bing                | Bing                      | microsoft search
* amazon              | Amazon                    | shopping prime
* meta                | Meta                      | facebook instagram threads whatsapp oculus
  oculus              | Meta Quest                | oculus vr
  yahoo               | Yahoo                     | search mail
  yandex              | Yandex                    | russia search
  naver               | Naver                     | korea search
  nvidia              | NVIDIA                    | geforce gpu cuda
  amd                 | AMD                       | radeon ryzen gpu cpu
  intel               | Intel                     | cpu
  qualcomm            | Qualcomm                  | snapdragon
  ibm                 | IBM                       | redhat
  oracle              | Oracle                    | java cloud
  cisco               | Cisco                     | webex network
  vmware              | VMware                    | virtualization
  hp                  | HP                        | printer laptop
  dell                | Dell                      | laptop alienware
  asus                | ASUS                      | laptop rog
  samsung             | Samsung                   | galaxy
  sony                | Sony                      | playstation
  logitech            | Logitech                  | mouse keyboard
  razer               | Razer                     | mouse keyboard
  tesla               | Tesla                     | car
  spacex              | SpaceX                    | starlink satellite
  uber                | Uber                      | taxi ubereats
`],

  ['Dev & Cloud', 'Proxy', 'Code hosting, package registries, languages, Linux and cloud platforms', `
* github              | GitHub                    | git ghcr
  gitlab              | GitLab                    | git
  codeberg            | Codeberg                  | git forgejo
  sourceforge         | SourceForge               | download
  gitbook             | GitBook                   | docs
  readthedocs         | Read the Docs             | docs
  stackexchange       | Stack Overflow            | stackexchange stackoverflow askubuntu serverfault
* docker              | Docker                    | container hub
  category-container  | Container Registries      | ghcr quay gcr mcr ecr docker
  kubernetes          | Kubernetes                | k8s container
* npmjs               | npm                       | npmjs node javascript package
  nodejs              | Node.js                   | javascript
  python              | Python                    | pypi pip package
  anaconda            | Anaconda                  | conda python
  rust                | Rust                      | cargo crates
  golang              | Go                        | golang package
  java                | Java                      | jdk maven
  ruby                | Ruby                      | rubygems gem
  flutter             | Flutter                   | dart
  homebrew            | Homebrew                  | brew macos package
  jetbrains           | JetBrains                 | intellij pycharm ide
  apple-dev           | Apple Developer           | xcode wwdc
  microsoft-dev       | Microsoft Developer       | vscode dotnet nuget
  facebook-dev        | Meta Open Source          | react pytorch facebook
  android             | Android                   | aosp google
  f-droid             | F-Droid                   | android apps
  unity               | Unity                     | game engine
  thelinuxfoundation  | Linux Foundation          | cncf
  debian              | Debian                    | linux apt
  ubuntu              | Ubuntu                    | linux apt
  archlinux           | Arch Linux                | aur pacman
  fedora              | Fedora                    | linux dnf
  redhat              | Red Hat                   | linux rhel
  nixos               | NixOS                     | linux nix
  openwrt             | OpenWrt                   | router
  aws                 | AWS                       | amazon cloud s3 ec2
  azure               | Azure                     | microsoft cloud
  alibabacloud        | Alibaba Cloud             | aliyun
  digitalocean        | DigitalOcean              | cloud vps
  hetzner             | Hetzner                   | cloud vps server
  vultr               | Vultr                     | cloud vps
  bandwagonhost       | BandwagonHost             | bwg vps 搬瓦工
  dmit                | DMIT                      | vps
  vercel              | Vercel                    | nextjs hosting
  netlify             | Netlify                   | hosting
  heroku              | Heroku                    | hosting paas
  flyio               | Fly.io                    | hosting paas
  firebase            | Firebase                  | google crashlytics
  webflow             | Webflow                   | site builder
  wix                 | Wix                       | site builder
  wordpress           | WordPress                 | blog cms
  hashicorp           | HashiCorp                 | terraform vault
  mongodb             | MongoDB                   | database
  redis               | Redis                     | database
  grafanalabs         | Grafana Labs              | monitoring
  sentry              | Sentry                    | error monitoring
  twilio              | Twilio                    | sms api
`],

  ['CDN & Network', 'Proxy', 'CDNs, DNS, VPN tools, certificates and carriers', `
* cloudflare ip=cloudflare both | Cloudflare       | cdn warp workers pages 1.1.1.1 | IP set is shared by many unrelated sites
  - ip=cloudfront     | Amazon CloudFront         | cdn aws | Shared by many unrelated sites
  fastly ip=fastly    | Fastly                    | cdn | IP set is shared by many unrelated sites
  akamai              | Akamai                    | cdn
  jsdelivr            | jsDelivr                  | cdn npm github
  category-cdn-!cn    | CDN Providers (Global)    | cdn bunny gcore cdnjs unpkg
  category-speedtest  | Speed Tests               | speedtest fast bandwidth
  ookla-speedtest     | Speedtest by Ookla        | speedtest
* category-ip-geo-detect | What Is My IP          | ipinfo ip lookup geolocation checkip
  category-doh        | DNS over HTTPS            | doh dns encrypted
  category-ddns       | Dynamic DNS               | ddns duckdns noip
  category-ntp        | Time Servers (NTP)        | ntp clock
  category-stun       | STUN Servers              | webrtc voip nat
  connectivity-check DIRECT | Connectivity Checks | captive portal generate_204
* tailscale           | Tailscale                 | vpn wireguard mesh
  category-proxy-tunnels | Tunnels               | ngrok pinggy tailscale
  ngrok               | ngrok                     | tunnel
  category-vpnservices | VPN Services            | vpn airport 机场
  nordvpn             | NordVPN                   | vpn
  v2ray               | V2Ray                     | proxy xray
  category-anticensorship | Censorship Tools     | circumvention lantern greatfire
  tor ip=tor          | Tor (.onion and Exits)    | onion darknet | Site covers .onion, .exit and .tor addresses; IP covers exit nodes
  torproject          | Tor Project               | tor browser
  category-cas        | Certificate Authorities   | ca ssl tls ocsp crl digicert sectigo globalsign entrust
  letsencrypt         | Let's Encrypt             | certificate ssl acme
  godaddy             | GoDaddy                   | domain hosting
  ubiquiti            | Ubiquiti                  | unifi router
  att                 | AT&T                      | carrier isp
  verizon             | Verizon                   | carrier isp
  softbank            | SoftBank                  | carrier isp japan
  hinet               | HiNet                     | chunghwa carrier isp taiwan cht 中华电信
  pccw                | PCCW                      | carrier isp hongkong
  hkbn                | HKBN                      | carrier isp hongkong
`],

  ['Streaming', 'Proxy', 'Video, music, podcasts and live streams', `
* youtube             | YouTube                   | video youtubemusic google
* netflix ip=netflix  | Netflix                   | video movie | IP set covers Netflix CDN
* spotify             | Spotify                   | music podcast
* disney              | Disney+                   | disneyplus star video
* twitch              | Twitch                    | live game
* tiktok              | TikTok                    | short video bytedance
* hbo                 | HBO Max                   | max video
  hulu                | Hulu                      | video
* primevideo          | Prime Video               | amazon video
  apple-tvplus        | Apple TV+                 | appletv video
  apple-music         | Apple Music               | music
  apple-podcasts      | Apple Podcasts            | podcast
  nbcuniversal        | Peacock                   | nbcuniversal nbc
  cbs                 | Paramount+                | cbs
  discoveryplus       | Discovery+                | video
  espn                | ESPN                      | sports
  fox                 | Fox                       | news sports
  pbs                 | PBS                       | tv
  sling               | Sling TV                  | live tv
  plutotv             | Pluto TV                  | free tv
  tubi                | Tubi                      | free tv
  roku                | Roku                      | tv
  dazn                | DAZN                      | sports
  formula1            | Formula 1                 | sports f1tv
  plex                | Plex                      | media server
  category-emby       | Emby Servers              | jellyfin media server
  soundcloud          | SoundCloud                | music
  tidal               | TIDAL                     | music hifi
  deezer              | Deezer                    | music
  bandcamp            | Bandcamp                  | music
  kkbox               | KKBOX                     | music taiwan
  radiko              | radiko                    | radio japan
  pocketcasts         | Pocket Casts              | podcast
  vimeo               | Vimeo                     | video
  dailymotion         | Dailymotion               | video
  rumble              | Rumble                    | video
  kick                | Kick                      | live
  imdb                | IMDb                      | movie database
  tmdb                | TMDB                      | movie database
  tvdb                | TheTVDB                   | tv database
  hotstar             | Hotstar                   | india disney
  viu                 | Viu                       | hongkong asia video
  mytvsuper           | myTV SUPER                | tvb hongkong
  tvb                 | TVB                       | hongkong encoretvb
  now                 | Now TV                    | hongkong nowe
  kktv                | KKTV                      | taiwan video
  litv                | LiTV                      | taiwan video
  hamivideo           | Hami Video                | taiwan video
  catchplay           | CATCHPLAY+                | taiwan movie
  tver                | TVer                      | japan tv
  unext               | U-NEXT                    | japan video
  gimy                | Gimy                      | chinese video
  iyf                 | iYF                       | chinese video 爱壹帆
  olevod              | OleVOD                    | chinese video 欧乐
`],

  ['ACG & Anime', 'Proxy', 'Anime, comics, games and fan works', `
* bahamut             | Bahamut Anime             | 動畫瘋 巴哈姆特 taiwan gamer
* biliintl            | Bilibili (International)  | bstation biliintl
  bilibili DIRECT     | Bilibili                  | 哔哩哔哩 b站 video
* pixiv               | pixiv                     | illustration art fanbox
  niconico            | Niconico                  | nicovideo japan video
  abema               | ABEMA                     | abematv japan anime
  dmm                 | DMM                       | fanza japan
  ehentai             | E-Hentai                  | exhentai ehgallery
  bangumi             | Bangumi                   | bgm.tv 番组计划
  category-acg        | ACG Sites                 | vocaloid miku
  anime               | Anime Sites               | crunchyroll funimation
  acfun DIRECT        | AcFun                     | a站 video
  dandanplay          | dandanplay                | 弹弹play danmaku
  copymanga           | CopyManga                 | 拷贝漫画 comic
  manhuagui           | Manhuagui                 | 漫画柜 comic
  volmoe              | Vol.moe                   | comic ebook kindle
  dlsite              | DLsite                    | doujin
  kemono              | Kemono                    | fanbox archive
  picacg              | PicACG                    | 哔咔 comic
  deviantart          | DeviantArt                | art
  artstation          | ArtStation                | art
  vrchat              | VRChat                    | vr
`],

  ['Gaming', 'Proxy', 'Game stores, publishers and online games', `
* steam               | Steam                     | valve
* epicgames           | Epic Games                | fortnite unreal
* xbox                | Xbox                      | microsoft
* playstation         | PlayStation               | psn sony
* nintendo            | Nintendo                  | switch pokemon
* blizzard            | Blizzard                  | battlenet diablo hearthstone overwatch starcraft worldofwarcraft wow
  activision-blizzard | Activision Blizzard       | battlenet callofduty
  riot                | Riot Games                | leagueoflegends valorant wildrift lol
  ea                  | EA                        | electronicarts battlefield apex
  ubisoft             | Ubisoft                   | uplay assassinscreed
  gog                 | GOG                       | cdprojekt
  rockstar            | Rockstar Games            | gta
  2kgames             | 2K Games                  | nba civilization
  roblox              | Roblox                    | sandbox
  mojang              | Minecraft                 | mojang
* hoyoverse           | HoYoverse                 | genshin honkai starrail zenless mihoyo
  mihoyo-cn DIRECT    | miHoYo (China)            | genshin 原神 米哈游
  kurogames DIRECT    | Kuro Games                | wutheringwaves 鸣潮
  hypergryph DIRECT   | Hypergryph                | arknights 明日方舟
  yostar              | Yostar                    | arknights azurlane mahjongsoul majsoul bluearchive
  bluearchive         | Blue Archive              | nexon yostar
  nikke               | NIKKE                     | shiftup
  bluepoch-games DIRECT | Bluepoch                | reverse1999 重返未来
  projectmoon         | Project Moon              | limbuscompany
  cygames             | Cygames                   | umamusume granblue
  projectsekai        | Project SEKAI             | miku pjsk
  nexon               | Nexon                     | maplestory
  supercell           | Supercell                 | clashofclans brawlstars
  garena              | Garena                    | freefire
  konami              | Konami                    | yugioh
  bethesda            | Bethesda                  | fallout skyrim
  wargaming           | Wargaming                 | worldoftanks
  pubg                | PUBG                      | battlegrounds
  escapefromtarkov    | Escape from Tarkov        | tarkov
  lowiro              | Arcaea                    | lowiro rhythm
  osu                 | osu!                      | rhythm
  chesscom            | Chess.com                 | chess
  itchio              | itch.io                   | indie
  humblebundle        | Humble Bundle             | store
  nexusmods           | Nexus Mods                | mods
  curseforge          | CurseForge                | mods minecraft
  modrinth            | Modrinth                  | mods minecraft
  category-enhance-gaming | Game Tools            | emulator battleye bluestacks
  category-game-platforms-download DIRECT | Game Downloads | steam epic cdn patch | Download servers only (excludes stores and login)
  taptap DIRECT       | TapTap                    | mobile store xd
`],

  ['Social & Forums', 'Proxy', 'Social networks, communities and image sharing', `
* twitter ip=twitter  | X                         | twitter tweet x.com
* facebook ip=facebook | Facebook                 | fb meta
* instagram           | Instagram                 | ig meta
  threads             | Threads                   | meta
* reddit              | Reddit                    | forum
* linkedin            | LinkedIn                  | jobs
  pinterest           | Pinterest                 | image
  bluesky             | Bluesky                   | bsky
  tumblr              | Tumblr                    | blog
  snap                | Snapchat                  | snap
  quora               | Quora                     | questions poe
  misskey             | Misskey                   | fediverse
  vk                  | VK                        | vkontakte russia
  4chan               | 4chan                     | imageboard
  5ch                 | 5ch                       | japan 2channel
  ptt                 | PTT                       | taiwan bbs 批踢踢
  dcard               | Dcard                     | taiwan
  pixnet              | PIXNET                    | taiwan blog 痞客邦
  lihkg               | LIHKG                     | hongkong 連登
  hkgolden            | HKGolden                  | hongkong 高登
  6park               | 6park                     | 留园
  linuxdo             | LINUX DO                  | linux.do
  nodeseek            | NodeSeek                  | vps
  ycombinator         | Hacker News               | ycombinator hn
  discourse           | Discourse                 | forum
  xda                 | XDA                       | android
  fandom              | Fandom                    | wiki
  imgur               | Imgur                     | image
  flickr              | Flickr                    | photo
  patreon             | Patreon                   | creator
  afdian DIRECT       | Afdian                    | 爱发电 creator
`],

  ['Messaging & VoIP', 'Proxy', 'Chat, calls, meetings and email', `
* telegram ip=telegram both | Telegram            | tg telegramnl telegramsg telegramus
* discord             | Discord                   | chat voice
* whatsapp            | WhatsApp                  | meta
  signal              | Signal                    | chat
* line                | LINE                      | japan taiwan
  kakao               | KakaoTalk                 | korea daum
  slack               | Slack                     | work chat
  zoom                | Zoom                      | meeting video
  messenger           | Messenger                 | facebook meta
  viber               | Viber                     | chat
  matrix              | Matrix                    | element
  keybase             | Keybase                   | chat
  nicegram            | Nicegram                  | telegram
  webex               | Webex                     | cisco meeting
  teamspeak           | TeamSpeak                 | voice
  category-voip       | VoIP Services             | phone call
  lark-global         | Lark (Global)             | bytedance work
  protonmail          | Proton                    | protonmail protonvpn email
  tutanota            | Tuta                      | tutanota email
  temp-mail           | Temp Mail                 | disposable email
`],

  ['Scholar & Education', 'Proxy', 'Papers, publishers, universities and online courses', `
* google-scholar      | Google Scholar            | paper search
  ieee                | IEEE                      | paper
  springer            | Springer                  | paper nature
  elsevier            | Elsevier                  | paper scopus
  sciencedirect       | ScienceDirect             | paper elsevier
  taylorfrancis       | Taylor & Francis          | paper tandfonline
  clarivate           | Web of Science            | clarivate endnote
  doi                 | DOI                       | paper
  sci-hub             | Sci-Hub                   | paper
  zotero              | Zotero                    | citation
  annas-archive       | Anna's Archive            | ebook
  libgen              | Library Genesis           | ebook libgen
  z-library           | Z-Library                 | ebook zlib
  tex                 | LaTeX                     | ctan tex
  oup                 | Oxford University Press   | oxford
  cambridge           | Cambridge                 | university
  mit                 | MIT                       | university
  hku                 | HKU                       | university hongkong
  cuhk                | CUHK                      | university hongkong
  hkust               | HKUST                     | university hongkong
  polyu               | PolyU                     | university hongkong
  category-scholar-hk | Universities (Hong Kong)  | university
  category-scholar-uk | Universities (UK)         | university
  coursera            | Coursera                  | course
  edx                 | edX                       | course
  udemy               | Udemy                     | course
  khanacademy         | Khan Academy              | course
  skillshare          | Skillshare                | course
  codecademy          | Codecademy                | course programming
  freecodecamp        | freeCodeCamp              | course programming
  w3schools           | W3Schools                 | course web
  mdn                 | MDN Web Docs              | mozilla web
  oreilly             | O'Reilly                  | book
  ted                 | TED                       | talk
  duolingo            | Duolingo                  | language
  linguee             | DeepL and Linguee         | deepl translate dictionary
  category-scholar-cn DIRECT | Scholar (China)     | paper cnki 学术
  cnki DIRECT         | CNKI                      | paper 知网
  wanfang DIRECT      | Wanfang Data              | paper 万方
  chaoxing DIRECT     | Chaoxing                  | 超星 学习通
  category-education-cn DIRECT | Education (China) | edu.cn cernet school 教育
  category-mooc-cn DIRECT | MOOCs (China)         | course 慕课
`],

  ['News & Reading', 'Proxy', 'News, encyclopedias, books, archives and weather', `
* wikimedia           | Wikipedia                 | wiki wikimedia encyclopedia
  nytimes             | The New York Times        | nyt
  wsj                 | The Wall Street Journal   | wsj
  bbc                 | BBC                       | uk iplayer
  cnn                 | CNN                       | us
  theguardian         | The Guardian              | uk
  economist           | The Economist             | uk
  bloomberg           | Bloomberg                 | finance
  reuters             | Reuters                   | wire
  ft                  | Financial Times           | finance
  dowjones            | Dow Jones                 | wsj barrons marketwatch
  forbes              | Forbes                    | finance
  cnbc                | CNBC                      | finance
  ap                  | Associated Press          | wire
  afp                 | AFP                       | wire france
  huffpost            | HuffPost                  | us
  voxmedia            | Vox Media                 | theverge verge polygon
  aljazeera           | Al Jazeera                | qatar
  dw                  | Deutsche Welle            | germany
  voanews             | VOA                       | us
  nhk                 | NHK                       | japan
  nikkei              | Nikkei                    | japan finance
  asahi               | Asahi Shimbun             | japan
  yomiuri             | Yomiuri Shimbun           | japan
  kyodonews           | Kyodo News                | japan
  udn                 | United Daily News         | taiwan 聯合
  ltn                 | Liberty Times             | taiwan 自由
  scmp                | South China Morning Post  | hongkong
  rthk                | RTHK                      | hongkong
  theinitium          | Initium Media             | hongkong 端傳媒
  zaobao              | Lianhe Zaobao             | singapore 早报
  category-tech-media | Tech News                 | engadget macrumors androidpolice engadget
  9to5                | 9to5Mac and 9to5Google    | tech
  cnet                | CNET                      | tech
  medium              | Medium                    | blog
  matters             | Matters                   | blog
  blogspot            | Blogger                   | blogspot google blog
  goodreads           | Goodreads                 | book
  archiveofourown     | Archive of Our Own        | ao3 fanfiction
  category-novel      | Novel Sites               | book
  kindle              | Kindle                    | amazon ebook
  feedly              | Feedly                    | rss
  inoreader           | Inoreader                 | rss
  rsshub              | RSSHub                    | rss
  internet-archive    | Internet Archive          | wayback archive.org
  archivetoday        | archive.today             | archive.is archive.ph
  category-web-archive | Web Archives             | wayback
  accuweather         | AccuWeather               | weather
`],

  ['PT & P2P', 'DIRECT', 'Private trackers, BitTorrent and decentralized storage', `
* category-pt         | Private Trackers (PT)     | nexushd byr byrbt cernet mteam m-team hdchina pt站 torrent
  category-pt@!cn Proxy | Private Trackers (Need Proxy) | torrent pt blocked | Trackers unreachable directly from China
* tracker             | BitTorrent Trackers       | torrent announce privatetracker
  category-public-tracker | Public Trackers       | torrent announce
  category-ipfs Proxy | IPFS Gateways             | web3 storage
  cloudflare-ipfs Proxy | Cloudflare IPFS         | web3 storage
  nyaa Proxy          | Nyaa                      | anime torrent
  piratebay Proxy     | The Pirate Bay            | torrent tpb
  1337x Proxy         | 1337x                     | torrent
  rarbg Proxy         | RARBG                     | torrent
  rutracker Proxy     | RuTracker                 | torrent russia
  btdig Proxy         | BTDigg                    | torrent dht search
  subscene Proxy      | Subscene                  | subtitles
  xunlei              | Xunlei                    | 迅雷 thunder download
`],

  ['Ads & Privacy', 'REJECT', 'Block ads, trackers and telemetry', `
* category-ads-all    | Ads (All)                 | advertising adblock addthis taboola pubmatic openx adjust amplitude growingio | Ads (Standard) plus more ad networks
* category-ads        | Ads (Standard)            | advertising advertisinglite adblock
  category-ads-and-telemetry | Ads and Telemetry  | advertising privacy tracking adblock
* category-telemetry  | Telemetry                 | privacy tracking analytics
* category-httpdns-cn | Hijacking (HTTPDNS)       | hijacking httpdns blockhttpdns 劫持 anti-hijack | Blocks HTTPDNS bypass used by Chinese apps
  win-spy             | Windows Telemetry         | microsoft privacy spy
  win-extra DIRECT    | Windows Extras            | microsoft office bing skype | Blocking breaks Office, Skype and other Microsoft apps
  win-update DIRECT   | Windows Update            | microsoft
  category-consent-management | Cookie Banners    | consent gdpr | Blocking may break some sites
  adobe-activation    | Adobe Activation          | license
  category-ads-ir     | Ads (Iran)                | advertising
  google@ads          | Google Ads                | admob doubleclick
  google@telemetry    | Google Telemetry          | analytics
  youtube@ads         | YouTube Ads               | google
  apple@ads           | Apple Ads                 | iad
  microsoft@telemetry | Microsoft Telemetry       | windows
  amazon@ads          | Amazon Ads                | advertising
  meta@ads            | Meta Ads                  | facebook
  tiktok@ads          | TikTok Ads                | bytedance
  mozilla@telemetry   | Firefox Telemetry         | mozilla
  alibaba@ads         | Alibaba Ads               | taobao 阿里
  tencent@ads         | Tencent Ads               | qq wechat 腾讯
  bytedance@ads       | ByteDance Ads             | douyin 字节
  baidu@ads           | Baidu Ads                 | 百度
  xiaomi@ads          | Xiaomi Ads                | mitv miui advertisingmitv 小米
  huawei@ads          | Huawei Ads                | 华为
  iqiyi@ads           | iQIYI Ads                 | 爱奇艺
  youku@ads           | Youku Ads                 | 优酷
  zhihu@ads           | Zhihu Ads                 | zhihuads 知乎
  category-captcha Proxy | CAPTCHA Services       | hcaptcha turnstile funcaptcha geetest
  adguard Proxy       | AdGuard                   | adblock filter dns
  easylist Proxy      | EasyList                  | adblock filter
`],

  ['Finance & Crypto', 'Proxy', 'Payments, banks, brokers and crypto', `
* paypal              | PayPal                    | payment
  stripe              | Stripe                    | payment
  wise                | Wise                      | transferwise payment
  visa                | Visa                      | card
  mastercard          | Mastercard                | card
  squareup            | Square                    | payment cashapp
  redotpay            | RedotPay                  | card crypto
  category-finance    | Finance (Global)          | bank broker tradingview payment
* category-cryptocurrency | Crypto (All)          | bitcoin coinbase metamask coingecko bitfinex exchange wallet
  binance             | Binance                   | exchange crypto 币安
  okx                 | OKX                       | okex exchange crypto 欧易
  bybit               | Bybit                     | exchange crypto
  kraken              | Kraken                    | exchange crypto
  kucoin              | KuCoin                    | exchange crypto
  gateio              | Gate                      | gate.io exchange crypto
  huobi               | HTX                       | huobi exchange crypto 火币
  ethereum            | Ethereum                  | crypto eth
  trustwallet         | Trust Wallet              | crypto wallet
  onekey              | OneKey                    | crypto wallet
  ibkr                | Interactive Brokers       | ibkr broker stock 盈透
  schwab              | Charles Schwab            | broker stock 嘉信
  futu                | Futu                      | moomoo broker stock 富途
  itiger              | Tiger Brokers             | broker stock 老虎
  longbridge          | Longbridge                | broker stock 长桥
  hsbc                | HSBC                      | bank hongkong 汇丰
  standardchartered   | Standard Chartered        | bank hongkong 渣打
  n26                 | N26                       | bank germany
  category-bank-jp    | Banks (Japan)             | bank
  category-bank-ru    | Banks (Russia)            | bank
  category-bank-cn DIRECT | Banks (China)         | bank 银行
  category-securities-cn DIRECT | Brokers (China) | stock 证券
  unionpay DIRECT     | UnionPay                  | card 银联
  xueqiu DIRECT       | Xueqiu                    | stock 雪球
  eastmoney DIRECT    | Eastmoney                 | stock 东方财富
`],

  ['Shopping', 'Proxy', 'Online stores, brands and travel', `
  category-ecommerce  | Shopping (Global)         | ecommerce store costco target homedepot nordstrom farfetch gucci wish craigslist
* ebay                | eBay                      | auction
  shopify             | Shopify                   | store
  rakuten             | Rakuten                   | japan 楽天
  shopee              | Shopee                    | asia 虾皮
  alibaba@!cn         | AliExpress and Alibaba.com | alibaba international
  coupang             | Coupang                   | korea
  walmart             | Walmart                   | us
  bestbuy             | Best Buy                  | us electronics
  newegg              | Newegg                    | us electronics
  pchome              | PChome                    | taiwan
  momo                | momo                      | taiwan momoshop
  ruten               | Ruten                     | taiwan 露天
  suruga-ya           | Suruga-ya                 | japan 駿河屋
  ozon                | Ozon                      | russia
  ikea                | IKEA                      | furniture 宜家
  muji                | MUJI                      | 無印良品
  miniso              | MINISO                    | 名创优品
  nike                | Nike                      | shoes
  adidas              | adidas                    | shoes
  hm                  | H&M                       | clothes
  mcdonalds           | McDonald's                | food
  starbucks           | Starbucks                 | coffee
  booking             | Booking.com               | hotel travel
  airbnb              | Airbnb                    | hotel travel
  ctrip@!cn           | Trip.com                  | ctrip travel hotel flight
`],

  ['Tools & Storage', 'Proxy', 'Cloud drives, notes, design, browsers and utilities', `
  category-netdisk-!cn | Cloud Storage (Global)   | netdisk drive file sharing
* dropbox             | Dropbox                   | storage drive
  mega                | MEGA                      | storage drive
  terabox             | TeraBox                   | storage drive dubox
  pikpak              | PikPak                    | storage drive
* notion              | Notion                    | notes wiki
  evernote            | Evernote                  | notes
  trello              | Trello                    | kanban atlassian
  atlassian           | Atlassian                 | jira confluence bitbucket
  zoho                | Zoho                      | office
  figma               | Figma                     | design
  canva               | Canva                     | design affinity
  adobe               | Adobe                     | photoshop acrobat
  blender             | Blender                   | 3d
  gettyimages         | Getty Images              | photo stock
  category-password-management | Password Managers | keepass dashlane authy
  agilebits           | 1Password                 | password
  bitwarden           | Bitwarden                 | password
  lastpass            | LastPass                  | password
  haveibeenpwned      | Have I Been Pwned         | password leak
  duckduckgo          | DuckDuckGo                | search
  startpage           | Startpage                 | search
  category-browser-!cn | Web Browsers             | chrome firefox brave
  firefox             | Firefox                   | browser
  mozilla             | Mozilla                   | firefox thunderbird
  category-remote-control | Remote Desktop        | anydesk rustdesk teamviewer
  teamviewer          | TeamViewer                | remote
  synology            | Synology                  | nas quickconnect
  qnap                | QNAP                      | nas
  category-antivirus  | Antivirus                 | security avast norton mcafee
  kaspersky           | Kaspersky                 | antivirus
  category-urlshortner | Link Shorteners          | bitly tinyurl
  pastebin            | Pastebin                  | text
  openstreetmap       | OpenStreetMap             | maps osm
  mapbox              | Mapbox                    | maps
  category-android-app-download | Android App Stores | apk apkmirror apkcombo
  apkpure             | APKPure                   | android apk
  grapheneos          | GrapheneOS                | android
  iina                | IINA                      | macos player
`],

  ['China Direct', 'DIRECT', 'Mainland China sites, apps and networks', `
* cn ip=cn both       | China                     | chinamax domestic mainland 中国 国内 | All mainland China domains and IPs; place near bottom
  geolocation-cn      | Sites (China)             | domestic mainland 国内
  tld-cn              | Chinese Domain Endings    | tld .cn
  - ip=cn-without-bgp | China IPs (without BGP)   | chnroute mainland
* apple@cn            | Apple (China)             | icloud guizhou 云上贵州
  apple-cn            | Apple CDN (China)         | appstore download
* google@cn           | Google (China)            | gstatic
  google-cn           | Google CDN (China)        | gstatic fonts download
* microsoft@cn        | Microsoft (China)         | windows office
* steam@cn            | Steam (China)             | steamcn csgo dota2 蒸汽
  category-companies@cn | Global Companies (China) | enterprise
  azure@cn            | Azure (China)             | microsoft 世纪互联
  aws-cn              | AWS (China)               | amazon cloud
  cloudflare-cn       | Cloudflare (China)        | cdn jd
  nvidia@cn           | NVIDIA (China)            | driver download
  epicgames@cn        | Epic Games (China)        | download
  category-games@cn   | Games (China)             | global game download
  category-games-cn   | Chinese Games             | gaming 游戏
  category-game-accelerator-cn | Game Boosters    | uu leigod 加速器
* category-ai-cn      | AI Services (China)       | deepseek doubao kimi qwen tongyi zhipu yuanbao 通义 元宝
  category-dev-cn     | Developer Services (China) | csdn code
  category-cdn-cn     | CDN Providers (China)     | cdn 网宿 七牛
  category-media-cn   | News Media (China)        | chinamedia cctv 新闻
  category-entertainment-cn | Entertainment (China) | chinamedia iptvmainland video music 视频
  category-social-media-cn | Social Media (China) | weibo douban zhihu tieba 贴吧
  category-netdisk-cn | Cloud Storage (China)     | 115 123pan lanzou 网盘
  category-ntp-cn     | Time Servers (China)      | ntp
  category-documents-cn | Documents (China)       | 文库
  category-collaborate-cn | Work Tools (China)    | office 办公
  category-logistics-cn | Parcels (China)         | express 快递
  category-cn-expat   | Chinese Services Abroad   | overseas 回国
* tencent             | Tencent                   | qq wechat weixin 腾讯 微信
  tencent-games       | Tencent Games             | wegame 腾讯游戏
  tencent-tme         | Tencent Music             | qqmusic kuwo 音乐
  alibaba             | Alibaba                   | taobao tmall alipay 1688 淘宝 支付宝
  aliyun              | Aliyun                    | alibaba cloud 阿里云
  amap                | Amap                      | gaode maps 高德
  dingtalk            | DingTalk                  | work 钉钉
  bytedance           | ByteDance                 | douyin toutiao tiktok 字节跳动
  douyin              | Douyin                    | short video 抖音
  feishu              | Feishu                    | work lark 飞书
  baidu               | Baidu                     | search tieba 百度
  netease             | NetEase                   | 163 music games 网易云
  xiaomi              | Xiaomi                    | miui mi 小米
  huawei              | Huawei                    | harmonyos 华为
  oppo                | OPPO                      | phone realme
  vivo                | vivo                      | phone iqoo
  jd                  | JD.com                    | jingdong shopping 京东
  pinduoduo           | Pinduoduo                 | shopping 拼多多
  meituan             | Meituan                   | food dianping 美团
  didi                | DiDi                      | taxi 滴滴
  ctrip               | Ctrip                     | travel hotel 携程
  xiaohongshu         | Xiaohongshu               | rednote 小红书
  sina                | Weibo                     | sina weibo 微博 新浪
  zhihu               | Zhihu                     | 知乎
  douban              | Douban                    | 豆瓣
  kuaishou            | Kuaishou                  | short video 快手
  iqiyi               | iQIYI                     | video 爱奇艺
  youku               | Youku                     | video 优酷
  hunantv             | Mango TV                  | video 芒果
  cctv                | CCTV                      | tv 央视
  douyu               | Douyu                     | live 斗鱼
  huya                | Huya                      | live 虎牙
  ximalaya            | Ximalaya                  | himalaya podcast 喜马拉雅
  qihoo360            | Qihoo 360                 | security 360
  kingsoft            | Kingsoft                  | wps office 金山
  csdn                | CSDN                      | blog code
  gitee               | Gitee                     | git code 码云
  chinamobile         | China Mobile              | carrier 中国移动
  chinaunicom         | China Unicom              | carrier 中国联通
  chinatelecom        | China Telecom             | carrier 中国电信
`],

  ['Regions & LAN', 'Proxy', 'Local network and IP ranges by country', `
* private ip=private both DIRECT | Private Network       | lan local localhost router 局域网
* - ip=hk             | Hong Kong                 | hk 香港
* - ip=tw             | Taiwan                    | tw 台湾
  - ip=mo             | Macao                     | macau 澳门
* - ip=jp             | Japan                     | jp 日本
  - ip=kr             | South Korea               | kr 韩国
* - ip=sg             | Singapore                 | sg 新加坡
* - ip=us             | United States             | usa america 美国
  - ip=ca             | Canada                    | 加拿大
  - ip=gb             | United Kingdom            | uk britain england 英国
  - ip=de             | Germany                   | 德国
  - ip=fr             | France                    | 法国
  - ip=nl             | Netherlands               | holland 荷兰
  - ip=be             | Belgium                   | 比利时
  - ip=ch             | Switzerland               | 瑞士
  - ip=at             | Austria                   | 奥地利
  - ip=it             | Italy                     | 意大利
  - ip=es             | Spain                     | 西班牙
  - ip=pt             | Portugal                  | 葡萄牙
  - ip=ie             | Ireland                   | 爱尔兰
  - ip=se             | Sweden                    | 瑞典
  - ip=fi             | Finland                   | 芬兰
  - ip=pl             | Poland                    | 波兰
  - ip=ua             | Ukraine                   | 乌克兰
  category-ru ip=ru both | Russia                 | 俄罗斯
  - ip=tr             | Türkiye                   | turkey 土耳其
  - ip=il             | Israel                    | 以色列
  - ip=ae             | United Arab Emirates      | dubai 阿联酋
  - ip=sa             | Saudi Arabia              | 沙特
  category-ir ip=ir both | Iran                   | 伊朗
  - ip=in             | India                     | 印度
  - ip=id             | Indonesia                 | 印尼
  - ip=my             | Malaysia                  | 马来西亚
  - ip=th             | Thailand                  | 泰国
  - ip=vn             | Vietnam                   | 越南
  - ip=ph             | Philippines               | 菲律宾
  - ip=kh             | Cambodia                  | 柬埔寨
  - ip=mm             | Myanmar                   | burma 缅甸
  - ip=au             | Australia                 | 澳大利亚
  - ip=nz             | New Zealand               | 新西兰
  - ip=br             | Brazil                    | 巴西
  - ip=ar             | Argentina                 | 阿根廷
  - ip=cl             | Chile                     | 智利
  - ip=mx             | Mexico                    | 墨西哥
  - ip=eg             | Egypt                     | 埃及
  - ip=za             | South Africa              | 南非
`],
];

// ---------------------------------------------------------------------------
// Upstream data
// ---------------------------------------------------------------------------

async function get(url, api) {
  const headers = { 'user-agent': 'build-rulesets' };
  if (api && process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await fetch(url, { headers });
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  return res;
}

const api = async path => (await get(`https://api.github.com/repos/${path}`, true)).json();
const resolveCommit = async (repo, ref) => (await api(`${repo}/commits/${encodeURIComponent(ref)}`)).sha;

/** Slugs in one meta-rules-dat directory that have both formats, mapped to the size of the YAML file. */
async function metaSlugs(commit, kind) {
  const { tree, truncated } = await api(`${META}/git/trees/${commit}:geo/${kind}`);
  if (truncated) throw new Error(`the file list of geo/${kind} is incomplete`);
  const files = new Map(tree.map(t => [t.path, t.size]));
  return new Map([...files].flatMap(([path, size]) => {
    const slug = path.endsWith('.yaml') && path.slice(0, -5);
    return slug && files.has(`${slug}.mrs`) ? [[slug, size]] : [];
  }));
}

/** Every list in domain-list-community's data/ directory: slug -> [{ slug, attrs }] of its includes. */
async function dlcIncludes(commit) {
  const res = await get(`https://codeload.github.com/${DLC}/tar.gz/${commit}`);
  const tar = gunzipSync(Buffer.from(await res.arrayBuffer()));
  const text = (start, length) => tar.toString('utf8', start, start + length).split('\0')[0];
  const lists = new Map();
  for (let at = 0; at + 512 <= tar.length && tar[at]; ) {
    const name = text(at, 100);
    const size = parseInt(text(at + 124, 12), 8) || 0;
    const slug = /^[^/]+\/data\/([^/]+)$/.exec(name)?.[1];
    if (slug) {
      const includes = tar.toString('utf8', at + 512, at + 512 + size).split('\n').flatMap(line => {
        const m = /^include:(\S+)\s*(.*)$/.exec(line.split('#')[0].trim());
        return m ? [{ slug: m[1].toLowerCase(), attrs: m[2].split(/\s+/).filter(a => /^@[^-]/.test(a)) }] : [];
      });
      lists.set(slug.toLowerCase(), includes);
    }
    at += 512 + Math.ceil(size / 512) * 512;
  }
  if (lists.size < 1000) throw new Error(`only ${lists.size} lists found in ${DLC}`);
  return lists;
}

// ---------------------------------------------------------------------------
// Catalog -> rules
// ---------------------------------------------------------------------------

function parseCatalog(problems) {
  const rules = [];
  for (const [category, categoryPolicy, , lines] of CATALOG) {
    for (const line of lines.split('\n')) {
      if (!line.trim()) continue;
      const [head, name = '', tags = '', note = ''] = line.split('|').map(s => s.trim());
      const words = head.split(/\s+/);
      const featured = words[0] === '*' && !!words.shift();
      const slug = words.shift();
      const rule = { name, category };
      let policy = categoryPolicy;
      let both = false;
      if (slug !== '-') rule.site = slug;
      for (const word of words) {
        if (word.startsWith('ip=')) rule.ip = word.slice(3);
        else if (word === 'both') both = true;
        else if (['Proxy', 'DIRECT', 'REJECT'].includes(word)) policy = word;
        else problems.push(`${category} / ${name}: unknown option "${word}"`);
      }
      if (!name) problems.push(`${category} / ${slug}: no name`);
      rule.defaultParts = both ? ['site', 'ip'] : [rule.site ? 'site' : 'ip'];
      rule.policy = policy;
      if (featured) rule.featured = true;
      rule.tags = [...new Set(tags.toLowerCase().split(/\s+/).filter(Boolean))];
      if (note) rule.note = note;
      rules.push(rule);
    }
  }
  return rules;
}

const sources = r => [r.site && `geosite:${r.site}`, r.ip && `geoip:${r.ip}`].filter(Boolean);
const idOf = r => sources(r)[0];
const listOf = slug => slug.split('@')[0];

function verify(rules, geosite, geoip, dlc, problems) {
  const seen = new Map();
  const claim = (key, rule) => {
    if (seen.has(key)) problems.push(`"${key}" is used by both ${seen.get(key)} and ${rule.name}`);
    seen.set(key, rule.name);
  };
  for (const rule of rules) {
    claim(rule.name.toLowerCase(), rule);
    for (const source of sources(rule)) claim(source, rule);
    if (rule.site && !geosite.has(rule.site)) problems.push(`${rule.name}: geosite:${rule.site} does not exist upstream`);
    if (rule.ip && !geoip.has(rule.ip)) problems.push(`${rule.name}: geoip:${rule.ip} does not exist upstream`);
    if (rule.site && !dlc.has(listOf(rule.site)) && !META_ONLY.has(rule.site)) {
      problems.push(`${rule.name}: ${rule.site} is not a ${DLC} list; add it to META_ONLY if that is intended`);
    }
  }
}

/**
 * Adds `within`: catalog rules that already contain this one, so the page can place it above them.
 * Catch-all sets are left out, except for other catch-alls: the page puts everything above those anyway.
 */
function addContainment(rules, dlc) {
  const parents = new Map(); // "slug" or "slug@attr" -> lists that include it
  for (const [list, includes] of dlc) {
    for (const { slug, attrs } of includes) {
      for (const key of attrs.length ? attrs.map(a => slug + a) : [slug]) {
        if (!parents.has(key)) parents.set(key, new Set());
        parents.get(key).add(list);
      }
    }
  }
  const listed = new Set(rules.map(idOf));
  for (const rule of rules) {
    if (rule.ip === 'cn-without-bgp') rule.within = ['geosite:cn'];
    if (!rule.site) continue;
    const found = new Set();
    const queue = [rule.site];
    if (rule.site.includes('@')) queue.push(listOf(rule.site));
    for (let slug; (slug = queue.pop()); ) {
      if (found.has(slug)) continue;
      found.add(slug);
      queue.push(...(parents.get(slug) ?? []));
    }
    if (rule.site.endsWith('-cn') && META_ONLY.has(rule.site)) found.add(rule.site.slice(0, -3)); // apple-cn is part of apple
    found.delete(rule.site);
    const within = [...found].map(s => `geosite:${s}`)
      .filter(id => listed.has(id) && (!CATCH_ALL.has(id) || CATCH_ALL.has(idOf(rule)))).sort();
    if (within.length) rule.within = within;
  }
}

function render(rules, geosite, geoip, commits) {
  const listed = new Set(rules.flatMap(sources));
  const unlisted = (kind, slugs) => [...slugs.keys()].filter(s => !listed.has(`${kind}:${s}`)).sort();
  const line = r => JSON.stringify({
    id: idOf(r), name: r.name, category: r.category, site: r.site, ip: r.ip, defaultParts: r.defaultParts,
    policy: r.policy, featured: r.featured, catchAll: CATCH_ALL.has(idOf(r)) || undefined,
    tooLargeToInline: sources(r).filter(s => {
      const [kind, slug] = [s.slice(0, s.indexOf(':')), s.slice(s.indexOf(':') + 1)];
      return (kind === 'geosite' ? geosite : geoip).get(slug) > INLINE_LIMIT;
    }).length ? true : undefined,
    tags: r.tags, within: r.within, note: r.note,
  });
  const rows = items => items.map(i => `    ${i}`).join(',\n');
  return `{
  "generatedBy": "scripts/build-rulesets.mjs",
  "commits": ${JSON.stringify(commits)},
  "categories": [
${rows(CATALOG.map(([name, policy, tip]) => JSON.stringify({ name, policy, tip })))}
  ],
  "rules": [
${rows(rules.map(line))}
  ],
  "unlisted": {
    "geosite": ${JSON.stringify(unlisted('geosite', geosite))},
    "geoip": ${JSON.stringify(unlisted('geoip', geoip))}
  }
}
`;
}

function reportMissing(rules, geosite, dlc) {
  const listed = new Set(rules.map(r => r.site).filter(Boolean));
  for (const [list, includes] of [...dlc].sort()) {
    if (!list.startsWith('category-')) continue;
    const missing = includes.map(i => i.slug).filter(s => geosite.has(s) && !listed.has(s));
    if (!listed.has(list) || missing.length) console.log(`${listed.has(list) ? ' ' : '-'} ${list}: ${missing.join(' ')}`);
  }
}

// ---------------------------------------------------------------------------

const args = process.argv.slice(2);
const option = (name, fallback) => (args.includes(name) ? args[args.indexOf(name) + 1] : fallback);

const problems = [];
const rules = parseCatalog(problems);
const [metaCommit, dlcCommit] = await Promise.all([
  resolveCommit(META, option('--meta', 'meta')),
  resolveCommit(DLC, option('--dlc', 'master')),
]);
const [geosite, geoip, dlc] = await Promise.all([
  metaSlugs(metaCommit, 'geosite'), metaSlugs(metaCommit, 'geoip'), dlcIncludes(dlcCommit),
]);

if (args.includes('--missing')) {
  reportMissing(rules, geosite, dlc);
  process.exit(0);
}

verify(rules, geosite, geoip, dlc, problems);
if (problems.length) {
  console.error(`${problems.length} problem(s), nothing written:\n  ${problems.join('\n  ')}`);
  process.exit(1);
}
addContainment(rules, dlc);

const output = render(rules, geosite, geoip, { [META]: metaCommit, [DLC]: dlcCommit });
const count = test => rules.filter(test).length;
console.log(`${rules.length} rules in ${CATALOG.length} categories, all found upstream: ${count(r => r.site && r.ip)} with Site and IP, `
  + `${count(r => r.site && !r.ip)} Site only, ${count(r => !r.site)} IP only; ${count(r => r.featured)} featured`);
for (const [name] of CATALOG) console.log(`  ${String(count(r => r.category === name)).padStart(4)}  ${name}`);

if (args.includes('--check')) {
  // The commits move every day, so compare everything else.
  const strip = text => text.replace(/^ {2}"commits": .*$/m, '');
  if (strip(readFileSync(OUT, 'utf8')) !== strip(output)) {
    console.error('ssconv-frontend/rulesets.json is out of date; run node scripts/build-rulesets.mjs');
    process.exit(1);
  }
  console.log('ssconv-frontend/rulesets.json is up to date');
} else {
  writeFileSync(OUT, output);
  console.log('wrote ssconv-frontend/rulesets.json');
}
