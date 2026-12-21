# My V2Ray subscriptions

Auto-updated hourly by GitHub Actions. Replace `USER/REPO` with your own.

Base: `https://raw.githubusercontent.com/USER/REPO/main`

| What | URL (plain) | URL (base64) |
|---|---|---|
| All | `/all/all.txt` | `/all/all_base64.txt` |
| VLESS | `/protocols/vless.txt` | `/protocols/vless_base64.txt` |
| Trojan | `/protocols/trojan.txt` | `/protocols/trojan_base64.txt` |
| Shadowsocks | `/protocols/ss.txt` | `/protocols/ss_base64.txt` |
| Netherlands | `/countries/NL.txt` | `/countries/NL_base64.txt` |
| Finland | `/countries/FI.txt` | `/countries/FI_base64.txt` |
| Germany | `/countries/DE.txt` | `/countries/DE_base64.txt` |
| USA | `/countries/US.txt` | `/countries/US_base64.txt` |
| Norway | `/countries/NO.txt` | `/countries/NO_base64.txt` |

Add a link as a *Subscription* in v2rayNG / Hiddify / NekoBox / v2rayN and enable auto-update.
A 404 on a country file means no live config for it this round (clients keep their old list).
Edit `sources.txt` to change upstreams, `COUNTRIES` in `update.py` to change countries.
