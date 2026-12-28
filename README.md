# Lanscape

See who is on your Wi-Fi and what your Mac is saying to the network. Runs on your Mac, sends nothing anywhere, and needs nothing but Node 20 or newer.

It is a small Node server with a browser UI, and also ships as a native Mac app (a plain window plus a menu bar item) that runs that same server for you.

## Get it

**Mac app.** Download `Lanscape.app.zip` from [Releases](https://github.com/dhananjaypai08/lanscape/releases/latest), unzip it, and double click `Lanscape.app`. It is not signed, so the first time, right click it and choose Open (or allow it in System Settings, Privacy and Security).

**Or run it in a browser**, no download needed:

    npm start        then open http://127.0.0.1:4177
    npm test

## Build the Mac app yourself

Needs Xcode's command line tools (for `swiftc`) and `librsvg` (`brew install librsvg`) to draw the icon.

    cd mac
    ./build.sh        builds mac/Lanscape.app

The app bundles this same server and starts it on launch, so nothing else needs installing.

## Screens

| Screen | Shows |
|---|---|
| Overview | Speed, Wi-Fi quality, busiest apps and sites |
| Devices | Everyone on the network, placed by how fast they answer. Name them, mark them as known, check their open ports |
| Packets | Live packet list with a plain sentence, a field tree and raw bytes for each. Opens and saves `.pcap`, opens `.pcapng` |
| Connections | Which app talks to which site, how much, and how well |
| Insights | New devices, unencrypted traffic, old encryption, address conflicts, port scans |

Keys: `1` to `5` switch screens, `/` filters packets, arrows move through them, `Esc` closes.

## Filters

`host:github`, `app:safari`, `proto:dns`, `ip:10.0.0.0/8`, `port:443`, `size>1000`, `is:problem`. Combine them with `and`, `or`, `not` and brackets. Wireshark spellings such as `ip.addr == 10.0.0.1 && tcp.port == 443` work too.

## Limits

- **Other devices' internet traffic is not visible.** Wi-Fi encrypts each device separately. You see all of this Mac's traffic, plus what others send to it or to everyone.
- **Encrypted content stays encrypted.** You see the site, size and timing.
- **Reading packets needs permission.** Wireshark's ChmodBPF helper grants it once. Otherwise use `sudo npm start`. Everything except Packets, Connections and most Insights works without it.
- **macOS only.** It reads `tcpdump`, `arp`, `nettop`, `lsof` and `system_profiler`.
- The latest 50,000 packets are kept, in memory only. Device names are saved in `data/devices.json`.
- Maker names come from nmap's list if nmap is installed.

Use it on networks you own or are allowed to look at.
