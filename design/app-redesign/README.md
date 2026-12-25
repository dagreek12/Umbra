# The app's new look: the mock-ups

Two screens drawn before the look of 1.9.0 was built: the VPN page with a tunnel open, and the Overview. The app's stylesheet (`app/renderer/styles.css`) and its VPN page (`app/renderer/vpn-page.js`) were written from them.

![The VPN page with a tunnel open](vpn-connected.png)

![The Overview](overview.png)

| File | What it is |
|---|---|
| `Main.dc.html` | The VPN page with a tunnel open, 1360 by 1290 |
| `Overview.dc.html` | The Overview, 1360 by 900 |
| `canvas.json` | Where the two stand on the design canvas they were drawn on |
| `vpn-connected.png`, `overview.png` | The two as pictures, drawn with the typefaces the app bundles |

- Every figure, name and address in them is a sample (`host1.example.org`, `203.0.113.24`).
- The palette: ground `#08070e`, panels `#100e1a` and `#171425`, hairlines `#2b2840` and `#5a5480`, text `#f1edfb`, muted text `#948dae`, gold `#f4c04f` for what is live, violet `#b3a4ff`, red `#ff6a5e` for what was stopped, green `#8fd6a8`. Corners are cut at 45 degrees. Headings are Chakra Petch, text is Instrument Sans, figures are JetBrains Mono.
- The app differs from the mock-ups in places. In the trail of the last half hour, for one, the app draws violet hatching for time held by the kill switch and red for time that went out directly.
- Opened in a browser, the two HTML files ask Google Fonts for their typefaces. The app does not: it bundles them (`app/renderer/fonts/`) and fetches nothing. The files also name a `support.js` of the design tool they were drawn in; it is not in this repository and is not needed to look at them.
