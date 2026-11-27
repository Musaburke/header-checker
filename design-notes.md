# Header Audit: design notes

Read by the `design-memory` skill for this site only. Grill answers from 26–27 Nov 2026. Cap 60 lines.

## Product
- Musa's own site. For recruiters mainly, still a working tool. The one action: scan something.
- First thing a visitor checks: the grade or verdict. It is the biggest thing on Results.

## Type and level
- Tool. **Dramatic hero, calm tool.** Home hero and explainer get the stand-out moment; Results stays tame (aligned, quiet, motion only on open or expand).

## Look
- Professional and reliable first: the focus is functionality and showing knowledge; the design is nice, never the main thing. (2026-11-27)
- Dark, calm near-black. Greys, cyan for the main action and passes, purple only as small accents (selected tab, focus, links). No purple glow or gradient fields (judged tacky, unprofessional).
- Liquid glass that actually looks like glass (bright edge, inner highlight, frosted blur) on the scan box, nav and cards. Behind it, a few very faint grey-blue shapes so the glass has something to blur. Nothing busy.
- No 3D or object in the hero: headline + glass scan box. Moon and Three.js removed 27 Nov.
- Fonts: Switzer; Instrument Serif italic on one headline word.
- Headline: "Security, in *plain* words."
- Logo: see "Rest of site".

## Hero look (approved 27 Nov, carries down the site)
- Calm near-black; real liquid glass (less blur, lit inner edges, top highlight streak, violet tint in the rim); soft grey + violet shapes only behind glass. Tabs: solid white selected, light frosted hover, no violet outline. Two tilted glass example cards beside the scan box (grade; top fix in one plain line). Lead two lines.
- Below the hero: each section gets one or two faint grey/violet shapes placed only behind its glass cards; the rest stays calm near-black.

- Glass reference: liquidglassdesign.com (saved breakdown). Thick lens-like glass: edges refract the background, thin chromatic fringe on the rim, glossy highlights. Violet accents, not all over the site. Not the heavy blue or swirl pattern.

- Glass is faked so it works in Safari too (no SVG refraction): layered rim highlights, a thin violet/rainbow fringe on the edge, a glossy top streak, crisper shapes behind so the frosting reads. (27 Nov)
- Violet only in: glass rim fringe, logo ring, focus rings, small section marks and links. Buttons stay cyan (main) or white/frosted. Passes cyan, fixes white chips.

## Rest of site (grilled 27 Nov)
- Restraint: professional first. Glass only on the scan box, example cards, real-headers panel and footer card; explainer cards and header groups are plain dark surfaces. (27 Nov)
- What headers are: text left (3-4 plain sentences, "HTTP response header" introduced); right, a glass panel with a real response's headers (github.com), 3 lines highlighted and labelled in plain words.
- Why it matters: 3 glass cards, each with a mini glass UI scene built in HTML/CSS acting out the attack: a fake script tag slipping into a page (XSS), a padlock breaking on a wifi bar (downgrade), an invisible button over a real one (clickjacking).
- Header groups: 3 glass panels side by side on desktop. Rows: plain line + real name + points; click opens what it does + an example line (smooth height animation).
- Logo: glossy glass ring (violet rim) with one gap; hover closes the gap and turns it cyan. Same as favicon. Replaces the moon logo.
- Results grade: a glass ring of 12 segments (one per header), filled cyan by points kept, gaps for lost points, big letter and score in the middle; hover a segment for its header.
- Motion: explainer cards rise softly with the scroll (staggered), rows open smoothly, shapes drift slowly. Results still except opening cards. Reduced motion: no travel.
- Footer: a wide glass closing card: "Check another site" with a small scan box, then logo, How it works · Sources, "No accounts, no tracking, scans not stored".

## Structure
- Home: centred hero (headline + glass scan box); tabs Website · Email domain · Suspicious email · Password (phone: Website · Domain · Scam email · Password); explainer; simple footer.
- Explainer: what headers are · why it matters (3 cards, tiny drawn scenes: XSS, café wifi, clickjacking) · headers in 3 groups.
- Results: `/results?url=`, `?domain=`, shareable. Password and pasted headers in memory only. Two columns: fix cards left, sticky summary right (12-segment glass grade ring, counts, Scan another). Each check type gets its own sidebar.
- Fix cards: plain first, tech folded, ~20px apart. Tone "what could happen".
- Email domain: strips an address to its domain; says it checks spoofing of the domain, not your inbox; big providers are "already handled".
- Suspicious email: the box grows into a 6-line paste area, "How do I get these?", "Try a sample scam".
- How it works: sticky side menu, chapters (scan steps, SSRF, scoring, email, password, why big sites score low, sources).
- Nav: logo left; Check · How it works · cyan "Scan a site" pill after the hero; frosted when scrolled.
- Scan moment: just "Scanning…". Light fields drift ~20s, still under reduced motion.

## Kept / downloads
- Kept from round 1: dev Safari fix (`npm run dev` serves .dev-public), folded passes.
- NASA moon maps were downloaded then removed with the moon (27 Nov); no third-party assets now.

## Lessons for this site
- A soft violet-tinted info panel (the provider note) is fine and liked; don't flatten it to grey. The judge called it "dropped on"; Musa disagreed. (2026-11-27, x1)
- A heading beside an empty column reads emptier than a narrow block. Fix wide-but-empty sections by centring the block under its title. (2026-11-27, x1)
- Heavy purple glow read as tacky and unprofessional for a security tool. Purple accents only. (2026-11-27, x1)
- "Liquid glass" = real visible glass panels (Apple-style), not the Solana rope; the rope was only a texture reference. (2026-11-27, x1)
- The NASA moon with 12 glass bands round it was "disgraceful": a busy cage of rings round a ball. The moon is out. The judge accepted it; it must reject busy 3D tangles. (2026-11-27, x1)
- Hand-drawn 3D (clay ball on a fake plain) read as "very very basic". Use real data and textures. (2026-11-26, x1)
- Narrow column with black sides read as empty; rows 1mm apart read as cramped. (2026-11-26, x1)
