# Header Audit: design notes

Read by the `design-memory` skill for this site only. Grill answers from 26–27 Nov 2026. Cap 60 lines.

## Product
- Musa's own site. For recruiters mainly, still a working tool. The one action: scan something.
- First thing a visitor checks: the grade or verdict. It is the biggest thing on Results.

## Type and level
- Tool. **Dramatic hero, calm tool.** Home hero and explainer get the stand-out moment; Results stays tame (aligned, quiet, motion only on open or expand).

## Look
- Dark. Moon greys, cyan for the main action and passes, deep dim purple for light fields, glass rim and accents (secondary buttons, links, selected tab, focus). Purple well under half the colour, never bright. Text grey/white.
- Glass in three places only: the moon's bands, the drifting light fields behind sections, and cards (explainer, results, scan box).
- Moon: real NASA CGI Moon Kit maps, one hard sun with a real terminator, slow spin, glossy black glass bands with purple–teal rim; gaps = lost points.
- Fonts: Switzer; Instrument Serif italic on one headline word.
- Headline: "Security, in *plain* words."
- Logo: moon with a broken orbit; on hover the gap closes and turns cyan. Same mark as the favicon.

## Structure
- Home: centred hero over the moon; tabs Website · Email domain · Suspicious email · Password (phone: Website · Domain · Scam email · Password); explainer; moon-horizon footer.
- Explainer: what headers are · why it matters (3 cards, tiny drawn scenes: XSS, café wifi, clickjacking) · headers in 3 groups.
- Results: `/results?url=`, `?domain=`, shareable. Password and pasted headers in memory only. Two columns: fix cards left, sticky summary right (mini moon, grade, counts, Scan another). Each check type gets its own sidebar.
- Fix cards: plain first, tech folded, ~20px apart. Tone "what could happen".
- Email domain: strips an address to its domain; says it checks spoofing of the domain, not your inbox; big providers are "already handled".
- Suspicious email: the box grows into a 6-line paste area, "How do I get these?", "Try a sample scam".
- How it works: sticky side menu, chapters (scan steps, SSRF, scoring, email, password, why big sites score low, sources).
- Nav: logo left; Check · How it works · cyan "Scan a site" pill after the hero; frosted when scrolled.
- Scan moment: just "Scanning…". Light fields drift ~20s, still under reduced motion.

## Kept from round 1
- Dev Safari fix (`npm run dev` serves .dev-public), code-split Three.js, folded passes.

## Downloads
- NASA SVS CGI Moon Kit, public domain, NASA's Scientific Visualization Studio, https://svs.gsfc.nasa.gov/4720 (exact files below once downloaded).

## Lessons for this site
- Hand-drawn 3D (clay ball on a fake plain) read as "very very basic". Use real data and textures. (2026-11-26, x1)
- Narrow column with black sides read as empty; rows 1mm apart read as cramped. (2026-11-26, x1)
