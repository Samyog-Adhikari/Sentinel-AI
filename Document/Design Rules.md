# Sentinel AI: Design Rules

Version 2.0. Applies to the local application and the public website.

## 1. Intent

The interface should look like a tool made by people who use it: dense where work happens, quiet everywhere else, and specific to security research. It should not look like a template. These rules turn the 52-point checklist into decisions a designer or coding agent can apply without guessing.

## 2. Interpretation notes

Two items in the checklist can be read in either direction. This document makes these choices. Tell me if you meant the opposite and I will flip them.

- Item 18, no real product demos: treated as a tell of generic sites, so the rule is to show real product screens and a real recorded session.
- Item 21, no skeleton loaders: treated the same way, so the rule is to reserve space and show honest loading states that match the final layout. Generic shimmering placeholder blocks are not used. Placeholders are sized to the exact final content and are plain, static, and labeled.
- Item 17, 3 pricing tiers: the MVP has no pricing page. If pricing is added, use one plan with a usage table, never a row of three tiers.
- Item 30, basic pastel colors: pastels are avoided as fills and accents. Muted, earthy tones are used instead.

## 3. Visual tokens

### Color, light theme

| Token | Value | Use |
| --- | --- | --- |
| paper | #F2EFE7 | Page background. Never pure white |
| raised | #FAF8F2 | Panels and inputs. Still not pure white |
| surface | #E9E5DA | Table headers, code blocks, side panels |
| line | #CFC9BA | 1 px borders and dividers |
| ink | #1D2321 | Primary text |
| ink-muted | #55605B | Secondary text. Check at 4.5 to 1 minimum |
| accent | #1F5560 | Links, primary actions, focus ring |
| accent-ink | #F2EFE7 | Text on accent |
| verified | #2E6B4A | Semantic only |
| caution | #8A5A0B | Semantic only |
| danger | #9A2E2A | Semantic only |

### Color, dark theme

| Token | Value |
| --- | --- |
| paper | #171B1A |
| raised | #1D2221 |
| surface | #242A29 |
| line | #38403E |
| ink | #E6E2D6 |
| ink-muted | #A3ABA6 |
| accent | #7DB3B8 |
| accent-ink | #10201F |
| verified | #6FB08A |
| caution | #D1A24C |
| danger | #D77A74 |

Rules:

- One accent color. Semantic colors appear only on status labels and always with a text label, never as color alone.
- No gradients of any kind in the interface. Flat fills only.
- Contrast is verified for every pairing: 4.5 to 1 for body text, 3 to 1 for large text and interface boundaries.
- Dark mode is a first-class theme chosen by system preference. It is not an inversion.

### Typography

| Role | Family | Notes |
| --- | --- | --- |
| Headings | Source Serif 4 | Weights 600 and 700 only |
| Interface and body | Source Sans 3 | Weights 400, 500, 600 |
| Code, requests, evidence | IBM Plex Mono | Weights 400 and 500 |

- Banned families: Inter, Geist, Space Grotesk.
- Self-host WOFF2 files, subset to Latin plus any needed ranges, use font-display swap, and set size-adjust and metric overrides on a system fallback to prevent layout shift.
- Preload only the two files used above the fold.
- Scale: 14, 16, 18, 22, 28, 38 px. Body 16 px with 1.55 line height. Evidence and code 14 px.
- Sentence case for all headings and labels.

### Spacing, shape, borders

- Base unit 4 px. Steps: 4, 8, 12, 16, 24, 32, 48, 64.
- Corner radius: 2 px on inputs, buttons, and panels. 0 on tables and code blocks. Nothing above 4 px. No pill shapes.
- Separation comes from 1 px lines and tone steps between paper, raised, and surface. No drop shadows, no glows, no blur, no translucency.
- Focus: 2 px solid accent outline with 2 px offset. This is an outline and not a shadow.

### Icons

- Lucide is not used. Prefer text labels for navigation and actions.
- Where a glyph is needed, use a small custom inline SVG set drawn on a 16 px grid, 1.5 px stroke, square caps, about twenty glyphs in total, stored in the repository.
- No sparkle, star, or magic wand glyphs for AI features. Name the feature by what it does, for example Analyze artifact.
- No decorative arrows. Arrows appear only in diagrams, static and unanimated.

### Motion

- No hover animation. Hover changes a color value instantly and nothing moves, scales, or fades.
- Allowed: a 120 ms opacity change when streamed content appears, and instant state changes.
- Running tasks show text status with elapsed time. No looping spinners that run for minutes.
- All motion respects prefers-reduced-motion.

### Layout

- Application: left navigation column, a main work area, and an optional right inspector. Dense tables and split panes are welcome.
- Public site: a left-aligned reading column with a wide margin note column. Sections alternate between prose, a real screenshot with a caption, and a plain table. No centered hero stack.
- Never present three equal feature cards in a row. Use a ruled list with a two-column grid of term and explanation, or a table.
- No bento grids.
- No colored left stripe on callouts, quotes, cards, or alerts. Use a bordered box with a text label such as Note or Warning.
- No radial orbs, dot grids, noise textures, or decorative background shapes. The background is flat paper.

## 4. Rules for items 1 to 30

| Item | Rule | Do instead |
| --- | --- | --- |
| 1 Harsh gradients | None | Flat fills and tone steps |
| 2 Lucide icons | Not used | Text labels, custom small SVG set |
| 3 Pure white background | Never #FFFFFF as a page or panel background | paper and raised tokens |
| 4 Rainbow coloring | Banned | One accent and three semantic colors |
| 5 Drop shadows | None anywhere | Borders and tone steps |
| 6 Three feature cards in a row | Banned | Ruled list, table, or prose |
| 7 Emojis | None in interface, copy, docs, or commit messages | Words |
| 8 Liquid glass | No blur, no translucent panels | Solid surfaces |
| 9 Em dashes | None in any copy | Periods, commas, colons, parentheses |
| 10 Inter, Geist, Space Grotesk | Banned | Source Serif 4, Source Sans 3, IBM Plex Mono |
| 11 Colored left stripe | Banned | Bordered box with a text label |
| 12 Fake testimonials | Banned. No section until real, attributed, permissioned quotes exist | Omit the section, or show real changelog and issue history |
| 13 Bento grids | Banned | Plain grid with consistent rows |
| 14 Terminal window | No fake window chrome, traffic-light dots, or prompt styling | Monospaced block with a caption and filename |
| 15 The not X, it is Y pattern | Not used in copy | State what the product does directly |
| 16 Checkmark bullets | None | Plain bullets or numbered lists |
| 17 Three pricing tiers | No pricing page in the MVP | One plan and a usage table if needed later |
| 18 No real product demos | Real screens required | Screenshots of the actual app and a recorded real session against a local lab |
| 19 Soft corner radius | Max 4 px | 2 px standard |
| 20 Purple and black | Banned combination | Paper, ink, and teal accent |
| 21 No skeleton loaders | Honest loading states | Reserved space with a static labeled placeholder, text status, and measured sizes |
| 22 Radial orbs | Banned | Nothing |
| 23 Dot grids | Banned | Nothing |
| 24 Sparkle icons | Banned | Plain names |
| 25 Animated arrows | Banned | Static text links |
| 26 Terms of Service | Required page | See section 7 |
| 27 Privacy Policy | Required page | See section 7 |
| 28 Hover animations | Banned | Instant color change only |
| 29 Neon colors | Banned | Muted tokens above |
| 30 Basic pastels | Banned as fills | Earthy muted tokens |

## 5. Copy rules

- Plain, specific, first person plural or second person. Say what the tool does, what it will not do, and what it needs.
- No em dashes. Avoid en dashes too and write ranges as words, for example 2 to 10.
- No contrast constructions of the form it is not X, it is Y.
- No emojis, no exclamation marks in interface copy, no claims such as revolutionary, supercharged, or seamless.
- No invented numbers. Every number on the site is either measured and dated, or omitted.
- No guarantees about vulnerabilities, acceptance, or rewards. State the honest limits.
- Error text says what happened, what state the system is in, and what the user can do next.
- Button labels are verbs: Verify policy, Run approved check, Export report.

## 6. Application component rules

- **Status labels**: a bordered text label with the state name. Verified, Candidate, Needs evidence, Blocked, and so on. Color supports the text and never replaces it.
- **Claims**: facts, inferences, hypotheses, and unknowns each have a distinct text prefix and a distinct border style (solid, dashed, dotted, none). They are readable in grayscale.
- **Approvals**: a full-width panel stating the action in plain language, the exact payload in a monospaced block, the governing rule identifiers, the expiry, and two buttons labeled Approve once and Deny. No timers that pressure the decision.
- **Scope indicator**: always visible in the project header with program name, policy freshness, and a count of blocked actions.
- **Evidence viewer**: original and redacted versions side by side, hash shown, redaction counts shown.
- **Evidence and tool output**: monospaced block with a header line (filename, size, hash prefix). No terminal chrome.
- **Tables**: sortable columns, sticky header, zebra striping off, 1 px row lines.
- **Empty states**: say what belongs here and the single action to fill it. No illustrations.
- **Loading states**: the final layout is reserved at measured size. A static labeled placeholder reads Loading policy sources, followed by a plain status line. No shimmer, no pulse.
- **Error states**: boxed, labeled, with the failure code and the next step.
- **Forms**: visible labels, helper text below, errors inline, no placeholder-only labels.
- **Exit warning**: lists the exact unexported items.

## 7. Required content for the public site

- Home with a real product screenshot and a short plain description above the fold.
- Product tour using real captured screens and a recorded real session replay against a local lab target.
- How it works, with the approval and scope model explained honestly.
- Authorized use statement and the limits of the tool.
- Documentation and changelog.
- Terms of Service and Privacy Policy, linked in the footer of every page.
- Contact and security disclosure page.

### Terms of Service, minimum contents

Acceptance and eligibility. Authorized and lawful use only, with an explicit ban on testing systems without permission. The researcher's responsibility for scope and program rules. No guarantee of findings, acceptance, or rewards. Third-party program and model provider terms apply. Intellectual property in the software and in the researcher's own reports. Disclaimer of warranties and limitation of liability. Termination. Changes to terms. Governing law and contact.

### Privacy Policy, minimum contents

What data the local app handles and that it stays on the researcher's machine unless exported. What is sent to a model provider and when, including that redacted content only is sent and that the researcher approves it. What the website collects (state it exactly, ideally nothing beyond server logs). Retention. Third parties. Security measures. User rights and how to exercise them. Children. Changes. Contact.

Both documents need review by a qualified lawyer in the chosen jurisdiction before launch. Drafts are not legal advice.

## 8. Accessibility

- WCAG 2.2 AA across the app and the site.
- Full keyboard operation, visible focus, logical tab order, skip link.
- Landmarks and headings that match the visual hierarchy.
- Labels and accessible names on all controls. Live regions for task progress.
- Tables with headers and captions. No information carried by color only.
- Test with a screen reader and with zoom at 200 percent and 400 percent.

## 9. Launch checklist: items 31 to 52

Each row needs a named owner, a result, and a date. Failures block release.

| Item | Requirement | Method | Pass condition |
| --- | --- | --- | --- |
| 31 Hide API keys | No secrets in client code, repository, build output, or logs | Keys live only in the runtime and the OS keychain. No NEXT\_PUBLIC\_ variables for secrets. gitleaks in pre-commit and CI. Search the built bundle for key patterns | Zero findings |
| 32 Compress images | All images optimized | Export at display size times 2 at most. Use AVIF and WebP with a fallback. Strip metadata | Largest image under 150 KB, hero under 100 KB where possible |
| 33 Test on a slow connection | Site usable on a poor network | Chrome DevTools Slow 4G and 3G profiles with 4x CPU throttle, plus a WebPageTest run on a mid-range mobile profile | Content readable and interactive within 5 seconds on Slow 4G |
| 34 Lazy load below the fold | Defer non-critical media | loading=lazy on below-fold images and iframes. Never lazy load the LCP image | Network panel shows deferred requests |
| 35 Cache static files | Long-lived caching for assets | Hashed file names with Cache-Control public, max-age=31536000, immutable. HTML revalidates. Brotli enabled | Repeat visit loads assets from cache |
| 36 Run Lighthouse | Baseline and final runs | Lighthouse CI on mobile and desktop for every key page, three runs each, median recorded | Stored reports for before and after |
| 37 Fix performance problems | Address each audit opportunity | Work through the audit list in order of impact | Performance 90 or higher on mobile |
| 38 Fix layout shifts | Stable layout | Width and height on all media, reserved space for dynamic regions, font metric overrides | CLS under 0.1 |
| 39 Modern formats | Images and fonts | AVIF and WebP images, WOFF2 fonts, SVG for diagrams | No PNG or JPEG larger than needed as the primary source |
| 40 Reduce interaction delays | Responsive input | Avoid long tasks, defer non-critical work, break up handlers | INP under 200 ms |
| 41 Reduce JavaScript | Ship less code | Server components, static generation, no client framework features on content pages, route-level splitting | First load JS under 170 KB gzip on content pages |
| 42 Remove unused code | No dead code or styles | knip, depcheck, bundle analyzer, Tailwind content purge, delete unused components | Reports clean |
| 43 Stop loading unused scripts | No third-party scripts by default | No analytics or chat widgets on the MVP. Anything added loads after interaction with a strategy of lazyOnload | Network panel shows only first-party files |
| 44 Before and after of fixes | Evidence of improvement | Use the table in section 10 for every fix | Completed table in the release notes |
| 45 Optimize fonts | Fast, stable text | Self-host, subset, preload two files, font-display swap, metric-matched fallback | No font-related shift, no flash of invisible text |
| 46 Improve LCP | Fast main content | Prioritize the hero image with fetchpriority high, preload it, inline critical CSS, serve from a CDN | LCP under 2.5 s on Slow 4G emulation |
| 47 sitemap.xml | Complete and current | Generated at build, lists canonical URLs only, referenced in robots.txt, submitted to search consoles | Valid and error free |
| 48 robots.txt | Crawl rules | Allow public pages. Disallow nothing sensitive because nothing sensitive is hosted. The local app is never public | Valid file served at the root |
| 49 Title tags | Unique and descriptive | Under 60 characters, primary topic first, brand last | One unique title per page |
| 50 H1 structure | Clear hierarchy | Exactly one h1 per page, h2 and h3 nested without skipping levels | Outline check passes |
| 51 Canonical URLs | One address per page | Absolute canonical in head, matching the sitemap, with trailing slash policy applied consistently, redirects from variants | No duplicate content in the audit |
| 52 Schema markup | Structured data that is true | JSON-LD for Organization, WebSite, SoftwareApplication with category SecurityApplication, BreadcrumbList, and FAQPage only when the FAQ is visible on the page. No ratings or reviews markup unless real reviews exist | Rich results test passes |

Additional site requirements: HTTPS only, HSTS, a strict content security policy with no inline script, a referrer policy, and a permissions policy. The local application page carries noindex.

## 10. Before and after template

Copy this table for each fix and fill it with measured values from the same device profile and network profile.

| Field | Before | After |
| --- | --- | --- |
| Page and device profile |  |  |
| Network profile |  |  |
| Performance score |  |  |
| LCP |  |  |
| CLS |  |  |
| INP |  |  |
| Total JavaScript (gzip) |  |  |
| Total page weight |  |  |
| Requests |  |  |
| Change made |  |  |
| Link to stored report |  |  |

## 11. Design review gate

Before any release, a reviewer walks the 52 items with the built site open, records pass or fail for each with a screenshot or measurement, and fixes failures. The review is repeated after any redesign. Automated checks cover what a tool can see: font families in computed styles, absence of box-shadow and gradients in the stylesheet, absence of the banned glyphs and punctuation in the content, image sizes, header values, and Lighthouse budgets.
