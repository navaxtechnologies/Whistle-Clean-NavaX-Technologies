# Property-client website update

Prepared 2026-10-06 on branch `codex/property-client-growth`. Not published.

## Implemented

- Navy, gold and warm-neutral responsive design with direct call/text/quote actions.
- Seven substantive service pages: apartment, carpet, common areas, odor, extraction, pressure washing and vents.
- Standard apartment and carpet rates, including $20 spot treatment and $25 heavy-soil add-on. Existing property agreements override general rates. Unresolved specialty rates require a quote.
- Recurring-property plan and multi-service inquiry paths. Selected service transfers into the quote form.
- Optional property, preferred date, referral and campaign context delivered through the existing message field; no webhook schema migration needed.
- Genuine existing job photography. Only the visually matched bathroom pair is presented as before/after. No generated results or invented testimonials.
- English/Spanish interface, scope disclosures, accessible labels, required-field validation and language-aware success/error feedback.
- Unique server-delivered titles, descriptions, canonical/OG tags and dynamic sitemap for 15 pages.
- Working privacy/terms pages and an estimate-call page that does not promise a cleaning appointment.
- Delivery timeout, strict inquiry acknowledgement, rate limit, input validation and generic parser errors. No customer details in application logs.
- Removed development session-replay/debug collection and fake-success form handler.
- Apps Script template reads its token from Script Properties and rejects requests if it is not configured. **The live script and live credential are unchanged.**

## Run and verify

```powershell
npm ci --ignore-scripts --no-audit --no-fund
npm run check
npm run build
node scripts/verify-property-site.mjs
$env:HOST='127.0.0.1'
$env:PORT='4317'
npm start
```

Local preview: http://127.0.0.1:4317. Without a configured webhook, the form intentionally reports delivery unavailable and keeps entered details.

The integration test starts a local mock receiver and server; it never submits to the live CRM, email or calendar. It verifies all 15 routes, unique metadata, redirects, 404/noindex, API method guards, security headers, validation, acknowledgement errors, rate limits and forwarding of service/referral context.

## Before production

1. Review the design, public rate card, scope and policy text with the business owners. Specialty prices remain quote-based.
2. Rotate the credential exposed in the old repository history. Set a new value in Apps Script Project Settings → Script properties → `WHISTLE_CLEAN_WEBHOOK_TOKEN`, and the matching Railway `QUOTE_WEBHOOK_TOKEN`. Update any authenticated Calendly webhook connection at the same time. Never commit the replacement.
3. Deploy the revised Apps Script only after its Script Property is configured. Confirm the proper deployment URL remains in Railway `QUOTE_WEBHOOK_URL`. Do not deploy the template with an empty property.
4. Obtain authorization for a clearly labeled live test inquiry: the existing integration can send email, append a sheet row and create a calendar follow-up. Confirm receipt at every intended destination.
5. Publish the website through the actual GitHub/Railway deployment path, then confirm direct service URLs, canonical/OG tags, sitemap, mobile navigation and inquiry delivery on the public domain.
6. Search Console, Google Business Profile and an analytics reporting destination still need verified ownership/setup. The `wc:engagement` events are local hooks, not an installed reporting dashboard. Never send names, phone numbers, emails or free-text messages into analytics.

Track qualified inquiries, first jobs, collected revenue, multi-service jobs and recurring plans. A phone click is not a confirmed lead. Self-reported referral text does not establish commission eligibility.

## Boundaries

No production deployment, live lead, email, calendar event, price agreement, insurance claim or analytics-account change was made by this update. Performance and ROI must be measured after release; no uplift is guaranteed. Main page content remains client-rendered; this update supplies route metadata on the server, not full SSR.
