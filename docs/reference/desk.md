# The desk and OIDC step-up

The desk is the built-in page where a person reviews one Approval and answers it. It is served by Approvals on
`approvals.listeners.approvers`, signs people in with your OpenID Provider, and answers as the native surface
`approvals.desk.surface`. Agents never reach it: keep that listener off every network an agent can reach.

**Built now:** one Approval per page, reached by its link (`<public_url>/approvals/<ticket>`); the list of the
Approvals waiting for the signed-in approver (`<public_url>/approvals`); and, when a Web Push channel is
configured, registering a browser for push notices in that list's notices section. Notices to approvers by CloudEvents webhooks
and the Web Push sending itself are configured as channels ([configuration](configuration.md)).

## A person answering

```
GET /approvals/T ─ no sign-in ─► /login?ticket=T ─► IdP (plain sign-in: who are you?) ─► /callback
   └ an approver of T's requirement, but short of its level or sign-in age
        ─► IdP with acr_values ─► /callback ─► the review page
              └ still short (the IdP reused an earlier sign-in)
                   ─► IdP with acr_values, anew (max_age or prompt=login) ─► /callback ─► the review page
POST /approvals/T  (approve | refuse, optional comment, the shown digest, the form token) ─► recorded ─► the page
```

1. **Who is it?** Without a sign-in the desk cannot tell whether the person may see the Approval at all, so it
   first signs them in plainly.
2. **Step up.** If they are in one of the requirement's approver groups but their sign-in is below its minimum
   level or older than its `max_sign_in_age`, the desk sends them back to the identity provider, asking for
   `acr_values` (every `acr` of the requirement's minimum level, space-separated). A provider that proves that level
   afresh each time asks only for it: one prompt. If the sign-in that comes back still falls short, the desk asks
   once more, now for a whole new sign-in: with `max_age` too (the requirement's `max_sign_in_age` in seconds), or with
   `prompt=login` when that level or a stronger one has [`proved_at`](#when-the-provider-proves-a-level-earlier-proved_at),
   since a provider measures `max_age` from `auth_time` and could reuse the old proof. `max_age` is not sent first
   because it makes a provider discard a session older than that and ask for every weaker level again before this
   one. What was asked decides nothing: the desk checks the `acr` and the times of every sign-in against the
   requirement. One that asked for a new sign-in and still falls short is refused, never asked for again in a loop.
3. **Review.** The page opens with the question, "Run *tool* on *server*?", and the **Approve** and **Refuse**
   buttons under it. That block stays at the top of the window while the rest scrolls (except in a very low window, such
   as a phone on its side), so the call being answered is always beside its buttons; a very long tool name scrolls inside the block.
   Under the buttons, one line says how much there is to read below them ("5 arguments below, 92 characters").
   Below it come the agent, the server, the requirement, the time left to answer (as of when the page was made) with the
   deadline in UTC, the arguments, any other parameters, and the agent's words (marked as not verified). The arguments
   appear twice: first each one by name, and last the exact bytes the approval covers (what counts), so escapes or
   layout in the bytes cannot hide what a value is. By name, a string shows as its own text and anything else as
   indented JSON with sorted keys, marked with its kind (number, list and so on); one-line values come first and the
   longest last, so a long value cannot push a short one out of sight. A run of three or more blank lines shows as its
   count, and a string that is empty, blank or has spaces at an end says so. When the call has other top-level params fields (`task`,
   `inputResponses`, `requestState` or any the gate does not know; never `_meta`), two more blocks show them the same
   two ways, headed "the approval covers these too". Everything the agent supplied is escaped text; control and
   direction-changing characters, and a combining mark at the start of a line or after whitespace, are shown as
   visible escapes. The review and the answer are sent with `Cache-Control: no-store`.
4. **Answer.** Approve or refuse, with an optional comment (under **Add a comment**); on a refusal the agent reads it
   as a quotation. The form carries the digest of what the page showed and a form token; the answer counts only if
   both still match. The page then says the outcome in place of the buttons, and links to the list when the desk
   serves it.

The requirement used is the stricter of the one the Approval was asked under and the one configured now.

| Refusal | HTTP |
|---|---|
| Unknown ticket | 404 |
| The digest no longer matches, already answered, or past the answer deadline | 409 |
| Not an approver; surface not allowed; level too low or above the surface's cap; sign-in too old; a form token from another page | 403 |
| The identity provider did not answer | 502 |
| The answer could not be stored just now | 503 |

## The list

`GET /approvals` shows every Waiting Approval the signed-in person may answer at the desk, earliest answer deadline
first, at most 100. `GET /` redirects to it. Each Approval is a card, the whole of it a link to the review, that
shows the tool, server, principal, requirement and the time left to answer, as escaped text with control and direction-changing characters
shown as visible escapes; never the arguments or the agent's words.

The list is the desk's one home page: its heading says what it holds ("Waiting for your answer", with one line on
what to do), and with a Web Push channel the notices section sits below the cards. Every desk page (the list, a
review, a message such as "Not found") opens with the same navigation: **Waiting** links to the list and, with a
Web Push channel, **Notices** to its notices section (`/approvals#notices`). A desk without the list has no
navigation. On a review, **Approve** is green and **Refuse** red, in light and in dark (the stylesheet's
`--approve` and `--refuse` tokens, each with white text at a contrast of at least 4.5:1).

An Approval is listed when it is Waiting and its effective requirement (the stricter of the one it was asked under
and the one configured now) allows the desk and names one of the person's groups: the same rule the review
applies. A requirement changed in configuration to drop a group, or to disallow the desk, takes its Approvals off
the list at once; an answered or expired Approval is never listed.

The list answers nothing, so it needs a sign-in but no step-up: without one, the desk signs the person in plainly
(`/login?next=list`, no `acr_values` or `max_age`) and comes back to the list. With a sign-in already held,
`/login?next=list` goes straight to the list and starts no new sign-in. A new sign-in
never replaces one still younger than the session's `Max-Age` at a higher level, so a sign-in started by another
site (login CSRF) cannot weaken a stepped-up one. A review opened from it asks for
the requirement's level as usual. The list is sent with `Cache-Control: no-store`.

## Push notices

With a Web Push channel configured (the desk then always serves the list), the list also holds the notices
section, **Notices on this device**, which offers **Notify this device** (and **Stop notifying this device**).
`GET /push`, where the notices used to be a page of their own, answers a 303 to `/approvals#notices`. The list is
then the only desk page that loads a script: one first-party script, `/desk.js`, which
registers the service worker `/push/desk-sw.js`, asks the browser for a push subscription with the channel's VAPID
public key, and sends it to the desk. The worker's scope is `/push/`, its script's own directory, so it controls no
page of the desk. The key and the other values the script needs are data attributes on the
page; there is no inline script. The service worker shows
a notification for `approval.waiting` with a link to the review, and opens the link on a click. Nothing is
sent when the Approval is answered or expires. A link that is not the desk's own opens the list instead.

| Request | Body | Answer |
|---|---|---|
| `POST /push/subscriptions` | JSON: `endpoint`, `keys.p256dh`, `keys.auth` (base64url), `form_token` | 204 kept; 400 malformed; 403 not an approver, an endpoint outside the push origins, or a bad token; 415 not `application/json`; 503 not stored just now |
| `DELETE /push/subscriptions` | JSON: `endpoint`, `form_token` | 204 removed; 404 not a subscription this approver registered; 403 a bad token; 415; 503 |

- **Only an approver registers.** The sign-in must hold a group some requirement names; the subscription keeps
  the approver's subject and only those groups, which decide which notices it receives.
- **Only the push origins.** The endpoint must be an `https` URL of at most 2048 characters that starts with one
  of the channel's `push_origins` followed by `/`. `https://push.example.com.attacker.test/...` does not match
  `https://push.example.com`.
- **Well-formed keys.** `p256dh` is an uncompressed P-256 point (65 bytes, starting `0x04`); `auth` is 16 bytes.
- **CSRF.** The request must be `Content-Type: application/json` and carry the page's push token, an HMAC with
  `desk.form_key` over the session and the word `push`.
- Registering an endpoint again replaces its subscription; an approver removes only their own.
- **A subscription lapses.** It routes on the groups the approver held when registering it, so it receives
  notices only for the channel's `subscription_max_age` (default 30 days) after its last registration. The list
  registers the browser's subscription again on every visit while it is subscribed, which renews it: an approver
  who opens the list keeps their notices. Someone removed from an approver group stops receiving its
  notices within `subscription_max_age` at the latest (sooner if they unsubscribe or the push service drops it).

Without a Web Push channel these routes, `/push` and both scripts answer 404, and the list has no notices
section, loads no script and links no manifest.

### Installing the desk as a web app

With a Web Push channel the list links a web app manifest, `GET /manifest.webmanifest` (`application/manifest+json`), so a browser
can install the desk as an app. iOS and iPadOS deliver Web Push only to a web app added to the Home Screen, so on an
iPhone or iPad this is how an approver gets notices (iOS and iPadOS 16.4 or later).

| Member | Value |
|---|---|
| `id` | The desk's base path, `<public_url>/`: the installed app keeps one identity even if `start_url` changes |
| `name`, `short_name` | `desk.web_app.name` (default `Approvals`) |
| `start_url` | The list, `<public_url>/approvals`: the installed app opens where it can register for push |
| `scope` | The desk's base path, `<public_url>/`: a notice's review opens inside the app too |
| `display` | `standalone` |
| `icons` | `desk.web_app.icons`, each served by the desk at `/icons/<n>`; without any, the desk's own (a check mark, PNG, 192×192 and 512×512) |

The manifest and the icons need no sign-in (a browser fetches the manifest without credentials) and hold nothing
of anyone's. Without a Web Push channel they answer 404, like `/push`. The manifest's scope is wider than the
service worker's (`/push/`), which still controls no page: the scope only decides which pages open inside the
installed app. The list also names one of the PNG icons its `apple-touch-icon` (the icon iOS puts on the Home
Screen): the one closest to 180×180 at or above it, else the largest; with no PNG icon it names none.

**Where the installed app opens.** A Chromium browser opens an installed app at `start_url`; iOS and iPadOS open it
at the address it was added from, whatever `start_url` says. `<public_url>/`, `/approvals` and `/push` all end on
the list, so the installed app opens there whichever of them it was added from. A review or a message page links no
manifest, so adding one of those adds a plain bookmark, not the app.

On an iPhone or iPad:

1. Open the desk, `<public_url>/`, in Safari and sign in.
2. Tap **Share**, then **Add to Home Screen**, and **Add**.
3. Open the desk from its Home Screen icon (not from Safari) and sign in if asked.
4. Under **Notices on this device**, tap **Notify this device** and allow notifications when iOS asks.

In a browser that offers no push (Safari in a tab on an iPhone or iPad, where push reaches only an installed web
app), the notices section shows no button but a hint: add the desk to the Home Screen and open it from there.

Notices then arrive on that device for as long as the subscription lasts (above); opening the installed app
renews it.

## What the desk checks in the ID token

The desk uses the authorization code flow with PKCE (S256), a `nonce` and `state`, scope `openid`, and
authenticates to the token endpoint with `idp.client_id` and `idp.client_secret`. Authlib verifies the ID token's
signature (the provider's published keys), expiry and nonce; the desk then requires, in order:

| Claim | Rule |
|---|---|
| `iss` | Equal to `idp.issuer` |
| `aud` | `idp.client_id` (alone) |
| `azp` | If present, `idp.client_id` |
| `sub` | Present: it is the approver's id |
| `acr` | One of the `acr` values of a level in `assurance`: that is the sign-in's level |
| `auth_time` | Present and not in the future |
| The level's `proved_at.claim`, where the level has `proved_at` | A [proof time](#when-the-provider-proves-a-level-earlier-proved_at), not in the future |
| `idp.groups_claim` (default `groups`) | A list of strings: the approver's groups (none otherwise) |

The **sign-in moment** is the earlier of `auth_time` and the moment the desk received the token, or the level's proof
time when that is earlier still, and an answer counts only while it is at most `max_sign_in_age` old. There is no
allowance for clock skew: a skew allowance would let an older sign-in count.

### When the provider proves a level earlier: `proved_at`

`auth_time` says when a sign-in finished. That can be later than the moment the person proved the level: the provider
may show an account page after the passkey, or take a password again while it still remembers the passkey. The passkey
is then older than the desk can tell. If your provider can put the moment of the proof in the ID token, name it on the
level:

```yaml
assurance:
  - name: password
    acr: ["1"]
  - name: passkey
    acr: ["2"]
    proved_at: { claim: level_times, keys: ["2"] } # {"level_times": {"1": 1767268000, "2": 1767268770}}
```

- `claim` is a claim of the ID token that holds a JSON object of named moments, in seconds since 1970 UTC. `keys` are
  the names that prove this level; the latest of those present counts, and other names are ignored.
- The proof time can only make the sign-in moment earlier, never later. A level without `proved_at` works by
  `auth_time` alone.
- A sign-in at the level is refused (403, and that sign-in is not kept) with `no-proof-time` when the claim is missing, is not
  an object, holds none of the names, or holds anything but such a moment under one of them; and with
  `future-proof-time` when the proof time is later than the desk's clock. A wrong `claim` therefore refuses every
  sign-in at that level: check a real ID token before you turn it on. So does a provider session that still reports the level but holds
  no moment for it, one from before the provider recorded them: end those sessions when you turn it on.
- A session counts only under the setting its moment was measured under. After you add, change or remove a level's
  `proved_at`, people signed in at that level sign in once more. While replicas still differ in the setting, each judges by its
  own, so the limit is exact, and sign-ins settle, only once all of them have it.
- The claim must be an object of named moments. One plain number does not work.
- It governs the desk only. A system that answers through the [Answers API](answers-api.md) must send the proof time
  itself, as `signed_in_at`.

## Identity provider requirements

- A confidential client with the redirect URI `<public_url>/callback` and discovery at
  `<issuer>/.well-known/openid-configuration`.
- `acr`, `auth_time` and the groups claim in the **ID token** for scope `openid` alone: the desk asks for no
  other scope and does not call the UserInfo endpoint.
- **`acr_values` honoured** with a stronger sign-in when asked, and `acr` set to the level actually met.
- **`max_age` honoured** (`prompt=login` where that level or a stronger one has `proved_at`) where the provider may reuse an earlier sign-in
  for a requested level, and
  `auth_time` set to the moment of the sign-in ceremony that met the requested level.
  With a provider that proves only the requested level afresh, `auth_time` vouches for that level's step alone: a
  weaker step under it (a password, say) may be as old as the provider's session. Let a level's own step be enough
  for the answers it allows.
  A provider that reports an earlier ceremony's time for a stronger `acr`, or a stronger `acr` it did not just
  perform, defeats the step-up, unless the level has
  [`proved_at`](#when-the-provider-proves-a-level-earlier-proved_at).
- The groups claim's name equals the `claim` of every requirement's `approver_groups`
  ([configuration](configuration.md#assurance-floor-requirements-surfaces-what-an-answer-must-meet)).

Map each `acr` value your provider issues to a level in `assurance`, weakest first. The example names levels
`password` and `passkey`; use whatever your provider distinguishes.

## Sessions, keys and the page

| | |
|---|---|
| Session | A signed cookie, `desk_session` (`Secure`, `HttpOnly`, `SameSite=Lax`), holding the sign-in: subject, groups, level, moment and the `proved_at` that moment was measured under. Signed with HMAC-SHA-256 under `desk.session_key`; whoever holds that key can mint a qualifying session, so treat it as answer authority. Its `Max-Age` is the floor's `max_sign_in_age`: no older sign-in can answer anything |
| Sign-in under way | A signed cookie per sign-in, `desk_sign_in.<state>` (`Secure`, `HttpOnly`, `SameSite=Lax`, sent only to `/callback`), holding its nonce, PKCE verifier and what it is for, under the same key. Sign-ins started side by side (an installed web app may load its start page and a notice's link at once) do not disturb each other. It lasts 10 minutes, the time a person has at the provider, and its callback removes it. A sign-in's age is judged by its own times, never by this cookie; when the provider can finish a sign-in later than it proved the level, that takes `proved_at` |
| Form token | An HMAC with `desk.form_key` over the session, the ticket and the shown digest: the CSRF defence, and the binding of an answer to the page that showed it |
| Both keys | At least 32 bytes each, separate, and the same on every replica |
| HTTPS | The cookie is `Secure`, so serve `public_url` over HTTPS: a TLS-terminating proxy in front of the plain-HTTP approvers listener |
| Content-Security-Policy | Per page. With a Web Push channel, the list (`/approvals`) and the service worker's script (`/push/desk-sw.js`), when served: `default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'self'; manifest-src 'self'; img-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, so the page runs only the desk's own scripts (never inline script or another origin's), they reach only the desk, and the page loads only the desk's own manifest and icons (a manifest's icons are fetched under its page's `img-src`). Every other response, the review page, the answer, the list without a Web Push channel, `/push`, the manifest and the icons included: `default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, which runs no script and links no manifest. The review page holds no script |
| X-Content-Type-Options | `nosniff` on every response, so a desk response not served as JavaScript never loads as a script. With a Web Push channel the list is the one page that both runs script and shows what an agent wrote; that text is always escaped |

Every answer is stored with the surface, the approver's subject, the group through which they qualified, the
level the surface vouched, and the sign-in moment.
