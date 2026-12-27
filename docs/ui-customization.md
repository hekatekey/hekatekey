# Customizing the hosted pages

The pages Hekatekey shows during sign-in (login, second factor,
organization picker, consent, error) can be changed per deployment and per
organization, without rebuilding, in four layers. Use the lightest one that
does the job:

1. **Theme**: name, logos, colors, font, layout, footer links, texts. Plain
   settings, validated field by field.
2. **Custom stylesheet**: your own CSS, checked server-side.
3. **Template overrides**: replace the HTML of a page, checked against the
   [page contract](ui-contract.md).
4. **Headless sign-in**: a first-party application renders everything itself
   (see [integration.md](integration.md#headless-sign-in)).

Every layer exists for the `global` scope (the whole deployment) and for
each organization. An organization's customization is laid over the global
one: its theme field by field, its stylesheet after the global stylesheet,
its templates in place of the global ones, which replace the built-in ones.

Which organization's look a page wears: the organization chosen in the
flow, else the one named by the `organization` parameter or the custom
domain the request came in on, else the client's organization, else the
global look.

## Who manages what

All routes take `{scope}` = `global` or an organization id. Platform
operators manage every scope; owners and admins of an organization manage
their organization's. Every write is validated first and a refused write
changes nothing (400 with the list of problems).

| Route | Purpose |
|---|---|
| `GET /admin/ui/{scope}` | What the scope has customized: theme, stylesheet, templates, assets. |
| `PUT /admin/ui/{scope}/theme` | Replace the scope's theme. |
| `GET\|PUT\|DELETE /admin/ui/{scope}/css` | The custom stylesheet (`text/css` body). `DELETE` returns to no stylesheet. |
| `GET /admin/ui/{scope}/css/versions`, `POST .../versions/{n}/restore` | Every stored version; restore one. |
| `GET\|PUT\|DELETE /admin/ui/{scope}/templates/{name}` | One template override (the Jinja source as the body). `DELETE` returns to the built-in template. |
| `GET .../templates/{name}/versions`, `POST .../versions/{n}/restore` | Versions of an override; restore one. |
| `GET /admin/ui/{scope}/preview/{page}` | Render a page with fixture data: `login`, `mfa`, `organization`, `consent`, `error`. |
| `POST /admin/ui/{scope}/assets?kind=...`, `GET .../assets`, `DELETE .../assets/{id}` | Upload (raw bytes as the body), list and delete images and fonts. |

The theme can also be set through the settings documents (`theme` in the
global document and in an organization's overrides; see
[configuration.md](configuration.md)); it is the same object.

## Theme

| Field | Meaning |
|---|---|
| `displayName` | Product name in titles and headers, 1–80 characters. Default: the organization's name, or "Hekatekey". |
| `logoAssetId`, `logoDarkAssetId` | Uploaded images; the dark one is used under `prefers-color-scheme: dark`. |
| `faviconAssetId` | Uploaded image. |
| `backgroundAssetId` | Shown by the `split` and `full-bleed` layouts. |
| `colors`, `darkColors` | Palettes for the light and dark schemes: `primary`, `onPrimary`, `accent`, `background`, `surface`, `text`, `muted`, `border`, `danger`; each `#rgb` or `#rrggbb`. Unset colors keep the default palette. |
| `borderRadius` | Corners of cards, fields and buttons, 0–32 pixels. |
| `font` | A system font stack: `system`, `humanist`, `geometric`, `rounded`, `serif`, `mono`. No web fonts are loaded from other hosts. |
| `fontAssetId` | A self-hosted font (uploaded `woff2`/`woff`), tried before the `font` stack. |
| `layout` | `centered` (default), `split` (form beside the background image), `full-bleed` (form over it). |
| `footerLinks` | Up to 6 `{label, url}` with absolute `https` URLs. |
| `socialProof` | A short line under the form, up to 280 characters. |
| `text` | Text overrides: locale (`en`, `pt-BR`) → string key → text, e.g. `{"en": {"login.heading": "Welcome back"}}`. Keys are those of the built-in strings (`login.title`, `consent.approve`, `error.access_denied`, ...); an unknown key is refused. |

The theme becomes CSS custom properties in `/ui/theme.css`, versioned by a
content hash so a change reaches browsers at once.

The default theme is responsive, follows the system's dark mode, labels
every field, shows a visible focus ring, and needs no JavaScript. When you
change colors, check the contrast of `text` on `surface` and `onPrimary` on
`primary` yourself.

## Assets

Uploaded with `kind` = `logo`, `logo_dark`, `favicon`, `background`,
`font` or `image`. The type is taken from the bytes, never from a header:
PNG, JPEG, GIF, WebP, ICO and SVG images up to 1 MiB, WOFF2 and WOFF fonts
up to 2 MiB. SVG containing script, event handlers, `javascript:`,
`<foreignObject>` or external references is refused. Assets are stored in
the database and served from `/ui/assets/{id}` with `nosniff`, a long
immutable cache lifetime (the id changes when the content does), and SVG
with a `sandbox` policy.

## Custom stylesheet

Served from this origin, after the built-in and theme stylesheets, so the
pages' Content Security Policy can stay `style-src 'self'`. It is parsed
with a CSS tokenizer (escapes cannot hide a forbidden name) and refused
when it:

- is larger than 64 KiB, or nests blocks and functions more than 32 deep;
- contains `@import`, `@charset`, `@namespace` or `@document`;
- references anything but an uploaded asset in `url()`, `src()` or
  `image-set()` (`/ui/assets/<id>` or `assets/<id>`), written there: another
  function inside them, such as `var()`, is refused;
- uses `expression()`, `behavior` or `-moz-binding`;
- has an attribute selector on `value` (`input[value^="a"]`: the classic
  CSS exfiltration of what a field contains).

Style the pages through their classes (`ws-card`, `ws-field`, `ws-button`,
`ws-alert`, ... — see the built-in templates) and the custom properties the
theme sets (`--ws-primary`, `--ws-radius`, `--ws-font`, ...).

## Template overrides

Templates are [minijinja](https://docs.rs/minijinja) (Jinja syntax),
rendered in a sandbox: no file system or network access, HTML
auto-escaping on, a limit on the instructions of a render and one of 512 KiB
on the page it produces. A template may use:

- `extends` and `block`, `if`, `for` over what the context holds or a list of
  constants, and `{{ ... }}`;
- comparisons, `and`, `or`, `not`, `in`, arithmetic without `*` and `**`, and
  up to eight `~` or `+` in one expression;
- the filters `capitalize`, `default` (`d`), `first`, `last`, `length`
  (`count`), `lower`, `title`, `trim` (whitespace only) and `upper`;
- the tests `defined`, `undefined`, `none`, `true`, `false`, `odd`, `even`,
  `startingwith` and `endingwith`.

Nothing else: no `set`, `with`, `macro`, `include` or `import`, no slice
steps or argument unpacking, and no calls, `super()` among them. If an
override layer stored by an earlier version uses them, that layer is skipped
and the layer below it (or the built-in pages) is shown. Overridable:
`base.html` (the layout overridable pages extend), `login.html`, `mfa.html`,
`organization.html`, `consent.html`, `error.html`, `logout.html` (the
sign-out question), `logged_out.html` (signed out, or "still signed
in"), and the pages of the decoupled grants: `device.html` (RFC 8628 code
entry), `approve.html` (a CIBA approval) and `result.html` (the outcome of
either). The `form_post` response page, the front-channel logout page
(the only pages with a script; the latter frames the RPs' logout pages),
and the required-action page are not overridable and always use the
built-in layout. Start from the built-in templates in
`crates/hekatekey-server/templates/`.

### Context

Every page receives:

| Variable | Content |
|---|---|
| `page` | `login`, `mfa`, `organization`, `consent`, `error`, `logout`, `logged_out`, `device`, `approve` or `result`. |
| `locale` | `en` or `pt-BR`. |
| `t` | The strings for the locale, with the theme's text overrides applied: `{{ t["login.heading"] }}`. |
| `theme` | `name`, `layout`, `logo_url`, `logo_dark_url`, `favicon_url`, `background_url`, `footer_links` (`label`, `url`), `social_proof`. |
| `urls.stylesheets` | Stylesheets to link, in order. |
| `urls.action` | Where the page's form posts. |
| `urls.languages` | `tag`, `label`, `href`, `current` for a language switcher. |
| `urls.restart` | Start the sign-in again (e.g. "use another account"). |
| `interaction`, `csrf` | Must be hidden fields of every form, as they are given: on the approval page, `csrf` also says which scopes it shows. |
| `client` | `id`, `name`, `domain`, `uri`, `policy_uri`, `tos_uri`. |

And per page:

| Page | Variables |
|---|---|
| `login` | `sign_in_with` (`email`, `username` or `username_or_email`: what the `email` field takes here), `form.email` (to prefill), `form.error`. |
| `mfa` | `form.error`. |
| `organization` | `organizations` (`id`, `name`, `role`), `form.error`. |
| `consent` | `user` (`account`: the email or, without one, the user name; `email`, which may be `null`; `name`), `organization` (`name`), `scopes` (`name`, `description`), `authorization_details` (see below; absent without), `device` (`user_code`, when a device is being signed in). |
| `error` | `error.code`, `error.description`. |
| `logout` | `user` (as on `consent`), `client` (the RP that asked, when it could be verified, else `null`), `problem` (why the user will not be sent back to the RP, or `null`). |
| `logged_out` | `cancelled` (`true`: the user chose to stay signed in), `problem`, `client`. No form. |
| `device` | `user_code` (prefilled from `verification_uri_complete`), `confirm` (true when it was: ask the user to compare it), `form.error`. `interaction` is empty. |
| `approve` | `client`, `agent` (`name`, `description`, when an agent asks), `binding_message`, `user` (as on `consent`), `organization` (`name`), `scopes`, `authorization_details`, `expires_at`. `interaction` is the approval id. |
| `result` | `result.kind` (`device` or `approval`), `result.outcome` (`approved`, `denied`, `expired`), `client.name`. |

`authorization_details` (RFC 9396) is a list of entries as people should
see them: `type`, `name` (the registered type's), `description`, `title`
(the type's display title rendered over the entry, plain text) and
`fields` (`label`, `value`). The entries are already rendered; show them
as they are.

### Contract

An override is stored only after every page it affects has been rendered
with fixture data and checked. The output must:

- contain the elements of [ui-contract.md](ui-contract.md) for that page
  (`input[name=email]`, `button#login-submit`, `#error` holding exactly the
  error code, one `button[name=organization_id]` per organization with
  `#organization-first` first, the client's name and domain on the consent
  and approval pages, ...);
- on the consent and approval pages, show every `authorization_details`
  entry (its title and fields), on the consent page a device's
  `device.user_code`, and on the approval page the `binding_message` — a
  person must see what they approve;
- on the device page, prefill `input[name=user_code]` with `user_code`;
- post every form (`method="post"`) to this origin, each carrying hidden
  `csrf` and `interaction` inputs, and let no button say otherwise
  (`formaction` to another origin, a `formmethod` other than `post`);
- have only the elements and attributes [below](#elements-and-attributes);
- link (`<a href>`) to relative, `http:`, `https:`, `mailto:`, `tel:` or
  `otpauth:` URLs, and load nothing from another origin;
- if it has a `<meta name="referrer">`, say `no-referrer` in it.

A refused override comes back with the list of problems. A page an override
has a part in is checked again each time it is shown, with the values it was
rendered with: one that does not keep the contract is replaced by the built-in
page, and the server logs an error that names the page, the scope and what is
wrong. If a stored
override stops compiling (it cannot, short of editing the database), the
pages fall back to the global overrides, then to the built-in templates.

### Elements and attributes

A page may have text, forms, images and still drawings. Anything else is
refused: `<script>`, `<style>`, `<iframe>`, `<object>`, `<template>`,
`<noscript>`, animations, audio and video, `<meta http-equiv>`, inline `style`,
event handlers, `ping`, and whatever is not listed here.

| | Elements |
|---|---|
| The document | `html`, `head`, `meta`, `title`, `link`, `body` |
| Sections and text | `header`, `footer`, `main`, `nav`, `aside`, `section`, `article`, `div`, `p`, `span`, `h1`, `h2`, `h3`, `h4`, `h5`, `h6`, `hgroup`, `a`, `br`, `hr`, `wbr`, `strong`, `em`, `b`, `i`, `u`, `s`, `small`, `sub`, `sup`, `mark`, `abbr`, `cite`, `q`, `blockquote`, `code`, `pre`, `kbd`, `samp`, `var`, `time`, `del`, `ins`, `bdi`, `bdo`, `address`, `details`, `summary` |
| Lists and tables | `ul`, `ol`, `li`, `dl`, `dt`, `dd`, `table`, `caption`, `colgroup`, `col`, `thead`, `tbody`, `tfoot`, `tr`, `th`, `td` |
| Forms | `form`, `fieldset`, `legend`, `label`, `input`, `button`, `select`, `optgroup`, `option`, `datalist`, `textarea`, `output`, `progress`, `meter` |
| Images | `figure`, `figcaption`, `picture`, `source`, `img` |
| SVG | `svg`, `g`, `defs`, `symbol`, `use`, `desc`, `path`, `circle`, `ellipse`, `rect`, `line`, `polyline`, `polygon`, `text`, `tspan`, `linearGradient`, `radialGradient`, `stop`, `clipPath`, `mask`, `pattern` |

| | Attributes |
|---|---|
| Everywhere | `id`, `class`, `lang`, `dir`, `title`, `role`, `hidden`, `tabindex`, `translate`, `aria-*`, `data-*` |
| The head | `charset`, `name`, `content`, `rel`, `type`, `media` |
| Links and images | `href`, `hreflang`, `target`, `src`, `srcset`, `sizes`, `alt`, `width`, `height`, `loading`, `decoding` |
| Forms | `action`, `method`, `novalidate`, `autocomplete`, `autocapitalize`, `autocorrect`, `spellcheck`, `inputmode`, `enterkeyhint`, `autofocus`, `required`, `readonly`, `disabled`, `checked`, `selected`, `multiple`, `placeholder`, `pattern`, `min`, `max`, `step`, `low`, `high`, `optimum`, `minlength`, `maxlength`, `size`, `rows`, `cols`, `wrap`, `list`, `label`, `value`, `for`, `form`, `formaction`, `formmethod`, `formnovalidate` |
| Text and tables | `open`, `datetime`, `start`, `reversed`, `colspan`, `rowspan`, `headers`, `scope`, `span` |
| SVG | `xmlns`, `xmlns:xlink`, `version`, `viewBox`, `preserveAspectRatio`, `focusable`, `d`, `cx`, `cy`, `r`, `rx`, `ry`, `x`, `y`, `x1`, `y1`, `x2`, `y2`, `dx`, `dy`, `fx`, `fy`, `points`, `pathLength`, `transform`, `fill`, `fill-opacity`, `fill-rule`, `stroke`, `stroke-width`, `stroke-linecap`, `stroke-linejoin`, `stroke-miterlimit`, `stroke-dasharray`, `stroke-dashoffset`, `stroke-opacity`, `opacity`, `color`, `stop-color`, `stop-opacity`, `offset`, `gradientUnits`, `gradientTransform`, `spreadMethod`, `clip-path`, `clip-rule`, `clipPathUnits`, `mask`, `maskUnits`, `maskContentUnits`, `patternUnits`, `patternContentUnits`, `patternTransform`, `text-anchor`, `dominant-baseline`, `font-family`, `font-size`, `font-weight`, `vector-effect` |

`src`, `srcset`, `action`, `formaction` and the `href` of `<link>` take a path
of this origin. In a drawing, `href` outside `<a>` takes something of the page
itself, such as `#shape`; show an uploaded SVG with `<img>`. `fill`, `stroke`,
`clip-path` and `mask` take a color, a keyword or `url(#id)`.

## Custom domains

An organization's `customDomain` setting makes requests on that host wear
its look and preselect it at sign-in. See
[integration.md](integration.md#choosing-the-organization-the-organization-parameter)
for what the reverse proxy must do.
