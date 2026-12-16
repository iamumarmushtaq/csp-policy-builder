# csp-policy-builder

[![CI](https://github.com/iamumarmushtaq/csp-policy-builder/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/csp-policy-builder/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/csp-policy-builder/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/csp-policy-builder) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Build a Content-Security-Policy header from a safe preset, with a note on every directive.**

Pick a preset (`strict`, `spa`, `static-site` or `api`), add the hosts your site really loads from, and it prints a ready-to-paste policy as a raw header, an Nginx `add_header` line, an Apache `Header set` line or a `<meta>` tag. Sources that would quietly undo the policy, like `*`, `'unsafe-inline'` or plain `http://` hosts, are left out with a warning unless you pass `--allow-unsafe`. Settings can come from flags or from a small JSON file you keep next to your server config.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 csp_policy_builder.py --config examples/marketing-site.json --format nginx
```

More ways to use it:

```bash
python3 csp_policy_builder.py --preset spa --allow-img images.example.com  # header line
python3 csp_policy_builder.py --preset strict --nonce --format nginx       # random nonce, Nginx
python3 csp_policy_builder.py --config site.json --format apache           # settings from JSON
python3 csp_policy_builder.py --preset api --report-only --quiet           # just the line
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/csp-policy-builder` and run `csp-policy-builder`.

## Sample output

```console
$ python3 csp_policy_builder.py --config examples/marketing-site.json --format nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' fonts.googleapis.com; img-src 'self' data: images.example.com https://*.cdn.example.net; font-src 'self' fonts.gstatic.com; connect-src 'self' https://api.example.com wss://live.example.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests; report-uri https://example.com/csp-reports; report-to csp" always;
add_header Reporting-Endpoints 'csp="https://example.com/csp-reports"' always;

Preset spa, 13 directives:
  default-src                fallback for every fetch directive that is not listed
  script-src                 where JavaScript may load from
  style-src                  where stylesheets may load from
  img-src                    where images may load from
  font-src                   where web fonts may load from
  connect-src                where fetch, XHR, WebSocket and EventSource may connect
  object-src                 plugins such as <object> and <embed>; 'none' blocks them
  base-uri                   which URLs a <base> tag may set; stops base-tag hijacking
  form-action                where forms may submit to
  frame-ancestors            who may frame this page; replaces X-Frame-Options
  upgrade-insecure-requests  rewrites http:// subresources to https://
  report-uri                 where browsers POST violation reports (older, widely supported)
  report-to                  Reporting API group for violation reports (newer)
```

```console
$ python3 csp_policy_builder.py --config examples/risky-request.json
Content-Security-Policy: default-src 'self'; img-src 'self' data:; script-src 'self' cdn.example.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'; upgrade-insecure-requests

Preset static-site, 8 directives:
  default-src                fallback for every fetch directive that is not listed
  img-src                    where images may load from
  script-src                 where JavaScript may load from
  object-src                 plugins such as <object> and <embed>; 'none' blocks them
  base-uri                   which URLs a <base> tag may set; stops base-tag hijacking
  form-action                where forms may submit to
  frame-ancestors            who may frame this page; replaces X-Frame-Options
  upgrade-insecure-requests  rewrites http:// subresources to https://
[WARN] skipped * in script-src: allows any host on the internet (pass --allow-unsafe to keep it)
[WARN] skipped 'unsafe-inline' in script-src: allows inline <script> and on* handlers, the main thing CSP is meant to stop (pass --allow-unsafe to keep it)
[WARN] skipped http://cdn.example.org in script-src: loads over plain HTTP, so it can be tampered with in transit (pass --allow-unsafe to keep it)
[WARN] skipped https: in img-src: allows any HTTPS host on the internet (pass --allow-unsafe to keep it)
```

## Presets and safety rules

- `strict`: `default-src 'none'`, nonce plus `'strict-dynamic'` for scripts, no plugins, no framing
- `spa`: same-origin everything, `data:` images, `frame-ancestors 'none'`, `object-src 'none'`
- `static-site`: same-origin with a short policy, framing allowed only by the site itself
- `api`: `default-src 'none'` plus `sandbox`, for JSON endpoints that never render HTML
- Skipped with a warning unless `--allow-unsafe`: `*`, `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'`, bare `http:` / `https:`, `data:` or `blob:` in `script-src`, and `http://` or `ws://` hosts
- Hosts are syntax-checked, so a stray `;` or quote cannot inject an extra directive
- `<meta>` output drops `frame-ancestors`, `report-uri`, `report-to` and `sandbox`, which browsers ignore there, and says so

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Policy built with no warnings |
| `1` | Policy built, but a source was skipped or kept with `--allow-unsafe` |
| `2` | Bad source, nonce, report URL or config file |

## Scope

Only prints text. It reads nothing but the optional config file and sends nothing over the network. Test a new policy with `--report-only` before enforcing it.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## How this was made

The initial scaffold was written with AI assistance. I reviewed the code, ran the tests and checked the sample output above by hand before publishing.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
