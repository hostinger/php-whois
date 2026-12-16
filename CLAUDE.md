# php-whois

PHP library for raw and parsed WHOIS lookups of domains and ASN routes. A fork of `io-developer/php-whois`, kept under the same `Iodev\Whois` namespace. PHP 8.3+, no framework. This repository is public.

## Commands

```bash
docker compose run --rm php composer install
docker compose run --rm php composer test                                    # all tests
docker compose run --rm php composer test -- --filter=TldParsingTest         # one class
docker compose run --rm php composer test -- --filter='TldParsingTest.*\.pl' # one TLD's parsing cases
docker compose run --rm php php bin/php-whois info example.com               # live lookup
```

Tests use saved WHOIS responses and need no network. No CI runs on pull requests, so run the full suite before you push.

## Architecture

| Path | Role |
|---|---|
| `src/Iodev/Whois/Factory.php` | Entry point, wires everything together |
| `src/Iodev/Whois/Whois.php` | Public API: `lookupDomain()`, `loadDomainInfo()`, `isDomainAvailable()`, `loadAsnInfo()` |
| `src/Iodev/Whois/Modules/Tld/` | Domain lookups: picks the servers, parses into `TldInfo` |
| `src/Iodev/Whois/Modules/Tld/Parsers/` | `CommonParser`, `BlockParser`, `IndentParser`, and `AutoParser`, which runs its parsers and keeps the most complete result |
| `src/Iodev/Whois/Configs/module.tld.servers.json` | WHOIS server per zone |
| `src/Iodev/Whois/Configs/module.tld.parser.*.json` | Field-name patterns per parser |
| `src/Iodev/Whois/Loaders/` | Transports: socket, cURL, Memcached cache |
| `src/Iodev/Whois/Helpers/` | Grouping, date and text helpers shared by the parsers |

## Adding or fixing a TLD

1. Save the real response as `tests/Iodev/Whois/Modules/Tld/parsing_data/.<tld>/<domain>.txt`, with personal data replaced, and the expected result as `<domain>.json` next to it. Add `free.txt` for an unregistered domain.
2. Add the case to `getTestData()` in `TldParsingTest.php`.
3. Set the server in `module.tld.servers.json`.
4. Prefer a pattern in the parser's JSON config over new PHP code.
5. Run the whole suite: the patterns are shared, so a fix for one TLD can break another.

## Rules

- Never commit personal data, credentials or internal hostnames.
- Don't change the namespace or public method signatures: other projects depend on them.
- `composer.lock` is ignored on purpose: this is a library.
