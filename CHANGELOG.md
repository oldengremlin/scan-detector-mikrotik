# Changelog

Формат базується на [Keep a Changelog](https://keepachangelog.com/uk/1.1.0/).

## [Unreleased]

### Додано
- `bin/gen-scandet` — генератор `.rsc` для RouterOS: драбина `level15 → level0
  → scan`, stealth-входи, списки trusted/ignore/block, винятки для
  опублікованих портів і запізнілих UDP-відповідей; IPv4 та IPv6 окремо.
- Готові `dist/scandet-*.rsc` з типовим конфігом і скрипти видалення.
- Тести (`make test`): симулятор виконує згенерований `.rsc` і звіряє
  драбину з еталонним каскадом scan-detector.
- `docs/ANALYSIS.md` — розбір попередніх поколінь правил для RouterOS.

- `TESTS.md` — результати перевірки на CHR 7.16.2.

- `trusted_lists` і `deny_lists`: детектор читає наявні на роутері address-list
  напряму. `deny_lists` не пускає лише нові з'єднання ззовні, на відміну від
  `block`, який у raw рве і відповіді на власні з'єднання LAN.

### Відомо
- RouterOS 6, залізні моделі та IPv6-трафік ще **не перевірені**.
