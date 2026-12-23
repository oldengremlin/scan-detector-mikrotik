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

### Відомо
- На живій RouterOS ще **не перевірено**.
