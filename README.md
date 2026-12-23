# scan-detector-mikrotik

Детектор сканування портів із прогресивним graylisting для MikroTik RouterOS
(IPv4/IPv6). Ідеї — з [scan-detector](https://github.com/oldengremlin/scan-detector)
(nftables), який сам виріс із правил для RouterOS. Коло замкнулося 😉

> **Стан: рання версія.** Перевірено на CHR 7.16.2 ([TESTS.md](TESTS.md)), на
> залізних моделях і RouterOS 6 — ще ні. Перший запуск — у Safe Mode.

Це **не файрвол**. Детектор нічого не дозволяє: рахує нові з'єднання, блокує
тих, хто пройшов усю драбину, а решту віддає вашим правилам.

## Як це працює

```mermaid
flowchart TD
    P[Пакет із WAN] --> B{scandet-block?}
    B -- так --> D0[[DROP у raw]]
    B -- ні --> S{стан new або invalid?}
    S -- ні --> F((ваш файрвол))
    S -- так --> T{trusted / ignore?}
    T -- так --> F
    T -- ні --> Y{deny_lists?}
    Y -- так --> D3[[DROP]]
    Y -- ні --> C{уже в scan?}
    C -- так --> D1[[DROP, оновити таймаут]]
    C -- ні --> X{виняток: порт сервісу,<br/>запізнілий UDP?}
    X -- так --> F
    X -- ні --> E{TCP SYN, UDP new<br/>або stealth-прапорці?}
    E -- ні --> F
    E -- так --> L[Драбина: один крок<br/>level15 · 1m → … → level0 · 3h]
    L --> F
    L -- крок із level0 --> D2[[DROP, scan на 31 день]]
```

Наступний рівень досягається, лише якщо нове з'єднання прийшло до спливання
таймауту поточного. З'єднання раз на хвилину й рідше драбиною не просувають,
а 17 поспіль — блок. Уже встановлені з'єднання заблокованого джерела не рвуться
(крім `scandet-block`).

Чому саме так і що було не так раніше — [docs/ANALYSIS.md](docs/ANALYSIS.md).

## Встановлення

Потрібні RouterOS 6.36+ (interface lists, raw) та interface list з назвою з
конфігу, типово `WAN`. Для генерації — Perl, без сторонніх модулів.

1. Скопіювати конфіг і вписати свій interface list та **адреси, з яких ви
   керуєте роутером** (`trusted`):

   ```sh
   cp conf/scandet.conf conf/myrouter.local.conf
   ```

2. Згенерувати й переглянути:

   ```sh
   bin/gen-scandet --config conf/myrouter.local.conf > myrouter.local.rsc
   ```

3. Скопіювати на роутер, зробити резервну копію, увімкнути Safe Mode
   (`Ctrl+X`) і застосувати:

   ```
   /import file-name=myrouter.local.rsc
   ```

Для IPv6 — те саме з `--family 6`. Повторний імпорт замінює правила, але
зберігає прогрес драбини.

Старий детектор може працювати паралельно, та поки він увімкнений, блокувати
будуть обидва.

**Опубліковані сервіси.** Браузер легко відкриває десяток з'єднань поспіль,
тож порти публічних сервісів варто внести в `exempt`.

**VPN-сервер на роутері.** Його порти теж варто внести в `exempt`: клієнт із
поганим каналом перепідключається десятки разів.

**Наявні списки.** `trusted_lists NOC` і `deny_lists blacklist` змушують
детектор читати ваші address-list напряму, без копій. Різниця між `block` і
`deny_lists`: `block` рве все в обидва боки, `deny_lists` не пускає лише нові
з'єднання ззовні. Великі мережі хостингів — тільки в `deny_lists`, інакше LAN
втратить доступ до всього, що там розміщено.

**Hotspot, PPP тощо.** Гачок стає перед першим *статичним* правилом ланцюга.
Якщо згодом додаєте правила на самий початок, повторіть імпорт.

## Керування на роутері

```
# хто заблокований
/ip firewall address-list print where list=scandet-scan
# розблокувати (з усіх рівнів одразу)
/ip firewall address-list remove [find where list~"^scandet-(level|scan)" address=203.0.113.5]
# довіряти / заблокувати назавжди
/ip firewall address-list add list=scandet-trusted address=192.0.2.10
/ip firewall address-list add list=scandet-block address=198.51.100.0/24
# лічильники
/ip firewall filter print stats where comment~"^scandet:"
```

Записи, додані вручну, переустановлення не зачіпає. Видалити все —
`dist/scandet-uninstall-ipv4.rsc` (та `-ipv6`).

## Обмеження

- Після перезавантаження роутера `level*` і `scan` порожні: RouterOS тримає
  динамічні записи в пам'яті.
- Адресу джерела SYN можна підробити й загнати в блок чужу. Вмикайте
  `/ip settings set rp-filter=strict` (або `loose` за асиметричної маршрутизації).
- Рівномірний скан рідше ніж раз на хвилину та UDP-скан із портів `late_udp`
  драбина не бачить.

## Плани

- [x] Перевірка на CHR.
- [ ] Перевірка на залізному роутері та RouterOS 6.
- [ ] Аналог `srvProtector`: `dst-limit` (темп) + `connection-limit`
      (одночасні з'єднання) → короткий `srv-block`.
- [ ] Збереження `scan` між перезавантаженнями без зайвого зносу flash.

## Розробка

```sh
make        # перегенерувати dist/
make test   # тести
```
