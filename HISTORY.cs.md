# Historie změn

## 2027.01.002

### Novinky

- Kontroly: partition bez dostupného uzlu, úlohy čekající kvůli poruše nebo dlouho v CG, záložní řadič, místo a zápis
  ve StateSaveLocation, hodiny proti řadiči, mounty uvedené v `overwatch.mounts`, certifikát serveru Sentinelu.
- `--test-send`, `--explain`, `--doctor --json`.

### Bezpečnost

- Příkazy dostávají čisté prostředí; adresář příkazů zapisovatelný jiným než rootem se ohlásí.
- README ukazuje, jak omezit, kam se služba smí připojit.

### Vylepšení

- Nález o uzlech říká, od kdy trvá, cituje jedno znění důvodu a zavře se až po dvou kontrolách bez něj
  (`scheduler.resolve_checks`).
- `--doctor` uvádí opravný příkaz a poslední přijaté hlášení; v terminálu barvy a počty.
- `--dry-run` vypíše nejdřív tabulku nálezů; `--check-config` spuštěný rootem ověří, co přečte uživatel služby.
- Varování a chyby mají v journalu závažnost. První cyklus po restartu je náhodně posunutý a po obnovení spojení se
  plánovač zkontroluje hned.

### Opravy

- Chybná hodnota v sekci `overwatch` už nevypadá jako nedostupný plánovač.
- `ai_root: false` zavře otevřený nález.
- Upovídaný log řadiče už neuzavře chyby úloh dřív než po šesti hodinách.
- Příkazy se spouštějí bez `preexec_fn` a příkaz, který se zasekne natrvalo, už nezastaví reportér.

## 2027.01.001

### Bezpečnost

- Config se instaluje jako root:sentinel-overwatch s právy 0640 a upgrade práva srovná: číst ho může jen správce
  a služba.

### Vylepšení

- Config, který služba nemůže přečíst, ohlásí jednou větou a služba skončí místo restartování dokola.
- Instalace vypíše, že config musí být čitelný uživateli služby, a jak to ověřit.

### Opravy

- `overwatch.scheduler: true` už neshodí start; `overwatch.scheduler: false` kontroly plánovače vypne.
- Hodnota špatného typu v sekci `overwatch` už neshodí start ani `--check-config`.

## 2026.12.022

### Dokumentace

- README popisuje zbývající volby plánovače.

## 2026.12.021

### Vylepšení

- `--check-config --json` vypíše výsledek jako JSON na posledním řádku.
- `-v` zapisuje do logu každý příkaz s návratovým kódem a dobou běhu; `--fast` zkracuje i interval kontroly plánovače.
- `scheduler.log_stale_days` určuje, po jaké době bez zápisu se log řadiče bere jako mrtvý (výchozí 3 dny).
- `--dry-run` řekne, kolik uzlů má soupis a kolik z nich je mimo provoz.

### Změny

- Uzly ve stavu `blocked`, `perfctrs` nebo `future` nejsou porucha; nález o nich se uzavře.
- „1 node in state …“ místo „1 nodes“.

### Opravy

- Uzel uvedený ve více partitions dostane nejhorší ze svých stavů, ne první nezdravý.
- Ze jmen uzlů a důvodů vyřazení z `sinfo` se odstraňují řídicí a neviditelné znaky, délka je nejvýš 200 znaků.

## 2026.12.020

### Vylepšení

- `--doctor` zkontroluje instalaci: konfiguraci, server, hodiny, skupiny, root pomocníka, log řadiče a příkazy. Token se
  neposílá ani nevypisuje.
- `--check-config` hlásí i chybějící adresu, token pořád nastavený na `CHANGE_ME`, prosté http, nastavený log, který
  neexistuje, chybějící `sinfo` a neznámé klíče sekce `overwatch` (ty služba vypíše i při startu).
- `slurmctld`, `slurmdbd` a `munge`, které jsou povolené, ale neběží, jsou kritické nálezy.
- `scheduler.critical_percent` a `scheduler.critical_after_hours` zvýší nález o uzlech na kritický (ve výchozím stavu vypnuté).
- Soupis uzlů, který nejde odeslat, odejde znovu s dalším hlášením; po třech neúspěších je z toho nález.

### Změny

- Služba nenastartuje (kód 78), dokud je token `CHANGE_ME` nebo prázdný a žádný vlastní token nebyl vydán.
- Soupis uzlů putuje uvnitř běžného hlášení, takže je podepsaný a jde nastavenými cestami. Server, který ho tam
  nepřijímá, ho dostane na starou adresu, která potřebuje token v hlavičce; při `sign_requests: only` se takovému serveru
  neposílá vůbec.
- Chyba úlohy platí 6 hodin; nález už neuvádí počet výskytů.
- Nález o uzlech jmenuje prvních pět z nich.
- Nezměněný soupis uzlů se posílá jednou za hodinu, ne každých 5 minut.
- Config, který není platný YAML, ukončí službu s kódem 78 bez restartu; hlásí se řádkem a sloupcem, nikdy svým obsahem.
- Na config, který nevlastní root nebo do něj smí zapisovat skupina, se upozorní.

### Opravy

- **Bezpečnost:** příkazy plánovače a hardwaru už nedostávají právo služby číst libovolný soubor.
- `--dry-run` (i `--once`) pracuje s kopií stavu, takže běžící služba nepřijde o žádné záznamy journalu.

## 2026.12.019

### Změny

- `scheduler.enabled: false` vypne jen kontroly plánovače; InfiniBand a sssd se kontrolují dál.
- `sinfo` se ptá na všechny oddíly, i skryté a ty, které účet služby nesmí používat, takže soupis uzlů může narůst.

### Vylepšení

- `--check-config` vypíše hodnoty sekce `overwatch`, které nemohou fungovat, a vrátí chybový kód.
- `scheduler.log: false` vypne čtení logu řadiče.

### Opravy

- Plánovač nebo port InfiniBandu, který zmizí, se ohlásí, i když předtím žádný nález otevřený nebyl. Prázdný seznam uzlů
  už nezavírá nálezy.
- Nález o více uzlech má závažnost podle nejhoršího z nich a důvody, které se liší jen čísly, jsou jeden nález se všemi
  uzly.
- Neodpovídající uzly se v logu řadiče najdou tak, jak je opravdu zapisuje; log, do kterého tři dny nikdo nepsal, se ohlásí.
- Jeden text místo seznamu v nastavení je jedna položka, chybný `interval` už nezastaví kontroly plánovače a nezastaví je
  ani hodiny posunuté zpět.

## 2026.12.018

### Opravy

- Chybějící nebo nečitelný log úloh či porty InfiniBandu už nezavírají otevřené nálezy jako vyřešené; po dvou
  neúspěšných cyklech varování řekne, která kontrola nefunguje. Totéž varování dostane i selhávající kontrola sssd.
- Nová volba `hardware.infiniband: false` kontrolu InfiniBandu vypne a zavře její nálezy.

## 2026.12.017

- **Plánovač, který neodpovídá, už nevypadá jako zdravý.** Když `sinfo` selže nebo vyprší, otevřené nálezy plánovače
  zůstanou otevřené a po dvou neúspěšných cyklech po sobě kritický nález hlásí, že plánovač úloh je nedostupný; dřív se
  všechny zavřely jako vyřešené. Totéž, když `sinfo` zmizí ze stroje s otevřenými nálezy plánovače. Odinstalovaný
  plánovač (bez `slurm.conf` a bez jednotek `slurmctld` a `slurmd`) nebo vypnutý (`scheduler.enabled: false`) svoje
  nálezy zavře. Nic nezavře ani nezdařená kontrola InfiniBandu nebo sssd.
- Stroj bez jednotky sssd už nehlásí kritické „sssd is not active“.

## 2026.12.016

- **Bezpečnost:** jméno z PTR se jako VPN počítá jen podle nastaveného vzoru (výchozí bylo `vpn-*`, a tak si svou
  adresu může pojmenovat kdokoli). Přihlášení roota poznaná jen podle výchozího vzoru jsou teď kritická: nastavte
  `overwatch.root_vpn.ptr_patterns` s vaší doménou nebo `networks`. Konfigurace, která `["vpn-*"]` sama uvádí, ho má dál
  — doplňte do něj doménu.
- **Bezpečnost:** soupis uzlů se posílá stejným spojením jako hlášení (připnutý certifikát, zdrojová adresa) a nenásleduje
  přesměrování.

## 2026.12.015

- Návnadový soubor funguje i bez roota: jde přes návnadový kanál agenta (sentinel-agent 2026.12.092).

## 2026.12.014

- **Chyby úloh se čtou z konce `slurmctld.log`**; u dlouhého logu se kontrola dřív dívala na jeho začátek.

## 2026.12.013

- **Hlásič už neběží pod rootem.** Běží pod vlastním uživatelem `sentinel-overwatch` s jedním oprávněním
  (`CAP_DAC_READ_SEARCH`). To, co si sám přečíst nedokáže (`/proc` cizího procesu, vlastník portu — pro kontrolu
  AI pod rootem), se zeptá vlastního pomocníka sentinel-agenta přes sdílenou skupinu důvěry; bez možnosti se jako
  dřív vrátí na roota. Ověřeno od začátku do konce na testovacím stroji: kontrola AI pod rootem zjistí stejného
  přihlášeného uživatele a zdroj SSH jako dřív pod rootem.
- **Zachována značka plánované údržby** uzlů SLURM (koncové `$`) místo jejího odstranění: plánovaný výpadek se
  teď hlásí s nižší závažností, ne jako kritické selhání.

## 2026.12.012

- **Limity jednotky:** služba běží s nízkou prioritou a je omezená (`Nice=5`, `CPUWeight=50`, `IOWeight=50`, `CPUQuota=50%`, `MemoryHigh=200M`, `MemoryMax=400M`, `TasksMax=64`), takže nemůže rušit práci na přihlašovacím nebo správcovském uzlu. Absolutní velikosti, protože RHEL 8 (systemd 239) procenta ignoruje. Hodnoty hlídá test.

## 2026.12.011

- **Reporter** zapíše varování, když token jde přes nešifrované `http://` nebo je vypnuté ověření TLS.
- Odstraněn mrtvý kód serverového režimu (`report.py`, staré průchody a smyčka, načítání configu, kontrola relací, `--pas`); neznámý režim (`rezim`) je nyní chyba (exit 2).

## 2026.12.010

- Serverový režim (sběrač logů) odstraněn, přesunut do soukromého repozitáře detektorů. Přidán kontraktní test proti kódu sentinel-agent a obecný README.

## 2026.12.009 — Angličtina

- Kód, komentáře, testy a README anglicky.

## 2026.12.008

- Kompatibilní se sentinel-agent 2026.12.045 (přejmenovaná metoda popisu adres).

## 2026.12.007

- Závažnost přihlášení roota se vyhodnocuje při každém potvrzení, ne jen při změně zprávy.

## 2026.12.006

- Zprávy nálezů anglicky; do UI je překládá Sentinel. Plánovaná údržba se nikdy nehlásí jako vada.

## 2026.12.005

- Plánovaná údržba není vada. Závažnost přihlášení roota podle původu: z VPN varování, jinak kritické.

## 2026.12.004

- Vzory `ignore_nodes` pro uzly záměrně mimo plánovač; ignorované uzly se hlásí jako zdravé s příznakem.

## 2026.12.003

- Licence PolyForm Noncommercial 1.0.0.
- Lokální režim: hlásič běží nad kódem sentinel-agent — jen čte (bez reakcí), kontroly plánovače, AI agent pod rootem je kritický. Config ve formátu agenta plus sekce `overwatch`; zpřísněný systemd unit.

## 2026.12.002

- Automatická registrace (vydaný token), cesty k příkazům z configu, unit se StateDirectory.

## 2026.12.001

- První verze.
