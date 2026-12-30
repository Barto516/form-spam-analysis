# Spam w formularzu kontaktowym

Analiza 10 000 zgłoszeń ze stycznia 2025: ile z nich to spam, kto go wysyła i co warto zablokować.

## Wynik w skrócie

- **18% zgłoszeń to spam.** To 1800 wiadomości, średnio 58 dziennie. Przez cały miesiąc jest go mniej więcej tyle samo.
- **Wysyłają go trzy boty, a nie setki osób.** Jeden reklamuje, drugi sprzedaje pozycjonowanie stron, trzeci wyłudza hasła. Używają razem 8 adresów IP i 9 domen.
- **Wystarczy zablokować te 8 adresów IP.** W styczniu zatrzymałoby to cały spam i nie odcięło żadnego klienta.
- **Jeden klient tylko wygląda jak bot.** Wysłał 200 wiadomości, każdą w kilka sekund. Nie należy go blokować, trzeba mu odpisać.

## Uruchomienie

Potrzebny jest Python (sprawdzone na 3.14) i plik `submissions.csv` w folderze projektu.

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python analyze.py
```

Skrypt wypisuje raport w terminalu, a wykresy i listy do blokowania zapisuje w folderze `results`. Testy uruchamia `python -m unittest`.

Pliku z danymi nie ma w repozytorium, bo zawiera adresy IP i e-maile. Dane klientów widać tylko w raporcie w terminalu, nie ma ich na wykresach ani w tym opisie.

| Plik | Za co odpowiada |
|---|---|
| `spam.py` | wczytanie danych, definicja spamu, szukanie źródeł do zablokowania |
| `charts.py` | wykresy |
| `analyze.py` | raport w terminalu i zapis wyników |

## Co jest w danych

| Sprawdzenie | Wynik | Wniosek |
|---|---|---|
| Braki | puste jest tylko `honeypot_field`, w 8600 wierszach | tak ma być, bo człowiek nie widzi tego pola |
| Powtórzone wiersze | 0 | każdy wiersz to osobne zgłoszenie |
| Czas wypełniania | 1-8 s albo 30-600 s, nic pomiędzy | są dwie wyraźnie różne grupy |
| Tematy | 33 różne, w tym 10 po angielsku | te 10 tematów to cały spam |
| Kraj | 60 z 69 adresów IP ma po 5 różnych krajów | kolumna jest niewiarygodna i nie służy do oceny |

## Jak rozpoznać spam

Bota zdradza zachowanie. Skrypt sprawdza trzy sygnały:

| Sygnał | Dlaczego wskazuje na bota |
|---|---|
| Wypełniona pułapka `honeypot_field` | Pole jest ukryte. Człowiek go nie widzi, a bot wypełnia wszystko, co znajdzie w kodzie strony. |
| Formularz wysłany w mniej niż 10 sekund | Zwykły klient potrzebuje co najmniej 30 sekund. Między 8. a 30. sekundą nie ma żadnego zgłoszenia, więc granica nie jest zgadywana. |
| Skrypt lub stara przeglądarka | `python-requests` i `SEObot` to programy, a Internet Explorer 9 jest z 2011 roku. |

**Spam to zgłoszenie z co najmniej dwoma sygnałami.** Jeden sygnał może mieć niewinne wyjaśnienie, na przykład przeglądarka sama uzupełniła ukryte pole. Takie zgłoszenie dostaje etykietę „do sprawdzenia” i ocenia je człowiek.

Pojedyncze sygnały nie wystarczą:

| Reguła | Złapany spam | Niesłusznie złapane |
|---|---|---|
| tylko pułapka | 1400 z 1800 | 0 |
| tylko czas | 1800 z 1800 | 200 |
| tylko przeglądarka | 1800 z 1800 | 0 |
| **co najmniej dwa sygnały** | **1800 z 1800** | **0** |

Sama pułapka przepuszcza najgroźniejszego bota. Sam czas karze niecierpliwego klienta. Sama przeglądarka w styczniu by wystarczyła, ale bot może zmienić jej nazwę jedną linijką kodu.

### Czy ta definicja jest dobra?

Adres IP, domena, temat i długość wiadomości nie biorą udziału w ocenie. Mimo to potwierdzają wynik:

- spam pochodzi z 8 adresów IP i 9 domen, z których nie przyszło nic innego,
- wszystkie jego tematy są po angielsku, a wszystkie pozostałe po polsku,
- żadna wiadomość spamowa nie ma więcej niż 120 znaków, a zwykła ma średnio 426.

## Wykresy

### Spam w czasie

![Liczba zgłoszeń każdego dnia](results/1_dni.png)

Codziennie przychodzi od 48 do 77 wiadomości spamowych. W kolejnych tygodniach to od 17,4% do 18,8% zgłoszeń. Nie jest to więc jednorazowy atak, tylko stały ruch, który sam nie zniknie.

### Godziny

![Godziny wysyłania zgłoszeń](results/2_godziny.png)

Każdy bot ma swoje godziny: reklamy przychodzą od północy do 6:00, phishing od 3:00 do 9:00, a SEO od 8:00 do 18:00. Ludzie piszą przez cały dzień, a w nocy prawie wcale. Dlatego między północą a 6:00 spam to aż 71% zgłoszeń.

### Czas wypełniania i długość wiadomości

![Czas wypełniania i długość wiadomości](results/3_czas_i_dlugosc.png)

Boty są w lewym dolnym rogu: szybkie i krótkie. Zwykli klienci są po prawej. Klient do sprawdzenia jest szybki jak bot, ale jego wiadomości mają średnio 237 znaków, a spam tylko 66.

### Adresy IP

![Liczba zgłoszeń z adresu IP](results/4_adresy_ip.png)

Cały spam pochodzi z 8 adresów. Sama liczba zgłoszeń to jednak za mało, żeby blokować: klient do sprawdzenia napisał więcej razy niż trzy z tych adresów. Reguła „ponad 150 zgłoszeń z jednego adresu” odcięłaby jego i pięć zwykłych adresów.

## Kto wysyła spam

| | Reklamy | SEO | Phishing |
|---|---|---|---|
| Zgłoszenia | 800 | 600 | 400 |
| Tematy | zegarki, szybki zarobek, promocje | wyższa pozycja w Google | „konto zawieszone”, „zweryfikuj konto” |
| Adresy IP | 185.220.101.5, .6, .7 | 45.33.32.156, .157, 198.199.88.1 | 91.108.4.1, .2 |
| Domeny | mailinator.com, guerrillamail.com, throwam.com | rankfast.biz, spammy.biz, linkfarm.net | paypa1-secure.com, amaz0n-verify.com, bank-secure-login.net |
| Program | skrypt w Pythonie | SEObot | podaje się za Internet Explorer 9 |
| Pułapka | wypełnia | wypełnia | omija |

- **Reklamy:** jeden prosty skrypt, który działa nocą i używa jednorazowych skrzynek pocztowych.
- **SEO:** najpewniej firma, która sprzedaje pozycjonowanie. Nie ukrywa się: przedstawia się jako bot i podaje własną stronę `rankfast.biz` jako źródło wejścia.
- **Phishing:** najgroźniejszy. Domeny udają PayPal (`paypa1`, z cyfrą 1) i Amazon (`amaz0n`, z cyfrą 0), a celem są hasła pracowników, którzy czytają zgłoszenia.

Według publicznych rejestrów adresy reklam to węzły sieci Tor, która ukrywa nadawcę. Adresy SEO to serwery w chmurze (Linode i DigitalOcean), a adresy phishingu należą do sieci Telegrama. Kraj zapisany w danych nie mówi więc, gdzie naprawdę jest nadawca.

## Klient, który wygląda jak bot

Jedna osoba wysłała w styczniu 200 wiadomości, każdą w 1-8 sekund. Tematy to między innymi „Nadal brak odpowiedzi” i „Zgłoszę was do UOKiK”.

To człowiek, a nie bot:

- pisze ze zwykłej skrzynki, zawsze z tego samego adresu IP,
- ma aktualną przeglądarkę i nie wpada w pułapkę,
- pisze tylko między 7:00 a 23:00,
- jego wiadomości są dłuższe niż spam i dotyczą jednej niezałatwionej sprawy.

Krótki czas ma proste wyjaśnienie: najpewniej wkleja gotowy tekst. To problem obsługi klienta, a nie spam, dlatego dostaje etykietę „do sprawdzenia” i nie ma go na liście do blokowania.

## Co zrobić

1. **Zablokować** adresy z [blocked_ips.txt](results/blocked_ips.txt) i domeny z [blocked_domains.txt](results/blocked_domains.txt). Są tam tylko źródła, z których nie przyszło żadne inne zgłoszenie. Lista zrobiona po pierwszym tygodniu stycznia zatrzymałaby cały późniejszy spam.
2. **Odrzucać w formularzu** zgłoszenia z co najmniej dwoma sygnałami, bo adres IP i domenę łatwo zmienić.
3. **Nie kasować** zgłoszeń z jednym sygnałem, tylko przekazać je człowiekowi.
4. **Ostrzec pracowników** przed wiadomościami o zawieszonym koncie.
5. **Odpisać klientowi**, który czeka na odpowiedź.
6. **Powtarzać analizę co miesiąc**, bo listy się starzeją.

Nie warto blokować całych krajów, bo ta kolumna jest niewiarygodna, ani całych sieci, bo obok botów są w nich zwykłe usługi.

## Ograniczenia

- W danych nie ma informacji, co naprawdę było spamem. Skuteczność reguł jest więc liczona względem przyjętej definicji.
- Jest tylko temat i długość wiadomości, bez treści.
- Zwykłych nadawców jest tylko 30, a każdy napisał średnio 267 razy. To dużo, ale nic innego nie wskazuje na boty. Warto zapytać, czy dane nie zostały zmienione przed przekazaniem.
- Skrypt przyjmuje dane z jednego miesiąca.
