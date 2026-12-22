SendToNAS - C++17 / Win32, bez zewnętrznych bibliotek.
Kompilacja w terminalu Visual Studio:
cmake -S . -B build -A x64
cmake --build build --config Release
EXE: build\Release\SendToNAS.exe
Konfiguracja: SendToNAS.ini obok EXE (UTF-16, hasło DPAPI).
Stara konfiguracja JSON nie jest automatycznie importowana.
Parser JSON jest częścią projektu; JSON nadal służy do komunikacji z DSM.
Nie testowano kompilacji Windows ani połączenia z NAS.

Nowe ustawienia: Zawsze na wierzchu / Always on top oraz Polski / English. Zmiany natychmiastowe, zapis w INI (topmost, language).

Motywy: ASUS ROG, Black, Burnt Orange, Dark Mint Gradient, Dark Mint, Dark, Light, Retro Wave. Wybor na dole okna, zapis w INI. Stare Ciemny -> Dark Mint Gradient, Jasny -> Light.

Refined: themed thin borders, focus, checkbox state images, combo face and button hover. Native scrollbar and popup rendering depend on Windows. No Windows build test.

NAS Settings: connection fields moved to a separate window. Close saves settings; OTP is not persisted. Old window geometry resets once.

Tray: settings stored in existing INI. Autostart is opt-in (HKCU Run). Exit via tray menu. Second instance restores existing window; arguments are not forwarded. Windows may suppress notifications.

API cache: last successful link and torrent methods are stored separately in [API] in the existing INI, scoped to the NAS address. API discovery still runs at login.

LogDetails: journal shows sent URLs and torrent names; query values, URL credentials and fragments are masked. API suffix optional (Settings/log_api). Windows build not tested.

Download Manager: right-click or Actions menu; horizontal scrolling for all columns. Refresh 5/15/30/60 seconds. DSM and share free space are best effort; API permissions may prevent access. Windows build not tested.

SizeOpt2: removed unreachable history window (history storage retained), replaced wide string streams with direct parsing, lossless icon recompression. MSVC Release size must be measured on Windows.

SizeOpt3: native Win32 file I/O instead of C++ streams; JSON serialization into one buffer. No changes to API or UI. MSVC build not tested.

SizeOpt6 SnapUnits:
- Ustawienia: Przyciągaj okno do krawędzi (domyślnie włączone).
- Przyciąganie głównego okna do czterech krawędzi obszaru roboczego
  bieżącego monitora, próg 12 DIP (zależny od DPI Windows).
  Przytrzymaj Shift podczas przeciągania, aby chwilowo je wyłączyć.
  Rozmiar okna nie jest zmieniany.
- Ustawienia: Pojemność NAS – Automatycznie (IEC), Automatycznie (SI),
  GB, GiB, TB, TiB; domyślnie GB, 1 miejsce po przecinku.
  Precyzja 0/1/2 miejsc. Zmiana nagłówka NAS natychmiastowa,
  bez ponownego odpytywania NAS. Jednostki zadań i prędkości bez zmian.
  Kolory wolnego miejsca nadal zależą od proporcji rzeczywistych bajtów.
- Nowe klucze [Settings] w SendToNAS.ini:
    snap_edges=1
    nas_capacity_unit=GB
    nas_capacity_digits=1
  Jednostki: auto_iec, auto_si, GB, GiB, TB, TiB.
- Bez nowych bibliotek i bez zmian flag kompilacji SizeOpt6.
- Przetestowano przenośne funkcje konwersji i obliczenia przesunięcia.
  Nie przeprowadzono kompilacji MSVC ani testów GUI Windows lub NAS.

Fix1 (monitor / zamykanie / JSON):
- Monitor Download Station: po bledzie logowania odswiezanie w tle jest wstrzymane
  (komunikat w naglowku); wznawia je menu "Odswiez", zamkniecie Ustawien NAS
  albo udane wyslanie. Nie odpytuje tez, gdy okno Ustawien NAS jest otwarte
  ani gdy w polu jest kod 2FA (kod jest czyszczony po wyslaniu).
- Lista zadan zachowuje zaznaczenie i pozycje przewijania przy odswiezaniu.
- Zamykanie: jesli watek sieciowy nie skonczy w 2,5 s, program zapisuje
  ustawienia i konczy proces (wczesniej do ~30 s przy ukrytym oknie).
- json_local.hpp: value() zwraca wartosc domyslna, gdy pole ma wartosc null.
- Kompilacja sprawdzona tylko MinGW (bez bledow); MSVC i test z NAS - do zrobienia.

Fix2 (interfejs): poziomy pasek przewijania (lista Download Station) i naroznik
miedzy paskami malowane w kolorach motywu, jak pasek pionowy. Podczas
przeciagania suwaka Windows moze chwilowo pokazac styl systemowy.

Fix3:
- Paski przewijania (lista zadan, dziennik, pola wieloliniowe, listy plikow/linkow)
  uzywaja motywu systemowego: DarkMode_Explorer dla ciemnych motywow, Explorer
  dla Light (Windows 10 1903+; na starszych dziala poprzednie malowanie wlasne).
  Dzieki temu wyglad jest staly takze podczas przeciagania suwaka.
- Ustawienia NAS: przycisk "Wyszukaj NAS...". Najpierw zapytanie mDNS
  (_diskstation._tcp) na kazdym interfejsie IPv4; jesli nic nie znajdzie,
  skan portow 5000/5001 w lokalnych podsieciach (do /24). Kazdy kandydat jest
  weryfikowany zapytaniem SYNO.API.Info. Jeden wynik wpisuje adres od razu,
  kilka - menu wyboru. Wymaga ws2_32 i iphlpapi (dodane do CMake).
- Nie testowano na Windowsie ani z prawdziwym NAS-em (parser mDNS testowany
  na syntetycznym pakiecie).

Fix3 CompactTabs (wariant 2):
- Baza: dostarczony przez użytkownika SendToNAS_Fix3.zip.
- Trzy zakładki w głównym oknie: Wysyłanie, Download Station, Dziennik.
  Minimalny obszar klienta to 540 x 490 jednostek przy 100% (poprzednio
  594 x 961); ramka i pasek tytułu mają osobne wymiary systemowe.
- Wspólna kolejka: linki [URL] i pliki [.torrent] w jednej liście,
  z zachowaniem checkboxów, kopiowania, usuwania, tooltipów i wysyłania.
  Wewnętrzne oddzielne wektory linków/plików i format persystencji
  kolejki pozostają bez zmian. Najpierw pokazywane są linki, potem pliki.
- Nagłówek NAS, wysyłanie/anulowanie, postęp i ustawienia dostępne zawsze.
  Download Station zachowuje wszystkie kolumny, menu kontekstowe,
  filtrowanie, sortowanie i interwał; dodano bezpośredni przycisk Odśwież.
- Zakładki nie resetują kolejki, zaznaczeń, dziennika ani monitorowania.
  Odświeżanie ukrytych kontrolek nie ujawnia ich na innej zakładce.
- Ustawienie [Settings] active_page=0 (Wysyłanie), 1 (Download Station),
  2 (Dziennik) zapisuje ostatnią zakładkę. layout_version=8 resetuje
  poprzedni wysoki rozmiar okna, zachowując położenie w miarę możliwości.
- Zachowano poprawki Fix3, czcionkę Segoe UI, osiem motywów, ikony,
  skalowanie, przyciąganie okna, wyszukiwanie NAS, SendToNAS.ini,
  zasoby i CMakeLists.txt (flagi kompilacji bez zmian).
- W tej wersji wdrożono wyłącznie wariant zakładek, bez alternatywnego
  układu standardowego i Mini.
- Testy symulacji wspólnej kolejki, geometrii (70–200%), literałów
  i struktury kodu przeszły poprawnie. Nie testowano kompilacji MSVC
  ani rzeczywistego interfejsu Win32.

Fix4 CompactTabs (przeglad calego kodu, poprawki przeniesione na wersje z zakladkami):
- Dziennik (RichEdit): ustawiony limit tekstu (EM_EXLIMITTEXT). Wczesniej, po przekroczeniu
  domyslnego limitu (ok. 32-64 tys. znakow), nowe wpisy przestawaly sie pokazywac. Pole
  "Linki" ma limit 1 MB (wklejanie duzych list).
- Ustawienia NAS: zamkniecie przyciskiem X / klawiszem Esc wznawia teraz odswiezanie monitora
  Download Station tak samo jak przycisk "Zamknij".
- Adres DSM: biale znaki na poczatku i koncu sa obcinane (wklejony adres dawal blad WinHTTP 12006).
- Komunikaty bledow: kody WinHTTP (host, polaczenie, timeout, certyfikat SSL) oraz bledy
  logowania DSM (400-410: haslo, 2FA, zablokowane IP...) sa opisane po ludzku.
- Historia wysylek: zapis (DPAPI + FlushFileBuffers) raz na zakonczenie wysylki / przy
  zamknieciu, a nie po kazdej linii dziennika (przy setkach linkow okno sie zacinalo).
- Przejrzano nowy kod zakladek i wspolnej kolejki (setPage, resizeUI, kolejka, usuwanie,
  podpowiedzi, zapis kolejki): bez dodatkowych bledow. Licznik kolejki dziala poprawnie.
- Sprawdzono: kompilacja MinGW (-Wall -Wextra) bez bledow. Nie testowano na Windowsie.
