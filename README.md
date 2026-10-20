\# TOTP Security Suite (RFC 6238 / RFC 4226)



Aplikacja desktopowa WPF (.NET 10) implementująca uwierzytelnianie dwuskładnikowe (2FA) w oparciu o jednorazowe kody czasowe (TOTP).



Projekt zrealizowany w ramach przedmiotu \*\*Bezpieczeństwo Systemów Komputerowych\*\*.



\---



\## 🔒 Kluczowe funkcjonalności



1\. \*\*RFC 6238 TOTP Engine:\*\*

&#x20;  \* Własna implementacja kryptograficznego algorytmu bez zewnętrznych wrapperów TOTP.

&#x20;  \* Wykorzystanie HMAC-SHA1 do generowania skrótu kryptograficznego.

&#x20;  \* Dynamic Truncation (obcięcie dynamiczne) zgodne ze standardem RFC 4226.

2\. \*\*Koder / Dekoder Base32:\*\*

&#x20;  \* Ręczna implementacja parsera Base32 zgodnie z RFC 4648.

3\. \*\*Synchronizacja z aplikacjami mobilnymi:\*\*

&#x20;  \* Generowanie URI `otpauth://totp/...` oraz kodów QR (QRCoder).

&#x20;  \* Pełna zgodność z Google Authenticator, Microsoft Authenticator itp.

4\. \*\*Weryfikacja po stronie serwera:\*\*

&#x20;  \* Walidacja wprowadzanych kodów z oknem tolerancji czasowej (drift window $\\pm 1$ krok czasowy, czyli $\\pm 30$ sekund).



\---



\## ⚙️ Zasada działania (Matematyka pod maską)



1\. \*\*Obliczenie kroku czasowego:\*\*

&#x20;  $$T = \\lfloor \\frac{\\text{Czas UNIX w sekundach}}{30} \\rfloor$$

2\. \*\*Wyliczenie HMAC-SHA1:\*\*

&#x20;  $$\\text{Hash} = \\text{HMAC-SHA1}(\\text{SecretKey}, T)$$

3\. \*\*Dynamic Truncation:\*\*

&#x20;  \* Pobranie ostatnich 4 bitów ostatniego bajtu jako przesunięcia (`offset`).

&#x20;  \* Odczytanie 4 bajtów z tablicy skrótu od wyznaczonego indeksu.

&#x20;  \* Wyzerowanie najbardziej znaczącego bitu (maska `0x7FFFFFFF`).

4\. \*\*Wyznaczenie 6 cyfr:\*\*

&#x20;  $$\\text{TOTP} = \\text{Wartość binarna} \\pmod{10^6}$$



\---



\## 🚀 Uruchomienie



```bash

dotnet restore

dotnet build

dotnet run

