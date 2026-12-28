# TOTP Security Suite (RFC 6238 / RFC 4226 + AES-256-GCM Vault)

Aplikacja desktopowa WPF (.NET 10) implementująca uwierzytelnianie dwuskładnikowe (2FA) w oparciu o jednorazowe kody czasowe (**TOTP**) oraz szyfrowany magazyn kluczy sekretnych (**AES-256-GCM**).

Projekt zrealizowany w ramach przedmiotu **Bezpieczeństwo Systemów Komputerowych**.

---

## 🔒 Kluczowe funkcjonalności

1. **RFC 6238 / RFC 4226 TOTP Engine:**
   - Własna implementacja algorytmu TOTP bez zewnętrznych wrapperów kryptograficznych.
   - Wykorzystanie `HMAC-SHA1` oraz `Dynamic Truncation` (obcięcie dynamiczne).
   - Ręczna implementacja kodera i dekodera **Base32** zgodnie z RFC 4648.
2. **Szyfrowany magazyn kluczy (`vault.enc`):**
   - Szyfrowanie uwierzytelnione **AES-256-GCM (AEAD)** — gwarantuje poufność oraz wykrywanie modyfikacji pliku (Authentication Tag 128-bit).
   - Derywacja klucza z hasła głównego (Master Password) przez **PBKDF2-HMAC-SHA256** (600 000 iteracji, losowy 16-bajtowy `Salt`, losowy 12-bajtowy `Nonce`).
   - Zerowanie wrażliwych buforów klucza w pamięci (`CryptographicOperations.ZeroMemory`).
   - Wskaźnik siły hasła przy tworzeniu nowego magazynu.
3. **Symulator weryfikacji 2FA (Server-Side Validation):**
   - Walidacja wprowadzanych 6-cyfrowych kodów z oknem tolerancji czasowej ($\pm 1$ krok czasowy, czyli $\pm 30$ sekund).
   - Porównanie stałoczasowe (`CryptographicOperations.FixedTimeEquals`) chroniące przed atakami czasowymi (*timing attacks*).
4. **Inspektor Kryptograficzny (podgląd na żywo):**
   - Prezentacja obliczeń RFC 4226 w czasie rzeczywistym: `Unix Timestamp`, krok czasowy $T$, pełny skrót `HMAC-SHA1`, `Offset`, 4 bajty po `Dynamic Truncation` oraz metadane zaszyfrowanego pliku `vault.enc`.
5. **Synchronizacja z aplikacjami mobilnymi:**
   - Generowanie URI `otpauth://totp/...` oraz kodów QR (`QRCoder`) zarówno przy dodawaniu konta, jak i dla już zapisanych kont.
   - Pełna zgodność z Google Authenticator, Microsoft Authenticator itp.

---

## ⚙️ Zasada działania (Matematyka pod maską)

1. **Obliczenie kroku czasowego:**
   $$T = \left\lfloor \frac{\text{Czas UNIX w sekundach}}{30} \right\rfloor$$
2. **Wyliczenie HMAC-SHA1:**
   $$\text{Hash} = \text{HMAC-SHA1}(\text{SecretKey}, T)$$
3. **Dynamic Truncation:**
   - Pobranie ostatnich 4 bitów ostatniego bajtu jako przesunięcia (`offset = hash[19] & 0x0F`).
   - Odczytanie 4 bajtów z tablicy skrótu od indeksu `offset`.
   - Wyzerowanie najbardziej znaczącego bitu (maska `0x7FFFFFFF`).
4. **Wyznaczenie 6 cyfr:**
   $$\text{TOTP} = \text{BinaryCode} \bmod 10^6$$

---

## 🚀 Uruchomienie

```bash
cd TotpAuthenticatorApp
dotnet restore
dotnet build
dotnet run
```
