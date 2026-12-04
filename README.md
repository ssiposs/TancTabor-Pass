# Tánctábor-Pass — Alkalmazott Kriptográfia Demó

Önálló, teljes körű (Kotlin / Spring Boot + Next.js / TypeScript + PostgreSQL) kriptográfiai demóalkalmazás: **mezőszinten titkosított tábori jelentkezés**, **adatminimalizált, offline ellenőrizhető QR-belépő** és **Argon2id-vel védett szervezői kulcsszéf**.

---

## A 4 kriptográfiai pillér

| # | Primitív / Szabvány | Szerep a rendszerben | Implementáció |
|---|---|---|---|
| **1** | **ChaCha20-Poly1305 AEAD + AAD** (RFC 8439) | Mezőszintű titkosítás és integritásvédelem. Minden rekord friss 32 B-os `DEK` kulcsot, minden mező friss 12 B-os `SecureRandom` nonce-t kap. Az `AAD = "<recordId>:<fieldName>"` megakadályozza a mezők felcserélését vagy rekordok közötti átmásolását. | JDK 21 JCA (`CryptoUtils.kt`) |
| **2** | **X25519 (ECDH) + HKDF-SHA256** (RFC 7748, RFC 5869) | Hibrid kulcscsomagolás: minden rekordhoz egyszer használatos (efemer) X25519 kulcspár készül (`e_pub`, `e_priv`). A közös titokból HKDF-SHA256 származtatja a `wrapKey`-t, amely ChaCha20-Poly1305-tel csomagolja a `DEK`-et, majd az `e_priv` azonnal megsemmisül. | JDK 21 JCA (`CryptoUtils.kt`) |
| **3** | **Ed25519** (RFC 8032) | Digitálisan aláírt, adatminimalizált QR-belépő (`base64url(json).base64url(sig)`). A QR-kód **nem tartalmaz nevet vagy megjegyzést**, csak `ticketId`, `recordId`, `group`, `expiresAt` mezőket. A kapuban a böngésző **teljesen offline** ellenőrzi a 32 B-os publikus kulccsal. | JDK 21 JCA + `tweetnacl` (`tancpass.ts`) |
| **4** | **Argon2id (2 független sóval)** (RFC 9106) | A szervezői jelszó kezelése (64 MiB memória, 3 iteráció, 1 szál): az **1. só** (`passwordSalt`) konstans idejű hitelesítésre szolgál, a **2. só** (`keySalt`) a `KEK` kulcsot származtatja, amellyel a szervező `Org_priv` X25519 kulcsa van titkosítva. | BouncyCastle 1.78.1 (`CryptoUtils.kt`) |

---

## Projektstruktúra

```text
TancTabor-Pass/
├── api/                          # Spring Boot 3.5 + Kotlin 1.9 + Java 21 backend
│   ├── src/main/kotlin/com/magyarlapad/api/
│   │   ├── TancPassApplication.kt
│   │   ├── config/SecurityConfig.kt
│   │   └── tancpass/
│   │       ├── CryptoUtils.kt        # A 4 kriptográfiai pillér tiszta implementációja
│   │       ├── Models.kt             # 3 JPA entitás + 8 REST DTO
│   │       ├── Repositories.kt       # Spring Data JPA tárolók
│   │       ├── TancPassService.kt    # Üzleti logika (regisztráció, check-in, széf)
│   │       ├── TancPassController.kt # 5 REST végpont (/api/tancpass/*)
│   │       └── TancPassSeeder.kt     # 4 kitalált tesztjelentkező induláskor
│   └── src/test/kotlin/com/magyarlapad/api/tancpass/
│       ├── CryptoUtilsTest.kt        # 5 kriptográfiai egységteszt
│       └── TancPassControllerTest.kt # 2 teljes folyamat integrációs teszt
├── web/                          # Next.js 16 + React 19 + TypeScript frontend
│   ├── app/
│   │   ├── page.tsx                  # Átirányítás: / -> /pass
│   │   └── pass/
│   │       ├── page.tsx              # 1. Jelentkezés + QR belépő + dekódolt JSON
│   │       ├── kapu/page.tsx         # 2. Kapu (kamera + offline Ed25519 + hamisítás gomb)
│   │       └── admin/page.tsx        # 3. Szervezői széf (Argon2id + nyers DB előnézet)
│   ├── lib/tancpass.ts               # REST kliens + offline TweetNaCl ellenőrző
│   └── __tests__/lib/tancpass.test.ts# 3 offline Ed25519 Vitest egységteszt
└── docker-compose.yml            # PostgreSQL 16 + API + Web egy paranccsal
```

---

## Adatbázis-séma és REST végpontok

### 3 adatbázis-tábla (PostgreSQL)
1. `tancpass_vault` — a szervező Argon2id jelszó-hash-e (1. só), az Argon2id-vel + ChaCha20-Poly1305-tel titkosított X25519 privát kulcsa (2. só), valamint a szerver Ed25519 aláíró kulcspárja.
2. `tancpass_registrations` — mezőnként titkosított jelentkezések (`wrapped_key_*`, `name_*`, `birth_year_*`, `group_*`, `notes_*`). Egyetlen olvasható név vagy megjegyzés sem tárolódik nyílt szövegként.
3. `tancpass_used_tickets` — a már beolvasott belépők azonosítói (duplikált belépés elleni védelem).

### 5 REST végpont (`/api/tancpass`)
- `GET /api/tancpass/public-key` — nyers 32 bájtos Ed25519 publikus kulcs (Base64URL) a kapu offline ellenőrzéséhez.
- `POST /api/tancpass/register` — mezőnkénti titkosítás + aláírt QR token kiadása.
- `POST /api/tancpass/checkin` — Ed25519 aláírás- és egyszeri használat ellenőrzés (`OK` / `ALREADY_USED` / `INVALID` / `EXPIRED`).
- `POST /api/tancpass/admin/unlock` — Argon2id hitelesítés, `Org_priv` feloldása és az összes rekord visszafejtése integritás-ellenőrzéssel.
- `GET /api/tancpass/raw-db` — a nyers, titkosított adatbázissorok előnézete az 1. bemutató jelenethez.

Swagger UI: `http://localhost:8080/swagger`

---

## Gyors indítás (Docker Compose)

```bash
docker compose up --build
```

Indulás után elérhető:
- **Jelentkezés és QR belépő:** http://localhost:3000/pass
- **Kapu ellenőrző (offline Ed25519):** http://localhost:3000/pass/kapu
- **Szervezői széf és nyers DB:** http://localhost:3000/pass/admin
- **Swagger API dokumentáció:** http://localhost:8080/swagger

> **Demó szervezői jelszó:** `TaborTitok2027!` (felülírható a `TANCPASS_ORGANIZER_PASSWORD` környezeti változóval). Az alkalmazás induláskor 4 kitalált tesztrésztvevőt tölt be.

---

## A 4 élő bemutató jelenet

1. **Kiszivárgott adatbázis (titkosság):** Nyisd meg a `/pass/admin` oldalt — a `tancpass_registrations` nyers táblában minden név, csoport és megjegyzés olvashatatlan ciphertext.
2. **Adatbázis-manipuláció (AEAD + AAD integritás):** Ha egyetlen bájtot módosítasz bármely ciphertextben (vagy két mezőt felcserélsz), a ChaCha20-Poly1305 hitelesítési címke (MAC) azonnal elbukik, és a felület hibás rekordként jelzi.
3. **Hamisított QR-belépő offline elutasítása (Ed25519):** A `/pass` oldalon létrehozott belépőt nyisd meg a `/pass/kapu` oldalon, kapcsold be az *Offline mód szimulációt*, majd kattints a **Csoport átírása (hamisítás)** gombra — a böngésző hálózat nélkül azonnal elutasítja.
4. **Dupla belépés és szervezői feloldás (Argon2id):** Online módban a második beolvasás `MÁR BEOLVASVA!` státuszt ad. A `/pass/admin` oldalon rossz jelszóra `401`, a helyes jelszóra (`TaborTitok2027!`) pedig feloldódik az `Org_priv` és visszafejtődik a teljes lista.

---

## Tesztek futtatása

### Backend (JUnit 5 + Spring Boot MockMvc + H2)
```bash
cd api
./gradlew test
```
*(Dockerrel, helyi Java nélkül:)*
```bash
docker run --rm -v "$(pwd)/api:/app" -w /app gradle:8.11-jdk21 gradle test --no-daemon
```

### Frontend (Vitest + TweetNaCl)
```bash
cd web
npm install
npm test
npm run build
```
