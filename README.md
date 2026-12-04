# Tánctábor-Pass

Titkosított tábori jelentkezés és offline ellenőrizhető QR-belépő rendszer (Spring Boot + Kotlin, Next.js + TypeScript, PostgreSQL).

## Kriptográfiai megoldások

- **ChaCha20-Poly1305 (AEAD + AAD):** mezőszintű titkosítás és integritásvédelem.
- **X25519 (ECDH) + HKDF-SHA256:** hibrid rekordkulcs-csomagolás efemer kulcspárral.
- **Ed25519:** digitálisan aláírt, személyes adat nélküli QR-belépő offline böngészős ellenőrzéssel (`tweetnacl`).
- **Argon2id:** szervezői jelszó-hitelesítés és a privát kulcs védelme két független sóval.

## Indítás

```bash
docker compose up --build
```

Elérhető felületek:
- **Jelentkezés és QR-belépő:** http://localhost:3000/pass
- **Kapu ellenőrző (offline QR):** http://localhost:3000/pass/kapu
- **Szervezői széf:** http://localhost:3000/pass/admin
- **Swagger UI:** http://localhost:8080/swagger

> Alapértelmezett demó szervezői jelszó: `TaborTitok2027!` (felülírható a `TANCPASS_ORGANIZER_PASSWORD` környezeti változóval).

## Tesztek

**Backend (JUnit 5):**
```bash
cd api && ./gradlew test
```

**Frontend (Vitest):**
```bash
cd web && npm install && npm test
```
