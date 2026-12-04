/*
 * TancPassService.kt — A Tánctábor-Pass üzleti logikája (jelentkezés, belépő-kiadás,
 * kapu check-in és szervezői kulcsfeloldás).
 *
 * Minden kriptográfiai műveletet a CryptoUtils modulra delegál. A jelentkezési mezőket
 * kizárólag titkosítva tárolja el az adatbázisban, a belépő QR tokenje pedig nem tartalmaz
 * személyes adatot (csak azonosítót, csoportot és lejáratot, Ed25519 aláírással).
 */
package com.magyarlapad.api.tancpass

import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpStatus
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.server.ResponseStatusException
import java.time.Instant
import java.time.temporal.ChronoUnit

@Service
class TancPassService(
    private val vaultRepo: TancPassVaultRepository,
    private val regRepo: TancPassRegistrationRepository,
    private val usedRepo: TancPassUsedTicketRepository,
    @Value("\${tancpass.organizer-password:TaborTitok2027!}") private val defaultOrganizerPassword: String,
) {

    /**
     * Inicializálja a szervezői X25519 széfet (Argon2id két sóval) és a szerver Ed25519
     * aláíró kulcspárját, ha még nem létezik az adatbázisban.
     */
    @Transactional
    fun ensureVaultInitialized(): TancPassVaultEntity {
        val existing = vaultRepo.findById(1).orElse(null)
        if (existing != null) return existing

        val orgX25519 = CryptoUtils.generateX25519KeyPair()
        val vaultKey = CryptoUtils.createOrganizerVault(defaultOrganizerPassword, orgX25519)
        val ed25519 = CryptoUtils.generateEd25519KeyPair()
        val edPubRaw = CryptoUtils.ed25519PublicKeyToRaw(ed25519.public)

        return vaultRepo.save(
            TancPassVaultEntity(
                id = 1,
                passwordSaltB64 = vaultKey.passwordSaltB64,
                passwordHashB64 = vaultKey.passwordHashB64,
                keySaltB64 = vaultKey.keySaltB64,
                keyNonceB64 = vaultKey.keyNonceB64,
                encryptedPrivateKeyB64 = vaultKey.encryptedPrivateKeyB64,
                organizerPublicKeyB64 = vaultKey.publicKeyB64,
                signingPrivateKeyB64 = CryptoUtils.b64UrlEncode(ed25519.private.encoded),
                signingPublicKeyRawB64 = CryptoUtils.b64UrlEncode(edPubRaw),
            )
        )
    }

    /** A szerver Ed25519 publikus kulcsa nyers 32 bájtban — az offline kapu oldal ezt tölti le egyszer. */
    fun getPublicKey(): TancPassPublicKeyResponse {
        val vault = ensureVaultInitialized()
        return TancPassPublicKeyResponse(publicKeyRawB64 = vault.signingPublicKeyRawB64)
    }

    /**
     * 1. folyamat: Jelentkezés mentése mezőszintű ChaCha20-Poly1305 titkosítással,
     * majd Ed25519-cel aláírt, személyes adatot nem tartalmazó belépő kiadása.
     */
    @Transactional
    fun register(req: TancPassRegisterRequest): TancPassRegisterResponse {
        val cleanName = req.name.trim()
        val cleanGroup = req.group.trim()
        if (cleanName.isBlank() || cleanGroup.isBlank()) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "A név és a csoport megadása kötelező.")
        }
        if (req.birthYear < 1920 || req.birthYear > 2026) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Érvénytelen születési év.")
        }

        val vault = ensureVaultInitialized()
        val recordId = "reg-" + CryptoUtils.b64UrlEncode(CryptoUtils.randomBytes(6))
        val ticketId = "tkt-" + CryptoUtils.b64UrlEncode(CryptoUtils.randomBytes(8))

        val orgPubKey = CryptoUtils.decodeX25519PublicKey(CryptoUtils.b64UrlDecode(vault.organizerPublicKeyB64))
        val encrypted = CryptoUtils.encryptRecord(
            recordId = recordId,
            fields = mapOf(
                "name" to cleanName,
                "birthYear" to req.birthYear.toString(),
                "group" to cleanGroup,
                "notes" to req.notes.trim(),
            ),
            organizerPublicKey = orgPubKey,
        )

        regRepo.save(
            TancPassRegistrationEntity(
                recordId = recordId,
                ticketId = ticketId,
                wrappedKeyEphemeralPubB64 = encrypted.wrappedKey.ephemeralPublicKeyB64,
                wrappedKeyNonceB64 = encrypted.wrappedKey.nonceB64,
                wrappedKeyCiphertextB64 = encrypted.wrappedKey.ciphertextB64,
                nameNonceB64 = encrypted.fields.getValue("name").nonceB64,
                nameCiphertextB64 = encrypted.fields.getValue("name").ciphertextB64,
                birthYearNonceB64 = encrypted.fields.getValue("birthYear").nonceB64,
                birthYearCiphertextB64 = encrypted.fields.getValue("birthYear").ciphertextB64,
                groupNonceB64 = encrypted.fields.getValue("group").nonceB64,
                groupCiphertextB64 = encrypted.fields.getValue("group").ciphertextB64,
                notesNonceB64 = encrypted.fields.getValue("notes").nonceB64,
                notesCiphertextB64 = encrypted.fields.getValue("notes").ciphertextB64,
            )
        )

        val expiresAt = Instant.now().plus(30, ChronoUnit.DAYS).epochSecond
        val payload = TicketPayload(
            ticketId = ticketId,
            recordId = recordId,
            group = cleanGroup,
            expiresAt = expiresAt,
        )
        val signPriv = CryptoUtils.decodeEd25519PrivateKey(CryptoUtils.b64UrlDecode(vault.signingPrivateKeyB64))
        val token = CryptoUtils.signTicket(payload, signPriv)

        return TancPassRegisterResponse(
            recordId = recordId,
            ticketId = ticketId,
            group = cleanGroup,
            expiresAt = expiresAt,
            token = token,
        )
    }

    /**
     * 2. folyamat (kapu check-in): Belépő Ed25519 aláírásának ellenőrzése és beolvasottként rögzítése.
     * Ha a belépő már szerepel a `tancpass_used_tickets` táblában, másodszorra elutasítja!
     */
    @Transactional
    fun checkIn(token: String): TancPassCheckInResponse {
        val vault = ensureVaultInitialized()
        val pubKey = CryptoUtils.rawToEd25519PublicKey(CryptoUtils.b64UrlDecode(vault.signingPublicKeyRawB64))
        val result = CryptoUtils.verifyTicket(token, pubKey)

        if (!result.valid || result.payload == null) {
            val isExpired = result.reason.contains("lejárt", ignoreCase = true)
            return TancPassCheckInResponse(
                status = if (isExpired) "EXPIRED" else "INVALID",
                message = result.reason,
                ticketId = result.payload?.ticketId,
                recordId = result.payload?.recordId,
                group = result.payload?.group,
            )
        }

        val payload = result.payload
        val alreadyUsed = usedRepo.findById(payload.ticketId).orElse(null)
        if (alreadyUsed != null) {
            return TancPassCheckInResponse(
                status = "ALREADY_USED",
                message = "Ez a belépő már be lett olvasva korábban!",
                ticketId = payload.ticketId,
                recordId = payload.recordId,
                group = payload.group,
                checkedInAt = alreadyUsed.checkedInAt.toString(),
            )
        }

        val saved = usedRepo.save(
            TancPassUsedTicketEntity(
                ticketId = payload.ticketId,
                recordId = payload.recordId,
            )
        )

        return TancPassCheckInResponse(
            status = "OK",
            message = "Érvényes belépő — belépés engedélyezve!",
            ticketId = payload.ticketId,
            recordId = payload.recordId,
            group = payload.group,
            checkedInAt = saved.checkedInAt.toString(),
        )
    }

    /**
     * 3. folyamat (szervezői széf): Argon2id jelszóval feloldja az X25519 privát kulcsot,
     * majd soronként visszafejti a jelentkezéseket. Módosított vagy átmásolt rekordnál
     * `integrityOk = false` hibával jelzi a sértett sort, míg a többi sor olvasható marad.
     */
    fun unlockAndListRegistrations(password: String): OrganizerUnlockResponse {
        val vaultEntity = ensureVaultInitialized()
        val vaultKey = OrganizerVaultKey(
            passwordSaltB64 = vaultEntity.passwordSaltB64,
            passwordHashB64 = vaultEntity.passwordHashB64,
            keySaltB64 = vaultEntity.keySaltB64,
            keyNonceB64 = vaultEntity.keyNonceB64,
            encryptedPrivateKeyB64 = vaultEntity.encryptedPrivateKeyB64,
            publicKeyB64 = vaultEntity.organizerPublicKeyB64,
        )

        val privKey = try {
            CryptoUtils.unlockOrganizerPrivateKey(password, vaultKey)
        } catch (_: Exception) {
            throw ResponseStatusException(HttpStatus.UNAUTHORIZED, "Hibás szervezői jelszó — a privát kulcs nem oldható fel.")
        }

        val usedIds = usedRepo.findAll().map { it.ticketId }.toSet()
        val rows = regRepo.findAllByOrderByCreatedAtDesc()

        val decrypted = rows.map { row ->
            val encRecord = EncryptedRecord(
                recordId = row.recordId,
                wrappedKey = WrappedRecordKey(
                    ephemeralPublicKeyB64 = row.wrappedKeyEphemeralPubB64,
                    nonceB64 = row.wrappedKeyNonceB64,
                    ciphertextB64 = row.wrappedKeyCiphertextB64,
                ),
                fields = mapOf(
                    "name" to EncryptedField(row.nameNonceB64, row.nameCiphertextB64),
                    "birthYear" to EncryptedField(row.birthYearNonceB64, row.birthYearCiphertextB64),
                    "group" to EncryptedField(row.groupNonceB64, row.groupCiphertextB64),
                    "notes" to EncryptedField(row.notesNonceB64, row.notesCiphertextB64),
                ),
            )
            try {
                val plain = CryptoUtils.decryptRecord(encRecord, privKey)
                DecryptedRegistrationDto(
                    recordId = row.recordId,
                    ticketId = row.ticketId,
                    name = plain["name"],
                    birthYear = plain["birthYear"],
                    group = plain["group"],
                    notes = plain["notes"],
                    createdAt = row.createdAt.toString(),
                    checkedIn = row.ticketId in usedIds,
                    integrityOk = true,
                )
            } catch (_: Exception) {
                DecryptedRegistrationDto(
                    recordId = row.recordId,
                    ticketId = row.ticketId,
                    name = null,
                    birthYear = null,
                    group = null,
                    notes = null,
                    createdAt = row.createdAt.toString(),
                    checkedIn = row.ticketId in usedIds,
                    integrityOk = false,
                    error = "SÉRTETT INTEGRITÁS (AEAD tag / AAD hiba): a rekordot módosították vagy átmásolták az adatbázisban!",
                )
            }
        }

        return OrganizerUnlockResponse(
            totalCount = decrypted.size,
            registrations = decrypted,
        )
    }

    /** Demó nézet (1. jelenet): a nyers, titkosított adatbázis-sorok előnézete. */
    fun getRawEncryptedRows(): List<EncryptedDbRowDto> =
        regRepo.findAllByOrderByCreatedAtDesc().map { row ->
            EncryptedDbRowDto(
                recordId = row.recordId,
                ticketId = row.ticketId,
                wrappedKeyPreview = row.wrappedKeyCiphertextB64.take(28) + "…",
                nameCiphertextPreview = row.nameCiphertextB64.take(28) + "…",
                birthYearCiphertextPreview = row.birthYearCiphertextB64.take(24) + "…",
                groupCiphertextPreview = row.groupCiphertextB64.take(24) + "…",
                notesCiphertextPreview = row.notesCiphertextB64.take(28) + "…",
                createdAt = row.createdAt.toString(),
            )
        }
}
