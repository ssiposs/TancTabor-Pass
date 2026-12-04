/*
 * Models.kt — A Tánctábor-Pass adatbázis-entitásai és REST DTO-i.
 *
 * Három táblát definiál:
 * 1) `tancpass_vault` — a szervező Argon2id-vel védett X25519 kulcsa és a szerver Ed25519 kulcspárja.
 * 2) `tancpass_registrations` — a jelentkezők mezőnként ChaCha20-Poly1305-tel titkosított adatai;
 *    a táblában SEMMILYEN olvasható név, születési év vagy megjegyzés nem szerepel!
 * 3) `tancpass_used_tickets` — a kapuban már beolvasott belépők azonosítói (másolás elleni védelem).
 */
package com.magyarlapad.api.tancpass

import jakarta.persistence.*
import java.time.Instant

// ─── JPA Entitások ──────────────────────────────────────────────────────────────

@Entity
@Table(name = "tancpass_vault")
class TancPassVaultEntity(
    @Id
    val id: Int = 1,

    // Szervezői jelszó Argon2id hash (1. só)
    @Column(nullable = false, length = 128)
    val passwordSaltB64: String,

    @Column(nullable = false, length = 128)
    val passwordHashB64: String,

    // Szervezői X25519 privát kulcs titkosítva (2. só + ChaCha20-Poly1305)
    @Column(nullable = false, length = 128)
    val keySaltB64: String,

    @Column(nullable = false, length = 64)
    val keyNonceB64: String,

    @Column(nullable = false, columnDefinition = "TEXT")
    val encryptedPrivateKeyB64: String,

    @Column(nullable = false, columnDefinition = "TEXT")
    val organizerPublicKeyB64: String,

    // Szerver Ed25519 kulcspár a belépő QR-kódok aláírásához
    @Column(nullable = false, columnDefinition = "TEXT")
    val signingPrivateKeyB64: String,

    // Nyers 32 bájtos Ed25519 publikus kulcs Base64URL-ben (közvetlenül TweetNaCl-hez)
    @Column(nullable = false, length = 128)
    val signingPublicKeyRawB64: String,
)

@Entity
@Table(name = "tancpass_registrations")
class TancPassRegistrationEntity(
    @Id
    @Column(length = 64)
    val recordId: String,

    @Column(nullable = false, length = 64)
    val ticketId: String,

    // Becsomagolt 32 bájtos rekordkulcs (efemer X25519 + HKDF-SHA256 + ChaCha20-Poly1305)
    @Column(nullable = false, columnDefinition = "TEXT")
    val wrappedKeyEphemeralPubB64: String,

    @Column(nullable = false, length = 64)
    val wrappedKeyNonceB64: String,

    @Column(nullable = false, columnDefinition = "TEXT")
    val wrappedKeyCiphertextB64: String,

    // Titkosított mezők (mindegyik külön 12 bájtos nonce + AAD: "recordId:fieldName")
    @Column(nullable = false, length = 64)
    val nameNonceB64: String,
    @Column(nullable = false, columnDefinition = "TEXT")
    val nameCiphertextB64: String,

    @Column(nullable = false, length = 64)
    val birthYearNonceB64: String,
    @Column(nullable = false, columnDefinition = "TEXT")
    val birthYearCiphertextB64: String,

    @Column(nullable = false, length = 64)
    val groupNonceB64: String,
    @Column(nullable = false, columnDefinition = "TEXT")
    val groupCiphertextB64: String,

    @Column(nullable = false, length = 64)
    val notesNonceB64: String,
    @Column(nullable = false, columnDefinition = "TEXT")
    val notesCiphertextB64: String,

    @Column(nullable = false)
    val createdAt: Instant = Instant.now(),
)

@Entity
@Table(name = "tancpass_used_tickets")
class TancPassUsedTicketEntity(
    @Id
    @Column(length = 64)
    val ticketId: String,

    @Column(nullable = false, length = 64)
    val recordId: String,

    @Column(nullable = false)
    val checkedInAt: Instant = Instant.now(),
)

// ─── REST DTO-k ─────────────────────────────────────────────────────────────────

data class TancPassRegisterRequest(
    val name: String,
    val birthYear: Int,
    val group: String,
    val notes: String = "",
)

data class TancPassRegisterResponse(
    val recordId: String,
    val ticketId: String,
    val group: String,
    val expiresAt: Long,
    val token: String, // base64url(json).base64url(ed25519_sig)
)

data class TancPassPublicKeyResponse(
    val algorithm: String = "Ed25519",
    val publicKeyRawB64: String,
)

data class TancPassCheckInRequest(
    val token: String,
)

data class TancPassCheckInResponse(
    val status: String, // "OK" | "ALREADY_USED" | "INVALID" | "EXPIRED"
    val message: String,
    val ticketId: String? = null,
    val recordId: String? = null,
    val group: String? = null,
    val checkedInAt: String? = null,
)

data class OrganizerUnlockRequest(
    val password: String,
)

data class DecryptedRegistrationDto(
    val recordId: String,
    val ticketId: String,
    val name: String?,
    val birthYear: String?,
    val group: String?,
    val notes: String?,
    val createdAt: String,
    val checkedIn: Boolean,
    val integrityOk: Boolean,
    val error: String? = null,
)

data class OrganizerUnlockResponse(
    val totalCount: Int,
    val registrations: List<DecryptedRegistrationDto>,
)

data class EncryptedDbRowDto(
    val recordId: String,
    val ticketId: String,
    val wrappedKeyPreview: String,
    val nameCiphertextPreview: String,
    val birthYearCiphertextPreview: String,
    val groupCiphertextPreview: String,
    val notesCiphertextPreview: String,
    val createdAt: String,
)
