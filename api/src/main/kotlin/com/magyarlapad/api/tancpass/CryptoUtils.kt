/*
 * CryptoUtils.kt — A Tánctábor-Pass összes kriptográfiai művelete egyetlen modulban.
 *
 * Ez a fájl valósítja meg:
 * 1) A jelentkezési mezők hitelesített titkosítását (ChaCha20-Poly1305 AEAD, 12 B nonce, AAD).
 * 2) A rekordonkénti kulcsok (DEK) hibrid védelmét a szervező X25519 publikus kulcsával
 *    (efemer X25519 ECDH + HKDF-SHA256 + ChaCha20-Poly1305).
 * 3) A személyes adat nélküli QR-belépők Ed25519 digitális aláírását és ellenőrzését.
 * 4) A szervezői jelszó és X25519 privát kulcs Argon2id alapú védelmét két külön sóval.
 *
 * Nem írunk saját kriptográfiai primitívet: kizárólag a Java 21 JCA és a BouncyCastle
 * szabványos implementációit használjuk, kriptográfiailag biztonságos SecureRandom-mal.
 */
package com.magyarlapad.api.tancpass

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.module.kotlin.registerKotlinModule
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.nio.charset.StandardCharsets
import java.security.*
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

// ─── Adatszerkezetek ────────────────────────────────────────────────────────────

/** Egyetlen titkosított mező (12 bájtos nonce + ChaCha20-Poly1305 ciphertext és 16 bájtos tag). */
data class EncryptedField(
    val nonceB64: String,
    val ciphertextB64: String,
)

/** A rekordkulcs (DEK) becsomagolt formája: efemer X25519 publikus kulcs + AEAD-del titkosított DEK. */
data class WrappedRecordKey(
    val ephemeralPublicKeyB64: String,
    val nonceB64: String,
    val ciphertextB64: String,
)

/** Egy jelentkezési rekord teljes titkosított csomagja. */
data class EncryptedRecord(
    val recordId: String,
    val wrappedKey: WrappedRecordKey,
    val fields: Map<String, EncryptedField>,
)

/** A belépő QR-kódjának JSON tartalma — személyes adatot (nevet, megjegyzést) NEM tartalmaz! */
data class TicketPayload(
    val ticketId: String,
    val recordId: String,
    val group: String,
    val expiresAt: Long, // Unix timestamp másodpercben (UTC)
)

/** A belépő ellenőrzésének eredménye. */
data class TicketVerificationResult(
    val valid: Boolean,
    val reason: String,
    val payload: TicketPayload? = null,
)

/** A szervezői jelszó Argon2id hash-e (bejelentkezéshez) és a titkosított X25519 kulcs (külön sóval). */
data class OrganizerVaultKey(
    val passwordSaltB64: String,
    val passwordHashB64: String,
    val keySaltB64: String,
    val keyNonceB64: String,
    val encryptedPrivateKeyB64: String,
    val publicKeyB64: String,
)

// ─── Kriptográfiai segédmodul ───────────────────────────────────────────────────

object CryptoUtils {

    private val secureRandom = SecureRandom()
    private val b64UrlEncoder = Base64.getUrlEncoder().withoutPadding()
    private val b64UrlDecoder = Base64.getUrlDecoder()
    private val mapper = ObjectMapper().registerKotlinModule()

    private const val AEAD_ALGO = "ChaCha20-Poly1305"
    private const val NONCE_BYTES = 12
    private const val KEY_BYTES = 32
    private const val SALT_BYTES = 16

    // Argon2id paraméterek (OWASP ajánlás: interaktív belépéshez gyors, offline törés ellen erős)
    private const val ARGON2_MEMORY_KB = 65536 // 64 MiB
    private const val ARGON2_ITERATIONS = 3
    private const val ARGON2_PARALLELISM = 1

    // X.509 SPKI prefix a nyers 32 bájtos Ed25519 publikus kulcshoz (RFC 8410)
    // Így a böngészőben futó TweetNaCl közvetlenül a nyers 32 bájtos kulcsot kapja meg.
    private val ED25519_SPKI_PREFIX = byteArrayOf(
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
    )

    // ── Véletlen és Base64URL ───────────────────────────────────────────────────

    fun randomBytes(length: Int): ByteArray = ByteArray(length).also { secureRandom.nextBytes(it) }

    fun b64UrlEncode(bytes: ByteArray): String = b64UrlEncoder.encodeToString(bytes)

    fun b64UrlDecode(str: String): ByteArray = b64UrlDecoder.decode(str)

    // ── Kulcsgenerálás (X25519 szervezői kulcs + Ed25519 aláíró kulcs) ─────────

    /** Szervezői és efemer X25519 kulcspár generálása a rekordkulcsok védelméhez (ECIES-szerű séma). */
    fun generateX25519KeyPair(): KeyPair =
        KeyPairGenerator.getInstance("X25519").generateKeyPair()

    /** Szerver Ed25519 kulcspár generálása a belépő QR-kódok digitális aláírásához. */
    fun generateEd25519KeyPair(): KeyPair =
        KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    /** Ed25519 publikus kulcs nyers 32 bájtjának kinyerése (TweetNaCl / böngésző kompatibilis). */
    fun ed25519PublicKeyToRaw(publicKey: PublicKey): ByteArray {
        val encoded = publicKey.encoded
        require(encoded.size == ED25519_SPKI_PREFIX.size + 32) { "Érvénytelen Ed25519 SPKI kulcs" }
        return encoded.copyOfRange(ED25519_SPKI_PREFIX.size, encoded.size)
    }

    /** Nyers 32 bájtos Ed25519 publikus kulcs visszaalakítása Java PublicKey objektummá. */
    fun rawToEd25519PublicKey(raw32: ByteArray): PublicKey {
        require(raw32.size == 32) { "Az Ed25519 publikus kulcs pontosan 32 bájt" }
        val spki = ED25519_SPKI_PREFIX + raw32
        return KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
    }

    fun decodeX25519PublicKey(spkiBytes: ByteArray): PublicKey =
        KeyFactory.getInstance("X25519").generatePublic(X509EncodedKeySpec(spkiBytes))

    fun decodeX25519PrivateKey(pkcs8Bytes: ByteArray): PrivateKey =
        KeyFactory.getInstance("X25519").generatePrivate(PKCS8EncodedKeySpec(pkcs8Bytes))

    fun decodeEd25519PrivateKey(pkcs8Bytes: ByteArray): PrivateKey =
        KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(pkcs8Bytes))

    // ── AEAD: ChaCha20-Poly1305 (RFC 8439) ──────────────────────────────────────

    /**
     * Egy bájt-tömb titkosítása ChaCha20-Poly1305 AEAD-del.
     * Mindig friss 12 bájtos véletlen nonce-t használ, és hozzáköti a társított adatot (AAD).
     */
    fun aeadEncrypt(key: ByteArray, plaintext: ByteArray, aad: ByteArray): EncryptedField {
        require(key.size == KEY_BYTES) { "A ChaCha20 kulcsnak 32 bájtosnak kell lennie" }
        val nonce = randomBytes(NONCE_BYTES)
        val cipher = Cipher.getInstance(AEAD_ALGO)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(plaintext)
        return EncryptedField(
            nonceB64 = b64UrlEncode(nonce),
            ciphertextB64 = b64UrlEncode(ciphertext),
        )
    }

    /**
     * ChaCha20-Poly1305 visszafejtés. Ha akár 1 bit is megváltozott a ciphertextben,
     * a nonce-ban vagy az AAD-ban, AEADBadTagException kivételt dob!
     */
    fun aeadDecrypt(key: ByteArray, field: EncryptedField, aad: ByteArray): ByteArray {
        require(key.size == KEY_BYTES) { "A ChaCha20 kulcsnak 32 bájtosnak kell lennie" }
        val nonce = b64UrlDecode(field.nonceB64)
        val ciphertext = b64UrlDecode(field.ciphertextB64)
        val cipher = Cipher.getInstance(AEAD_ALGO)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    // ── HKDF-SHA256 (RFC 5869) ──────────────────────────────────────────────────

    /** Szabványos HKDF-SHA256 kulcsszármaztatás (Extract + Expand, 32 bájtos kimenet). */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = KEY_BYTES): ByteArray {
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        // 1. Extract: PRK = HMAC-SHA256(salt, IKM)
        val prk = hmacSha256(actualSalt, ikm)
        // 2. Expand: T(1) = HMAC-SHA256(PRK, info || 0x01)
        val okm = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            val input = t + info + byteArrayOf(counter.toByte())
            t = hmacSha256(prk, input)
            val copyLen = minOf(t.size, length - offset)
            System.arraycopy(t, 0, okm, offset, copyLen)
            offset += copyLen
            counter++
        }
        return okm
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    // ── Rekord titkosítás & visszafejtés (X25519 + HKDF-SHA256 + ChaCha20-Poly1305) ─

    /**
     * Egy teljes jelentkezési rekord mezőszintű titkosítása:
     * 1. Generál egy új, véletlen 32 bájtos rekordkulcsot (DEK).
     * 2. Minden mezőt külön nonce-szal és AAD-dal (`recordId:fieldName`) titkosít.
     * 3. A rekordkulcsot becsomagolja a szervező X25519 publikus kulcsával
     *    (efemer X25519 + ECDH + HKDF-SHA256 + ChaCha20-Poly1305).
     */
    fun encryptRecord(
        recordId: String,
        fields: Map<String, String>,
        organizerPublicKey: PublicKey,
    ): EncryptedRecord {
        val dek = randomBytes(KEY_BYTES)
        try {
            // 1. Mezők titkosítása, mindegyikhez külön AAD (rekord-átmásolás elleni védelem!)
            val encryptedFields = fields.mapValues { (fieldName, value) ->
                val aad = "$recordId:$fieldName".toByteArray(StandardCharsets.UTF_8)
                aeadEncrypt(dek, value.toByteArray(StandardCharsets.UTF_8), aad)
            }

            // 2. DEK becsomagolása efemer X25519 kulcspárral (ECIES-szerű)
            val ephemeralKp = generateX25519KeyPair()
            val sharedSecret = x25519SharedSecret(ephemeralKp.private, organizerPublicKey)
            val info = "tancpass-rekordkulcs:$recordId".toByteArray(StandardCharsets.UTF_8)
            val kek = hkdfSha256(
                ikm = sharedSecret,
                salt = ephemeralKp.public.encoded,
                info = info,
            )
            val wrapped = aeadEncrypt(kek, dek, info)
            sharedSecret.fill(0)
            kek.fill(0)

            return EncryptedRecord(
                recordId = recordId,
                wrappedKey = WrappedRecordKey(
                    ephemeralPublicKeyB64 = b64UrlEncode(ephemeralKp.public.encoded),
                    nonceB64 = wrapped.nonceB64,
                    ciphertextB64 = wrapped.ciphertextB64,
                ),
                fields = encryptedFields,
            )
        } finally {
            dek.fill(0) // A nyers rekordkulcsot töröljük a memóriából
        }
    }

    /**
     * Egy titkosított rekord visszafejtése a szervező X25519 privát kulcsával.
     * Ha bármelyik mezőt módosították vagy másik rekordból másolták át,
     * a ChaCha20-Poly1305 tag / AAD ellenőrzés azonnal hibát dob!
     */
    fun decryptRecord(
        record: EncryptedRecord,
        organizerPrivateKey: PrivateKey,
    ): Map<String, String> {
        val ephPubBytes = b64UrlDecode(record.wrappedKey.ephemeralPublicKeyB64)
        val ephPubKey = decodeX25519PublicKey(ephPubBytes)
        val sharedSecret = x25519SharedSecret(organizerPrivateKey, ephPubKey)
        val info = "tancpass-rekordkulcs:${record.recordId}".toByteArray(StandardCharsets.UTF_8)
        val kek = hkdfSha256(
            ikm = sharedSecret,
            salt = ephPubBytes,
            info = info,
        )
        val dek = aeadDecrypt(
            key = kek,
            field = EncryptedField(record.wrappedKey.nonceB64, record.wrappedKey.ciphertextB64),
            aad = info,
        )
        sharedSecret.fill(0)
        kek.fill(0)

        try {
            return record.fields.mapValues { (fieldName, encField) ->
                val aad = "${record.recordId}:$fieldName".toByteArray(StandardCharsets.UTF_8)
                val plainBytes = aeadDecrypt(dek, encField, aad)
                String(plainBytes, StandardCharsets.UTF_8)
            }
        } finally {
            dek.fill(0)
        }
    }

    private fun x25519SharedSecret(privateKey: PrivateKey, publicKey: PublicKey): ByteArray {
        val ka = KeyAgreement.getInstance("X25519")
        ka.init(privateKey)
        ka.doPhase(publicKey, true)
        return ka.generateSecret()
    }

    // ── Belépő aláírás és ellenőrzés (Ed25519, RFC 8032) ────────────────────────

    /**
     * Belépő token aláírása Ed25519-cel.
     * Formátum: `base64url(json).base64url(aláírás)`
     * Az aláírás pontosan a `base64url(json)` UTF-8 bájtjaira készül, így a böngészőben
     * futó TweetNaCl egy az egyben ugyanezt a stringet tudja ellenőrizni kanonizálási hiba nélkül.
     */
    fun signTicket(payload: TicketPayload, signingPrivateKey: PrivateKey): String {
        val jsonBytes = mapper.writeValueAsBytes(payload)
        val payloadB64 = b64UrlEncode(jsonBytes)
        val sig = Signature.getInstance("Ed25519")
        sig.initSign(signingPrivateKey)
        sig.update(payloadB64.toByteArray(StandardCharsets.UTF_8))
        val signatureBytes = sig.sign()
        return "$payloadB64.${b64UrlEncode(signatureBytes)}"
    }

    /** Belépő token ellenőrzése a szerver Ed25519 publikus kulcsával (aláírás + lejárat). */
    fun verifyTicket(
        token: String,
        signingPublicKey: PublicKey,
        nowEpochSeconds: Long = Instant.now().epochSecond,
    ): TicketVerificationResult {
        val parts = token.trim().split(".")
        if (parts.size != 2) {
            return TicketVerificationResult(false, "Érvénytelen belépő formátum")
        }
        val (payloadB64, sigB64) = parts
        return try {
            val sigBytes = b64UrlDecode(sigB64)
            val sig = Signature.getInstance("Ed25519")
            sig.initVerify(signingPublicKey)
            sig.update(payloadB64.toByteArray(StandardCharsets.UTF_8))
            if (!sig.verify(sigBytes)) {
                return TicketVerificationResult(false, "Hamis vagy módosított belépő (az Ed25519 aláírás érvénytelen)")
            }
            val payload = mapper.readValue(b64UrlDecode(payloadB64), TicketPayload::class.java)
            if (payload.expiresAt < nowEpochSeconds) {
                return TicketVerificationResult(false, "A belépő lejárt", payload)
            }
            TicketVerificationResult(true, "Érvényes belépő", payload)
        } catch (_: Exception) {
            TicketVerificationResult(false, "Sérült belépő adat vagy aláírás")
        }
    }

    // ── Szervezői jelszó és kulcsfájl védelme (Argon2id két külön sóval, RFC 9106) ─

    /** Argon2id kulcsszármaztatás (32 bájt) BouncyCastle segítségével. */
    fun deriveArgon2id(password: CharArray, salt: ByteArray): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt)
            .withMemoryAsKB(ARGON2_MEMORY_KB)
            .withIterations(ARGON2_ITERATIONS)
            .withParallelism(ARGON2_PARALLELISM)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val out = ByteArray(KEY_BYTES)
        gen.generateBytes(password, out)
        return out
    }

    /**
     * Szervezői széf létrehozása:
     * - 1. só (`passwordSalt`): belépési jelszó-ellenőrzéshez (Argon2id hash)
     * - 2. só (`keySalt`): a szervező X25519 privát kulcsának titkosításához (Argon2id KEK + ChaCha20-Poly1305)
     * A két független só biztosítja, hogy a jelszó-hash kiszivárgása ne adja ki a kulcstitkosító kulcsot!
     */
    fun createOrganizerVault(password: String, organizerKeyPair: KeyPair): OrganizerVaultKey {
        val pwChars = password.toCharArray()
        val passwordSalt = randomBytes(SALT_BYTES)
        val keySalt = randomBytes(SALT_BYTES)
        val passwordHash = deriveArgon2id(pwChars, passwordSalt)
        val keyEncryptionKey = deriveArgon2id(pwChars, keySalt)
        try {
            val aad = "tancpass-organizer-x25519-key".toByteArray(StandardCharsets.UTF_8)
            val encryptedPriv = aeadEncrypt(keyEncryptionKey, organizerKeyPair.private.encoded, aad)
            return OrganizerVaultKey(
                passwordSaltB64 = b64UrlEncode(passwordSalt),
                passwordHashB64 = b64UrlEncode(passwordHash),
                keySaltB64 = b64UrlEncode(keySalt),
                keyNonceB64 = encryptedPriv.nonceB64,
                encryptedPrivateKeyB64 = encryptedPriv.ciphertextB64,
                publicKeyB64 = b64UrlEncode(organizerKeyPair.public.encoded),
            )
        } finally {
            pwChars.fill('\u0000')
            keyEncryptionKey.fill(0)
        }
    }

    /** Szervezői jelszó ellenőrzése időzítés-biztos (constant-time) összehasonlítással. */
    fun verifyOrganizerPassword(password: String, vault: OrganizerVaultKey): Boolean {
        val pwChars = password.toCharArray()
        return try {
            val expected = b64UrlDecode(vault.passwordHashB64)
            val actual = deriveArgon2id(pwChars, b64UrlDecode(vault.passwordSaltB64))
            MessageDigest.isEqual(expected, actual)
        } finally {
            pwChars.fill('\u0000')
        }
    }

    /**
     * A szervező X25519 privát kulcsának feloldása a jelszóval.
     * Rossz jelszó esetén SecurityException-t dob, és nem oldja fel a kulcsot.
     */
    fun unlockOrganizerPrivateKey(password: String, vault: OrganizerVaultKey): PrivateKey {
        if (!verifyOrganizerPassword(password, vault)) {
            throw SecurityException("Hibás szervezői jelszó")
        }
        val pwChars = password.toCharArray()
        val kek = deriveArgon2id(pwChars, b64UrlDecode(vault.keySaltB64))
        return try {
            val aad = "tancpass-organizer-x25519-key".toByteArray(StandardCharsets.UTF_8)
            val privBytes = aeadDecrypt(
                key = kek,
                field = EncryptedField(vault.keyNonceB64, vault.encryptedPrivateKeyB64),
                aad = aad,
            )
            decodeX25519PrivateKey(privBytes)
        } finally {
            pwChars.fill('\u0000')
            kek.fill(0)
        }
    }
}
