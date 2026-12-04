/*
 * CryptoUtilsTest.kt — A Tánctábor-Pass kriptográfiai moduljának (CryptoUtils) egységtesztjei.
 *
 * Ellenőrzi a ChaCha20-Poly1305 AEAD mezőtitkosítást, a bájtmódosítás és mező-átmásolás
 * (AAD) elleni védelmet, az X25519 + HKDF-SHA256 kulcscsomagolást, az Ed25519 belépő-aláírást
 * és lejárat-ellenőrzést, valamint az Argon2id alapú szervezői kulcsszéf feloldását.
 */
package com.magyarlapad.api.tancpass

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.time.Instant
import javax.crypto.AEADBadTagException

class CryptoUtilsTest {

    @Test
    fun `rekord titkositas es visszafejtes sikeres es a ciphertext nem tartalmazza a nyilt szoveget`() {
        val orgKp = CryptoUtils.generateX25519KeyPair()
        val input = mapOf(
            "name" to "Kovács Anna",
            "birthYear" to "2001",
            "group" to "Haladó",
            "notes" to "Gluténmentes étkezés",
        )

        val encrypted = CryptoUtils.encryptRecord("reg-001", input, orgKp.public)

        // Egyetlen titkosított mező sem tartalmazhatja a nyílt adatot
        encrypted.fields.values.forEach { ef ->
            assertFalse(ef.ciphertextB64.contains("Kovács"))
            assertFalse(ef.ciphertextB64.contains("Glutén"))
        }

        val decrypted = CryptoUtils.decryptRecord(encrypted, orgKp.private)
        assertEquals(input, decrypted)
    }

    @Test
    fun `egyetlen bajt modositasa a ciphertextben hibat dob visszafejteskor`() {
        val orgKp = CryptoUtils.generateX25519KeyPair()
        val encrypted = CryptoUtils.encryptRecord(
            "reg-002",
            mapOf("name" to "Szabó Béla", "notes" to "Nincs"),
            orgKp.public,
        )

        // 1 bájt módosítása a 'name' mező ciphertextjében
        val origField = encrypted.fields.getValue("name")
        val raw = CryptoUtils.b64UrlDecode(origField.ciphertextB64)
        raw[0] = (raw[0].toInt() xor 0xFF).toByte()
        val tamperedField = origField.copy(ciphertextB64 = CryptoUtils.b64UrlEncode(raw))
        val tamperedRecord = encrypted.copy(fields = encrypted.fields + ("name" to tamperedField))

        assertThrows<AEADBadTagException> {
            CryptoUtils.decryptRecord(tamperedRecord, orgKp.private)
        }
    }

    @Test
    fun `masik rekordba atmasolt vagy felcserelt mezo elbukik az AAD miatt`() {
        val orgKp = CryptoUtils.generateX25519KeyPair()
        val recA = CryptoUtils.encryptRecord(
            "reg-A",
            mapOf("name" to "Tóth Eszter", "notes" to "Első tábor"),
            orgKp.public,
        )

        // 1. Azonos rekordon belül két mező felcserélése (más mezőnév -> más AAD!)
        val swappedFields = recA.copy(
            fields = mapOf(
                "name" to recA.fields.getValue("notes"),
                "notes" to recA.fields.getValue("name"),
            )
        )
        assertThrows<AEADBadTagException> {
            CryptoUtils.decryptRecord(swappedFields, orgKp.private)
        }

        // 2. Másik rekordból átmásolt mező (más recordId -> más DEK és más AAD!)
        val recB = CryptoUtils.encryptRecord(
            "reg-B",
            mapOf("name" to "Nagy Péter", "notes" to "Második tábor"),
            orgKp.public,
        )
        val crossRecord = recA.copy(
            fields = recA.fields + ("name" to recB.fields.getValue("name"))
        )
        assertThrows<AEADBadTagException> {
            CryptoUtils.decryptRecord(crossRecord, orgKp.private)
        }
    }

    @Test
    fun `Ed25519 belepo alairas ervenyes es hamisitott vagy lejart belepo elutasitva`() {
        val signKp = CryptoUtils.generateEd25519KeyPair()
        val now = Instant.now().epochSecond
        val payload = TicketPayload(
            ticketId = "tkt-12345",
            recordId = "reg-001",
            group = "Kezdő",
            expiresAt = now + 3600,
        )

        val token = CryptoUtils.signTicket(payload, signKp.private)

        // 1. Érvényes belépő (nyers 32 bájtos kulcs oda-vissza konverzióval is!)
        val rawPub = CryptoUtils.ed25519PublicKeyToRaw(signKp.public)
        val restoredPub = CryptoUtils.rawToEd25519PublicKey(rawPub)
        val ok = CryptoUtils.verifyTicket(token, restoredPub, now)
        assertTrue(ok.valid)
        assertEquals(payload, ok.payload)

        // 2. Módosított csoportnév a JSON payloadban -> érvénytelen aláírás
        val parts = token.split(".")
        val fakeJson = String(CryptoUtils.b64UrlDecode(parts[0])).replace("Kezdő", "Haladó")
        val tamperedToken = "${CryptoUtils.b64UrlEncode(fakeJson.toByteArray())}.${parts[1]}"
        val tampered = CryptoUtils.verifyTicket(tamperedToken, restoredPub, now)
        assertFalse(tampered.valid)

        // 3. Lejárt belépő
        val expired = CryptoUtils.verifyTicket(token, restoredPub, now + 7200)
        assertFalse(expired.valid)
        assertTrue(expired.reason.contains("lejárt", ignoreCase = true))
    }

    @Test
    fun `Argon2id szervezo szef helyes jelszoval feloldhato rosszal elutasitva`() {
        val orgKp = CryptoUtils.generateX25519KeyPair()
        val vault = CryptoUtils.createOrganizerVault("TitkosTabor2027!", orgKp)

        // Két különböző só kell a jelszó-hashhez és a kulcstitkosításhoz
        assertNotEquals(vault.passwordSaltB64, vault.keySaltB64)
        assertTrue(CryptoUtils.verifyOrganizerPassword("TitkosTabor2027!", vault))
        assertFalse(CryptoUtils.verifyOrganizerPassword("RosszJelszo", vault))

        // Rossz jelszóval a privát kulcs nem oldható fel
        assertThrows<SecurityException> {
            CryptoUtils.unlockOrganizerPrivateKey("RosszJelszo", vault)
        }

        // Helyes jelszóval feloldható, és a rekord visszafejthető vele
        val unlockedPriv = CryptoUtils.unlockOrganizerPrivateKey("TitkosTabor2027!", vault)
        val pub = CryptoUtils.decodeX25519PublicKey(CryptoUtils.b64UrlDecode(vault.publicKeyB64))
        val enc = CryptoUtils.encryptRecord("reg-vault", mapOf("name" to "Kis Júlia"), pub)
        val dec = CryptoUtils.decryptRecord(enc, unlockedPriv)
        assertEquals("Kis Júlia", dec["name"])
    }
}
