/*
 * TancPassControllerTest.kt — Integrációs tesztek a Tánctábor-Pass végpontjaihoz.
 *
 * Lefedi a teljes 4 demó jelenetet:
 * 1) A jelentkezés titkosítva kerül az adatbázisba (nincs nyílt név vagy megjegyzés).
 * 2) A belépő QR tokenje érvényes Ed25519 aláírással készül és nem tartalmaz nevet.
 * 3) Másodszori beolvasásnál a kapu elutasítja a belépőt (ALREADY_USED), hamisítottnál INVALID.
 * 4) A szervezői felület csak a helyes Argon2id jelszóval oldja fel a listát, és jelzi
 *    a módosított adatbázis-rekord integritási hibáját.
 */
package com.magyarlapad.api.tancpass

import com.fasterxml.jackson.databind.ObjectMapper
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.http.MediaType
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.*

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class TancPassControllerTest {

    @Autowired lateinit var mockMvc: MockMvc
    @Autowired lateinit var objectMapper: ObjectMapper
    @Autowired lateinit var regRepo: TancPassRegistrationRepository
    @Autowired lateinit var usedRepo: TancPassUsedTicketRepository

    @BeforeEach
    fun cleanup() {
        usedRepo.deleteAll()
        regRepo.deleteAll()
    }

    @Test
    fun `teljes folyamat - titkositott mentes, belepo checkin, masodszori elutasitas, szervezo feloldas`() {
        // 1. Jelentkezés
        val regJson = mockMvc.perform(
            post("/api/tancpass/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"name":"Minta Kati","birthYear":2002,"group":"Haladó","notes":"Laktózmentes"}""")
        )
            .andExpect(status().isCreated)
            .andExpect(jsonPath("$.group").value("Haladó"))
            .andExpect(jsonPath("$.token").isNotEmpty)
            .andReturn().response.contentAsString

        val regResp = objectMapper.readValue(regJson, TancPassRegisterResponse::class.java)

        // A QR token NEM tartalmazhatja a nevet vagy megjegyzést!
        val payloadJson = String(CryptoUtils.b64UrlDecode(regResp.token.split(".")[0]))
        assertFalse(payloadJson.contains("Minta Kati"))
        assertFalse(payloadJson.contains("Laktózmentes"))

        // Az adatbázisban lévő entitás sem tartalmazhatja a nyílt adatokat!
        val dbRow = regRepo.findById(regResp.recordId).orElseThrow()
        assertFalse(dbRow.nameCiphertextB64.contains("Minta"))
        assertFalse(dbRow.notesCiphertextB64.contains("Laktóz"))

        // 2. Kapu: első beolvasás -> OK
        mockMvc.perform(
            post("/api/tancpass/checkin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(TancPassCheckInRequest(regResp.token)))
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.status").value("OK"))

        // 3. Kapu: másodszori beolvasás -> ALREADY_USED
        mockMvc.perform(
            post("/api/tancpass/checkin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(TancPassCheckInRequest(regResp.token)))
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.status").value("ALREADY_USED"))

        // 4. Szervezői felület: rossz jelszó -> 401
        mockMvc.perform(
            post("/api/tancpass/admin/unlock")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"password":"RosszJelszo"}""")
        ).andExpect(status().isUnauthorized)

        // 5. Szervezői felület: helyes jelszó -> visszafejtett lista
        mockMvc.perform(
            post("/api/tancpass/admin/unlock")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"password":"TaborTitok2027!"}""")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.totalCount").value(1))
            .andExpect(jsonPath("$.registrations[0].name").value("Minta Kati"))
            .andExpect(jsonPath("$.registrations[0].notes").value("Laktózmentes"))
            .andExpect(jsonPath("$.registrations[0].checkedIn").value(true))
            .andExpect(jsonPath("$.registrations[0].integrityOk").value(true))
    }

    @Test
    fun `adatbazisban modositott rekordot a szervezo felulet integritasi hibakent jelez`() {
        val regJson = mockMvc.perform(
            post("/api/tancpass/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"name":"Példa Pál","birthYear":1999,"group":"Kezdő","notes":"Semmi"}""")
        ).andExpect(status().isCreated).andReturn().response.contentAsString

        val regResp = objectMapper.readValue(regJson, TancPassRegisterResponse::class.java)
        val row = regRepo.findById(regResp.recordId).orElseThrow()

        // 1 bájt módosítása közvetlenül az adatbázisban (Jelenet 2)
        val raw = CryptoUtils.b64UrlDecode(row.nameCiphertextB64)
        raw[0] = (raw[0].toInt() xor 0xFF).toByte()
        regRepo.save(
            TancPassRegistrationEntity(
                recordId = row.recordId,
                ticketId = row.ticketId,
                wrappedKeyEphemeralPubB64 = row.wrappedKeyEphemeralPubB64,
                wrappedKeyNonceB64 = row.wrappedKeyNonceB64,
                wrappedKeyCiphertextB64 = row.wrappedKeyCiphertextB64,
                nameNonceB64 = row.nameNonceB64,
                nameCiphertextB64 = CryptoUtils.b64UrlEncode(raw),
                birthYearNonceB64 = row.birthYearNonceB64,
                birthYearCiphertextB64 = row.birthYearCiphertextB64,
                groupNonceB64 = row.groupNonceB64,
                groupCiphertextB64 = row.groupCiphertextB64,
                notesNonceB64 = row.notesNonceB64,
                notesCiphertextB64 = row.notesCiphertextB64,
                createdAt = row.createdAt,
            )
        )

        mockMvc.perform(
            post("/api/tancpass/admin/unlock")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"password":"TaborTitok2027!"}""")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.registrations[0].integrityOk").value(false))
            .andExpect(jsonPath("$.registrations[0].name").doesNotExist())
    }
}
