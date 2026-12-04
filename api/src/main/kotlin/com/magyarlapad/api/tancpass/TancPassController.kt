/*
 * TancPassController.kt — A Tánctábor-Pass REST végpontjai (/api/tancpass/...).
 *
 * Öt végpontot nyújt a három folyamathoz:
 * - POST /api/tancpass/register     — új jelentkezés (titkosított mentés + aláírt QR token)
 * - GET  /api/tancpass/public-key   — szerver Ed25519 publikus kulcs (offline kapu ellenőrzéshez)
 * - POST /api/tancpass/checkin      — kapu beléptetés (aláírás + lejárat + egyszeri használat)
 * - POST /api/tancpass/admin/unlock — szervezői széf feloldása Argon2id jelszóval
 * - GET  /api/tancpass/raw-db       — demó nézet: nyers titkosított adatbázis-sorok
 */
package com.magyarlapad.api.tancpass

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.*

@RestController
@RequestMapping("/api/tancpass")
@Tag(name = "Tánctábor-Pass (Kriptográfia Demó)", description = "Titkosított jelentkezés és offline ellenőrizhető aláírt QR belépő")
class TancPassController(private val service: TancPassService) {

    @GetMapping("/public-key")
    @Operation(summary = "Szerver Ed25519 publikus kulcs lekérése (nyers 32 bájt, Base64URL)")
    fun getPublicKey(): ResponseEntity<TancPassPublicKeyResponse> =
        ResponseEntity.ok(service.getPublicKey())

    @PostMapping("/register")
    @Operation(summary = "Jelentkezés mentése ChaCha20-Poly1305 titkosítással + Ed25519 aláírt belépő kiadása")
    fun register(@RequestBody request: TancPassRegisterRequest): ResponseEntity<TancPassRegisterResponse> =
        ResponseEntity.status(HttpStatus.CREATED).body(service.register(request))

    @PostMapping("/checkin")
    @Operation(summary = "Belépő ellenőrzése és beolvasottként rögzítése (duplikátum-szűréssel)")
    fun checkIn(@RequestBody request: TancPassCheckInRequest): ResponseEntity<TancPassCheckInResponse> =
        ResponseEntity.ok(service.checkIn(request.token))

    @PostMapping("/admin/unlock")
    @Operation(summary = "Szervezői X25519 privát kulcs feloldása Argon2id jelszóval és a lista visszafejtése")
    fun unlock(@RequestBody request: OrganizerUnlockRequest): ResponseEntity<OrganizerUnlockResponse> =
        ResponseEntity.ok(service.unlockAndListRegistrations(request.password))

    @GetMapping("/raw-db")
    @Operation(summary = "Demó nézet: a tárolt titkosított adatbázis-sorok nyers ciphertext előnézete")
    fun rawDb(): ResponseEntity<List<EncryptedDbRowDto>> =
        ResponseEntity.ok(service.getRawEncryptedRows())
}
