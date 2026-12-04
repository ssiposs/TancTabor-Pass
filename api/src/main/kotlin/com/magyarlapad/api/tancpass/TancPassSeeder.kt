/*
 * TancPassSeeder.kt — Kizárólag kitalált (szintetikus) adatokkal tölti fel a Tánctábor-Pass
 * adatbázisát az első induláskor, hogy a demó azonnal bemutatható legyen.
 *
 * Valódi résztvevők személyes adatai soha nem kerülhetnek ebbe a fájlba!
 */
package com.magyarlapad.api.tancpass

import org.slf4j.LoggerFactory
import org.springframework.boot.ApplicationArguments
import org.springframework.boot.ApplicationRunner
import org.springframework.context.annotation.Profile
import org.springframework.stereotype.Component

@Component
@Profile("!test")
class TancPassSeeder(
    private val service: TancPassService,
    private val regRepo: TancPassRegistrationRepository,
) : ApplicationRunner {

    private val log = LoggerFactory.getLogger(javaClass)

    override fun run(args: ApplicationArguments) {
        service.ensureVaultInitialized()
        if (regRepo.count() > 0) {
            log.info("TancPassSeeder: már vannak szintetikus rekordok ({} db), kihagyva.", regRepo.count())
            return
        }

        val fakeParticipants = listOf(
            TancPassRegisterRequest("Minta Anna", 2001, "Haladó", "Gluténmentes étkezés"),
            TancPassRegisterRequest("Példa Bence", 1998, "Középhaladó", "Saját sátorral érkezik"),
            TancPassRegisterRequest("Teszt Csenge", 2012, "Gyerek", "Mogyoróallergia — szülői felügyelettel"),
            TancPassRegisterRequest("Kitalált Dániel", 1994, "Népzene (hegedű)", "Hangszeroktatásra jelentkezik"),
        )

        fakeParticipants.forEach { service.register(it) }
        log.info("TancPassSeeder: {} kitalált jelentkező titkosítva mentve.", fakeParticipants.size)
    }
}
