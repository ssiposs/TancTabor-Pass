/*
 * Repositories.kt — Spring Data JPA adatbázis-hozzáférés a Tánctábor-Pass három táblájához.
 */
package com.magyarlapad.api.tancpass

import org.springframework.data.jpa.repository.JpaRepository

interface TancPassVaultRepository : JpaRepository<TancPassVaultEntity, Int>

interface TancPassRegistrationRepository : JpaRepository<TancPassRegistrationEntity, String> {
    fun findAllByOrderByCreatedAtDesc(): List<TancPassRegistrationEntity>
}

interface TancPassUsedTicketRepository : JpaRepository<TancPassUsedTicketEntity, String>
