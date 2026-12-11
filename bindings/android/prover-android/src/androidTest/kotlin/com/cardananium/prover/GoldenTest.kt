package com.cardananium.prover

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The byte gate through the Kotlin API: the conformance fixtures the measurement library embeds,
 * proved at the goldens' seed, hash to the recorded digests. They need the measurement AAR
 * (`-Ppnp.bench=true`), whose `pnp_fixture_prove_tx` the shim finds at run time; on the release
 * library the test skips (and fails under `pnpStrict=1`).
 */
class GoldenTest {
    private suspend fun fixture(prover: TransactionProver, name: String, seed: Long = 42): ByteArray = try {
        prover.proveFixture(name, seed)
    } catch (e: ProverException.UnsupportedSize) {
        Support.unavailable("the library has no embedded fixtures: build the AAR with -Ppnp.bench=true")
    } catch (e: ProverException.Artefacts) {
        Support.unavailable("the measurement library carries no fixture $name: build it while the fixture cache holds them (ci/fetch-fixtures.sh)")
    }

    /** The embedded fixtures (ledger 8) at seed 42 hash to the goldens. */
    @Test
    fun theEmbeddedFixturesMatchTheGoldens(): Unit = runBlocking {
        val prover = Support.prover(Network.Testnet02)
        for (golden in Support.goldens) {
            val proven = fixture(prover, golden.name)
            assertEquals(golden.name, golden.proofs.toLong(), prover.progress().proofsTotal)
            assertEquals("${golden.name} seed 42", golden.sha256, Support.sha256(proven))
            println("${golden.name} seed 42: ${proven.size} B, sha256 ${Support.sha256(proven)} == golden")
        }
        assertEquals(GpuBackend.CPU, prover.gpuStatus().backend)
    }

    /** The same fixture proved through the call queue twice at one seed: the same bytes. */
    @Test
    fun aSeedGivesTheSameBytesEveryTime(): Unit = runBlocking {
        val prover = Support.prover(Network.Testnet02)
        val first = fixture(prover, "shielded-transfer")
        val second = fixture(prover, "shielded-transfer")
        assertEquals(Support.goldens[0].sha256, Support.sha256(first))
        assertEquals(first.toList(), second.toList())
        assertTrue(fixture(prover, "empty-offer", seed = 7).isNotEmpty())
    }

    /** The fixtures are ledger 8 transactions: a ledger 9 prover refuses them. */
    @Test
    fun theEmbeddedFixturesAreLedger8(): Unit = runBlocking {
        val prover = Support.prover(Network.Ledger9)
        try {
            prover.proveFixture("empty-offer", 42)
            fail("a ledger 9 prover proved a ledger 8 fixture")
        } catch (e: ProverException.UnsupportedSize) {
            Support.unavailable("the library has no embedded fixtures: build the AAR with -Ppnp.bench=true")
        } catch (e: ProverException.Format) {
            assertEquals(ProverException.FORMAT, e.code)
        }
    }

    @Test
    fun aNameThatIsNotEmbeddedIsUnsupported(): Unit = runBlocking {
        try {
            Support.prover(Network.Testnet02).proveFixture("no-such-fixture", 42)
            fail()
        } catch (e: ProverException.UnsupportedSize) {
            assertEquals(ProverException.UNSUPPORTED_SIZE, e.code)
        }
    }
}
