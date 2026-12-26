package io.bandpilot.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class QmiProtocolTest {
    @Test
    fun nrMaskN78Bit77() {
        val mask = QmiProtocol.nrMask(setOf(78))
        assertEquals(64, mask.size)
        assertTrue(mask[9].toInt() and (1 shl 5) != 0) // bit 77 = byte 9, bit 5
        assertEquals(setOf(78), QmiProtocol.nrBands(mask))
    }

    @Test
    fun lteMaskRoundTrip() {
        val bands = setOf(1, 3, 8, 40, 41)
        assertEquals(bands, QmiProtocol.lteBands(QmiProtocol.lteMask(bands)))
    }

    @Test
    fun buildSetTlvsHasAllGroups() {
        val tlvs = QmiProtocol.parseTlvs(
            QmiProtocol.bytesToHex(QmiProtocol.buildSetTlvs(setOf(3), setOf(78), setOf(41, 78))),
        )
        assertTrue(tlvs.containsKey(0x15))
        assertTrue(tlvs.containsKey(0x2F))
        assertTrue(tlvs.containsKey(0x30))
        assertEquals(1, tlvs[0x17]?.get(0)?.toInt())
        assertEquals(setOf(41, 78), QmiProtocol.nrBands(tlvs[0x30]))
    }

    @Test
    fun resultOk() {
        val ok = QmiProtocol.parseTlvs("020400000000")
        assertTrue(QmiProtocol.resultOk(ok))
        val bad = QmiProtocol.parseTlvs("020401000500")
        assertTrue(!QmiProtocol.resultOk(bad))
    }
}
