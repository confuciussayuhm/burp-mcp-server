package burp.mcp.history

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ProxyHandlerCaptureStoreTest {

    private val paymentRequest = RequestIdentity("POST", "/api/transfer", "bank.example")
    private val deviceTraffic = RequestIdentity("GET", "/WebObjects/MZStore.woa/wa/storeFront", "store.vendor.example")

    private val paymentRaw =
        "POST /api/transfer HTTP/1.1\r\nHost: bank.example\r\n\r\n{\"amount\":\"1.00\"}"

    @Test
    fun `hands out the capture of the item's own message`() {
        val store = ProxyHandlerCaptureStore()
        store.recordRequest(2999, paymentRequest, paymentRaw)
        store.recordResponse(2999, "HTTP/1.1 200 OK\r\n\r\n{\"status\":\"ok\"}")

        val capture = store.forItem(2999, paymentRequest)

        assertSame(paymentRaw, capture?.requestRaw)
        assertEquals("HTTP/1.1 200 OK\r\n\r\n{\"status\":\"ok\"}", capture?.responseRaw)
    }

    @Test
    fun `withholds the capture when the ids have shifted onto another message`() {
        // History item 2999 is the payment; in the store, 2999 is an unrelated background request.
        val reports = mutableListOf<String>()
        val store = ProxyHandlerCaptureStore(onMismatch = { reports += it })
        store.recordRequest(2998, paymentRequest, paymentRaw)
        store.recordRequest(2999, deviceTraffic, null)
        store.recordResponse(2999, "HTTP/1.1 200 OK\r\n\r\n{\"storefront\":143441}")

        assertNull(store.forItem(2999, paymentRequest))
        assertEquals(1, reports.size)
        assertTrue(reports.single().contains("store.vendor.example"), reports.single())
        assertTrue(reports.single().contains("bank.example/api/transfer"), reports.single())
    }

    @Test
    fun `reports a withheld capture once however often the item is read`() {
        val reports = mutableListOf<String>()
        val store = ProxyHandlerCaptureStore(onMismatch = { reports += it })
        store.recordRequest(3003, deviceTraffic, null)

        repeat(3) { store.forItem(3003, paymentRequest) }

        assertEquals(1, reports.size)
    }

    @Test
    fun `withholds a response capture whose request was never recorded`() {
        val store = ProxyHandlerCaptureStore()
        store.recordResponse(3016, "HTTP/1.1 200 OK\r\n\r\n{\"storefront\":143441}")

        assertNull(store.forItem(3016, paymentRequest))
    }

    @Test
    fun `withholds a capture when the item's own request cannot be read`() {
        val store = ProxyHandlerCaptureStore()
        store.recordRequest(3016, paymentRequest, paymentRaw)

        assertNull(store.forItem(3016, null))
    }

    @Test
    fun `drops what an earlier message left under an id a new request reuses`() {
        val store = ProxyHandlerCaptureStore()
        store.recordRequest(7, deviceTraffic, null)
        store.recordResponse(7, "HTTP/1.1 200 OK\r\n\r\n{\"storefront\":143441}")
        store.recordRequest(7, paymentRequest, paymentRaw)

        val capture = store.forItem(7, paymentRequest)

        assertSame(paymentRaw, capture?.requestRaw)
        assertNull(capture?.responseRaw)
    }

    @Test
    fun `keeps a rewrite that adds a query parameter on the same destination`() {
        val signed = RequestIdentity("post", "/api/transfer?sig=abc", "BANK.example:443")

        assertTrue(signed.sameDestination(paymentRequest))
    }

    @Test
    fun `tells hosts and paths apart`() {
        assertFalse(RequestIdentity("POST", "/api/transfer", "api.bank.example").sameDestination(paymentRequest))
        assertFalse(RequestIdentity("POST", "/api/beneficiary", "bank.example").sameDestination(paymentRequest))
        assertFalse(RequestIdentity("GET", "/api/transfer", "bank.example").sameDestination(paymentRequest))
    }

    @Test
    fun `has no identity when a part is missing`() {
        assertNull(RequestIdentity.of("POST", "/api/transfer", null))
        assertNull(RequestIdentity.of("POST", " ", "bank.example"))
    }
}
