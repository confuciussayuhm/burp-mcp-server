package burp.mcp.tools

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PagedItemsTest {
    @Test fun `a page reads up to its last item and renders only its own items`() {
        var read = 0
        val rendered = mutableListOf<Int>()
        val items = (0 until 40_000).asSequence().onEach { read++ }.renderedOnPage { rendered += it; "item $it" }

        assertEquals("item 39990\n\nitem 39991\n\nitem 39992\n\nitem 39993\n\nitem 39994", items.page(offset = 39_990, count = 5))
        assertEquals(39_995, read)
        assertEquals((39_990 until 39_995).toList(), rendered)
    }

    @Test fun `a page past the end, or of no items, says so`() {
        val items = sequenceOf("a", "b").renderedOnPage { it }
        assertEquals("a\n\nb", items.page(offset = 0, count = 10))
        assertEquals("Reached end of items", items.page(offset = 2, count = 10))
        assertEquals("Reached end of items", items.page(offset = 0, count = 0))
    }

    @Test fun `a negative offset or count is refused`() {
        val items = sequenceOf("a").renderedOnPage { it }
        assertEquals("Requested element count -1 is less than zero.", assertFailsWith<IllegalArgumentException> { items.page(-1, 1) }.message)
        assertEquals("Requested element count -1 is less than zero.", assertFailsWith<IllegalArgumentException> { items.page(0, -1) }.message)
    }
}
