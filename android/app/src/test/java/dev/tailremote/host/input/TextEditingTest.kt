package dev.tailremote.host.input

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class TextEditingTest {
    private fun assertEdit(edit: TextEditing.Edit, text: String, start: Int, end: Int) {
        assertEquals(text, edit.text)
        assertEquals(start, edit.selectionStart)
        assertEquals(end, edit.selectionEnd)
    }

    @Test
    fun unavailableSelectionAppendsAtEnd() {
        assertEdit(TextEditing.selection("abc", -1, -1), "abc", 3, 3)
        assertEdit(TextEditing.selection("abc", 1, -1), "abc", 3, 3)
    }

    @Test
    fun selectionClampsAndOrders() {
        assertEdit(TextEditing.selection("abc", 99, 50), "abc", 3, 3)
        assertEdit(TextEditing.selection("abc", -5, 1), "abc", 3, 3)
        assertEdit(TextEditing.selection("abc", 2, 0), "abc", 0, 2)
        assertEdit(TextEditing.selection("abc", 0, 2), "abc", 0, 2)
    }

    @Test
    fun insertReplacesSelectionAndPlacesCursorAfterInsert() {
        assertEdit(TextEditing.insert("hello world", 6, 11, "there"), "hello there", 11, 11)
        assertEdit(TextEditing.insert("abc", 1, 1, "X"), "aXbc", 2, 2)
        assertEdit(TextEditing.insert("", 0, 0, "start"), "start", 5, 5)
    }

    @Test
    fun insertHandlesUnicodeAndSurrogatePairs() {
        assertEdit(TextEditing.insert("ab", 1, 1, "😀"), "a😀b", 3, 3)
        assertEdit(TextEditing.insert("a中b", 1, 2, "文"), "a文b", 2, 2)
        val midPair = TextEditing.insert("a😀b", 2, 2, "X")
        assertEquals("aX😀b", midPair.text)
        assertEquals(2, midPair.selectionStart)
    }

    @Test
    fun backspaceDeletesSelectionOrPreviousCodePoint() {
        assertEdit(TextEditing.deleteBackward("hello", 1, 4), "ho", 1, 1)
        assertEdit(TextEditing.deleteBackward("abc", 3, 3), "ab", 2, 2)
        assertEdit(TextEditing.deleteBackward("a😀b", 3, 3), "ab", 1, 1)
        assertEdit(TextEditing.deleteBackward("a中b", 2, 2), "ab", 1, 1)
        assertEdit(TextEditing.deleteBackward("abc", 0, 0), "abc", 0, 0)
        assertEdit(TextEditing.deleteBackward("abc", -1, -1), "ab", 2, 2)
    }

    @Test
    fun deleteForwardDeletesSelectionOrNextCodePoint() {
        assertEdit(TextEditing.deleteForward("hello", 2, 4), "heo", 2, 2)
        assertEdit(TextEditing.deleteForward("abc", 1, 1), "ac", 1, 1)
        assertEdit(TextEditing.deleteForward("a😀b", 1, 1), "ab", 1, 1)
        assertEdit(TextEditing.deleteForward("a中b", 1, 1), "ab", 1, 1)
        assertEdit(TextEditing.deleteForward("abc", 3, 3), "abc", 3, 3)
        assertEdit(TextEditing.deleteForward("abc", -1, -1), "abc", 3, 3)
    }

    @Test
    fun selectionsSnapToCodePointBoundaries() {
        val text = "a😀b"
        val mid = TextEditing.selection(text, 2, 2)
        assertEquals(1, mid.selectionStart)
        assertEquals(1, mid.selectionEnd)
        val spanning = TextEditing.selection(text, 1, 2)
        assertEquals(1, spanning.selectionStart)
        assertEquals(3, spanning.selectionEnd)
        val endingMid = TextEditing.selection(text, 0, 2)
        assertEquals(0, endingMid.selectionStart)
        assertEquals(3, endingMid.selectionEnd)
    }

    @Test
    fun emptyAndSingleCharacterText() {
        assertEdit(TextEditing.insert("", 0, 0, "x"), "x", 1, 1)
        assertEdit(TextEditing.deleteBackward("x", 1, 1), "", 0, 0)
        assertEdit(TextEditing.deleteForward("x", 0, 0), "", 0, 0)
    }

    @Test
    fun newlineInsertUsesNormalEditing() {
        assertEdit(TextEditing.insert("ab", 1, 1, "\n"), "a\nb", 2, 2)
    }

    @Test
    fun hintOnlyEditableFieldReadsAsEmpty() {
        assertEquals("", TextEditing.editableText("Tap, then type", "Tap, then type"))
        assertEdit(TextEditing.insert("", -1, -1, "h"), "h", 1, 1)
    }

    @Test
    fun typedTextIsKeptWhenHintOrNoHintExists() {
        assertEquals("h", TextEditing.editableText("h", "Tap, then type"))
        assertEquals("hello", TextEditing.editableText("hello", null))
        assertEquals("", TextEditing.editableText("", ""))
        assertEquals(null, TextEditing.editableText(null, "Tap, then type"))
        // A real value equal to the hint cannot be distinguished and is treated as empty.
        assertEquals("", TextEditing.editableText("Tap, then type", "Tap, then type"))
    }

    @Test
    fun passwordNodeIsRejectedBeforeAnyTextOrSelectionRead() {
        var textReads = 0
        var selectionReads = 0
        val reading = TextEditing.readEditableNode(
            isEditable = true,
            isEnabled = true,
            isPassword = true,
            readText = { textReads++; "secret" },
            readHint = { textReads++; "hint" },
            readSelectionStart = { selectionReads++; 6 },
            readSelectionEnd = { selectionReads++; 6 }
        )
        assertNull(reading)
        assertEquals(0, textReads)
        assertEquals(0, selectionReads)
    }

    @Test
    fun postEditReadBackRejectsFreshPasswordFocusBeforeReading() {
        val initial = TextEditing.readEditableNode(
            isEditable = true,
            isEnabled = true,
            isPassword = false,
            readText = { "hello" },
            readHint = { null },
            readSelectionStart = { 5 },
            readSelectionEnd = { 5 }
        )
        assertEquals(TextEditing.NodeReading("hello", 5, 5), initial)

        var textReads = 0
        val fresh = TextEditing.readEditableNode(
            isEditable = true,
            isEnabled = true,
            isPassword = true,
            readText = { textReads++; "hunter2" },
            readHint = { textReads++; "Password" },
            readSelectionStart = { 7 },
            readSelectionEnd = { 7 }
        )
        assertNull(fresh)
        assertEquals(0, textReads)
    }

    @Test
    fun nonEditableOrDisabledNodeIsRejectedBeforeAnyTextRead() {
        var textReads = 0
        val notEditable = TextEditing.readEditableNode(
            isEditable = false,
            isEnabled = true,
            isPassword = false,
            readText = { textReads++; "secret" },
            readHint = { textReads++; null },
            readSelectionStart = { 0 },
            readSelectionEnd = { 0 }
        )
        assertNull(notEditable)
        val disabled = TextEditing.readEditableNode(
            isEditable = true,
            isEnabled = false,
            isPassword = false,
            readText = { textReads++; "secret" },
            readHint = { textReads++; null },
            readSelectionStart = { 0 },
            readSelectionEnd = { 0 }
        )
        assertNull(disabled)
        assertEquals(0, textReads)
    }
}
