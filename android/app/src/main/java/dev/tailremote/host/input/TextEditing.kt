package dev.tailremote.host.input

/**
 * Pure UTF-16 text editing used by the accessibility node editor.
 *
 * Selections are normalized and snapped to code-point boundaries so a remote edit cannot
 * split a surrogate pair. An unavailable selection (either index negative) appends at the
 * end, matching the accessibility fallback rule.
 */
object TextEditing {
    data class Edit(
        val text: String,
        val selectionStart: Int,
        val selectionEnd: Int
    )

    data class NodeReading(
        val text: String,
        val selectionStart: Int,
        val selectionEnd: Int
    )

    /**
     * A node may be read or edited only when it is editable, enabled and not a password
     * field. Callers must check this before touching text, hint or selection. The post-edit
     * read-back re-checks it on the newly focused node so focus moving to a password field
     * cannot expose that field's content.
     */
    fun editableNodeAllowed(
        isEditable: Boolean,
        isEnabled: Boolean,
        isPassword: Boolean
    ): Boolean = isEditable && isEnabled && !isPassword

    /**
     * Read node content only after the eligibility check. When the flags reject the node,
     * none of the reader lambdas run, so password content is never fetched or returned.
     */
    fun readEditableNode(
        isEditable: Boolean,
        isEnabled: Boolean,
        isPassword: Boolean,
        readText: () -> String?,
        readHint: () -> String?,
        readSelectionStart: () -> Int,
        readSelectionEnd: () -> Int
    ): NodeReading? {
        if (!editableNodeAllowed(isEditable, isEnabled, isPassword)) return null
        val text = editableText(readText(), readHint()) ?: return null
        return NodeReading(text, readSelectionStart(), readSelectionEnd())
    }

    /**
     * AccessibilityNodeInfo.getText() returns the hint while an EditText is empty. Treat
     * a raw value equal to the hint as empty so an edit never writes the hint back as
     * real content. A real value identical to the hint is indistinguishable through the
     * accessibility API and is therefore also treated as empty.
     */
    fun editableText(rawText: String?, hintText: String?): String? {
        if (rawText == null) return null
        if (hintText != null && rawText == hintText) return ""
        return rawText
    }

    fun selection(text: String, start: Int, end: Int): Edit {
        if (start < 0 || end < 0) {
            return Edit(text, text.length, text.length)
        }
        val a = minOf(start, end).coerceIn(0, text.length)
        val b = maxOf(start, end).coerceIn(0, text.length)
        if (a == b) {
            val cursor = snapCursor(text, a)
            return Edit(text, cursor, cursor)
        }
        val s = snapStart(text, a)
        val e = snapEnd(text, b).coerceAtLeast(s)
        return Edit(text, s, e)
    }

    fun insert(text: String, selectionStart: Int, selectionEnd: Int, insert: String): Edit {
        val base = selection(text, selectionStart, selectionEnd)
        val updated = base.text.substring(0, base.selectionStart) + insert +
            base.text.substring(base.selectionEnd)
        val cursor = base.selectionStart + insert.length
        return Edit(updated, cursor, cursor)
    }

    fun deleteBackward(text: String, selectionStart: Int, selectionEnd: Int): Edit {
        val base = selection(text, selectionStart, selectionEnd)
        if (base.selectionStart != base.selectionEnd) {
            val updated = base.text.removeRange(base.selectionStart, base.selectionEnd)
            return Edit(updated, base.selectionStart, base.selectionStart)
        }
        val cursor = base.selectionStart
        if (cursor == 0) return base
        val start = if (cursor >= 2 &&
            base.text[cursor - 1].isLowSurrogate() &&
            base.text[cursor - 2].isHighSurrogate()
        ) {
            cursor - 2
        } else {
            cursor - 1
        }
        val updated = base.text.removeRange(start, cursor)
        return Edit(updated, start, start)
    }

    fun deleteForward(text: String, selectionStart: Int, selectionEnd: Int): Edit {
        val base = selection(text, selectionStart, selectionEnd)
        if (base.selectionStart != base.selectionEnd) {
            val updated = base.text.removeRange(base.selectionStart, base.selectionEnd)
            return Edit(updated, base.selectionStart, base.selectionStart)
        }
        val cursor = base.selectionStart
        if (cursor >= base.text.length) return base
        val end = if (cursor + 1 < base.text.length &&
            base.text[cursor].isHighSurrogate() &&
            base.text[cursor + 1].isLowSurrogate()
        ) {
            cursor + 2
        } else {
            cursor + 1
        }
        val updated = base.text.removeRange(cursor, end)
        return Edit(updated, cursor, cursor)
    }

    private fun snapCursor(text: String, index: Int): Int {
        if (index > 0 && index < text.length &&
            text[index].isLowSurrogate() && text[index - 1].isHighSurrogate()
        ) {
            return index - 1
        }
        return index
    }

    private fun snapStart(text: String, index: Int): Int {
        if (index > 0 && index < text.length &&
            text[index].isLowSurrogate() && text[index - 1].isHighSurrogate()
        ) {
            return index - 1
        }
        return index
    }

    private fun snapEnd(text: String, index: Int): Int {
        if (index > 0 && index < text.length &&
            text[index].isLowSurrogate() && text[index - 1].isHighSurrogate()
        ) {
            return index + 1
        }
        return index
    }
}
