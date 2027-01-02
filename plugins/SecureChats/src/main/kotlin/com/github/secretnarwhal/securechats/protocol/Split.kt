package com.github.secretnarwhal.securechats.protocol

import java.util.regex.Pattern

// Texts that don't fit in one message. Every part is a normal message, so this isn't part of the protocol

private const val FENCE = "```"
private const val CLOSING = "\n$FENCE"
private const val JOINER = 0x200D
private val LANGUAGE = Pattern.compile("[A-Za-z0-9_+#.-]{1,20}(?=\n)")
private val EMPTY_LINES = Pattern.compile("(?:[ \t]*\n)+")

/** Words are only cut if there is nothing else */
private val SPACES = Pattern.compile("() +")

/** Where a part can end. The whitespace there is left out. The first group is still in the part */
private val BREAKS = listOf(
    Pattern.compile("()\n(?:[ \t]*\n)+"),
    Pattern.compile("()\n"),
    Pattern.compile("([.!?…][\"'”’)\\]]*) +|([。！？])"),
    SPACES,
)

/** Code points that belong to the one before */
private val EXTENDING = listOf(
    0x0300..0x036F,
    0x0591..0x05C7,
    0x0610..0x061A,
    0x064B..0x065F,
    0x093A..0x094F,
    0x0E31..0x0E31,
    0x0E34..0x0E3A,
    0x0E47..0x0E4E,
    JOINER..JOINER,
    0x20D0..0x20FF,
    0x3099..0x309A,
    0xFE00..0xFE0F,
    0x1F3FB..0x1F3FF,
    0xE0020..0xE007F,
    0xE0100..0xE01EF,
)

/** Two of them are a flag */
private val REGIONAL = 0x1F1E6..0x1F1FF

private fun isExtending(point: Int) = EXTENDING.any { point >= it.first && point <= it.last }

private fun isRegional(point: Int) = point >= REGIONAL.first && point <= REGIONAL.last

private fun getSize(point: Int) = when {
    point < 0x80 -> 1
    point < 0x800 -> 2
    point < 0x10000 -> 3
    else -> 4
}

/** There is no [rest] if everything fits */
class TextPart(val part: String, val rest: String? = null)

/** [bytes] is the length before it in UTF-8. [isClean] is whether it isn't inside something that is shown as one character */
private class Position(val index: Int, val bytes: Int, val isClean: Boolean)

/** All places between two code points */
private fun getPositions(text: String): List<Position> {
    val positions = ArrayList<Position>()
    var bytes = 0
    var previous = 0
    var regional = 0
    var index = 0
    while (index < text.length) {
        val point = text.codePointAt(index)
        val isClean = !isExtending(point) && previous != JOINER && !(isRegional(point) && regional % 2 == 1)
        positions.add(Position(index, bytes, isClean))
        regional = if (isRegional(point)) regional + 1 else 0
        previous = point
        bytes += getSize(point)
        index += Character.charCount(point)
    }
    positions.add(Position(text.length, bytes, true))
    return positions
}

private class CodeBlock(val start: Int, val contentStart: Int, val contentEnd: Int, val opening: String) {
    val end get() = contentEnd + FENCE.length
}

private fun getCodeBlocks(text: String): List<CodeBlock> {
    val blocks = ArrayList<CodeBlock>()
    var start = text.indexOf(FENCE)
    while (start >= 0) {
        val matcher = LANGUAGE.matcher(text.substring(start + FENCE.length))
        val language = if (matcher.lookingAt()) matcher.group() else ""
        val contentStart = start + FENCE.length + if (language.isEmpty()) 0 else language.length + 1
        val contentEnd = text.indexOf(FENCE, contentStart)
        // Discord shows one that is never closed as normal text
        if (contentEnd < 0) break
        blocks.add(CodeBlock(start, contentStart, contentEnd, "$FENCE$language\n"))
        start = text.indexOf(FENCE, contentEnd + FENCE.length)
    }
    return blocks
}

/** isBlank() fails in Discord, which has another version of a class that it needs */
private fun isEmpty(text: String) = text.trim().isEmpty()

private fun withoutEmptyLines(text: String): String {
    val matcher = EMPTY_LINES.matcher(text)
    return if (matcher.lookingAt()) text.substring(matcher.end()) else text
}

/** A part ends at [end], and the one after it starts at [next] */
private class Break(val end: Int, val next: Int)

private class Splitter(private val text: String, private val maxBytes: Int) {
    private val positions = getPositions(text)
    private val blocks = getCodeBlocks(text)
    private val sizes = HashMap<Int, Int>().apply { for (it in positions) put(it.index, it.bytes) }

    private fun getSizeBefore(index: Int) = sizes.getValue(index)

    private fun findBlock(index: Int) = blocks.find { index > it.start && index < it.end }

    private fun canEnd(index: Int): Boolean {
        val block = findBlock(index)
        // Not in its fences, and not before its first code
        if (block != null && (index > block.contentEnd || index <= block.contentStart || isEmpty(text.substring(block.contentStart, index)))) {
            return false
        }
        return index > 0 && getSizeBefore(index) + (if (block == null) 0 else CLOSING.length) <= maxBytes
    }

    private fun finish(part: String, rest: String): TextPart = when {
        part.isEmpty() -> splitFirst(rest, maxBytes)
        isEmpty(rest) -> TextPart(part)
        else -> TextPart(part, withoutEmptyLines(rest))
    }

    private fun cut(end: Int, next: Int): TextPart {
        val block = findBlock(end)
        val part = text.substring(0, end).trimEnd()
        return when {
            block == null -> finish(part, text.substring(next))
            // Nothing else is in the block, so it ends here anyway
            isEmpty(text.substring(end, block.contentEnd)) -> finish(part + CLOSING, text.substring(block.end))
            else -> finish(part + CLOSING, block.opening + withoutEmptyLines(text.substring(next)))
        }
    }

    /** The last place where this part can end */
    private fun findBreak(pattern: Pattern, minBytes: Int): Break? {
        var found: Break? = null
        val matcher = pattern.matcher(text)
        while (matcher.find()) {
            val end = matcher.start() + (matcher.group(1) ?: matcher.group(2)!!).length
            val bytes = getSizeBefore(end)
            if (bytes > maxBytes) break
            if (bytes >= minBytes && canEnd(end) && !isEmpty(text.substring(0, end))) found = Break(end, matcher.end())
        }
        return found
    }

    fun split(): TextPart {
        if (positions.last().bytes <= maxBytes) return TextPart(text)

        // A short line before a long one isn't worth its own message
        for (pattern in BREAKS) {
            val found = findBreak(pattern, if (pattern === SPACES) 1 else (maxBytes + 1) / 2) ?: continue
            return cut(found.end, found.next)
        }
        val possible = positions.filter { canEnd(it.index) }
        val best = possible.lastOrNull { it.isClean } ?: possible.lastOrNull()
        if (best != null) return cut(best.index, best.index)
        // A code block that starts with more spaces than fit in a part
        val index = positions.last { it.bytes <= maxBytes }.index
        return finish(text.substring(0, index), text.substring(index))
    }
}

/**
 * The first part of a text that has more than [maxBytes] in UTF-8, and what comes after it. Only whitespace between the
 * two is lost. A code block that goes on is closed and opened again. [maxBytes] has to be at least 64
 */
fun splitFirst(text: String, maxBytes: Int): TextPart = Splitter(text, maxBytes).split()

/** All parts, in the order that they are sent in */
fun splitText(text: String, maxBytes: Int): List<String> {
    val parts = ArrayList<String>()
    var left: String? = text
    while (left != null) {
        val next = splitFirst(left, maxBytes)
        parts.add(next.part)
        left = next.rest
    }
    return parts
}
