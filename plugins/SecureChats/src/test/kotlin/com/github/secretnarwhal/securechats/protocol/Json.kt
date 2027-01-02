package com.github.secretnarwhal.securechats.protocol

/** Only for the vectors, so that the tests don't need another library */
class Json(private val value: Any?) {
    operator fun get(name: String) = Json((value as Map<*, *>).let { check(name in it) { "No $name" }.run { it[name] } })

    fun text() = value as String

    fun text(name: String) = get(name).text()

    fun boolean() = value as Boolean

    fun int() = (value as Long).toInt()

    fun list() = (value as List<*>).map { Json(it) }

    companion object {
        fun parse(text: String) = Json(Parser(text).value())
    }

    private class Parser(private val text: String) {
        private var i = 0

        private fun peek(): Char {
            while (text[i].isWhitespace()) i++
            return text[i]
        }

        private fun expect(char: Char) {
            check(peek() == char) { "Expected $char at $i" }
            i++
        }

        fun value(): Any? = when (peek()) {
            '{' -> LinkedHashMap<String, Any?>().also { map ->
                items('{', '}') {
                    val name = string()
                    expect(':')
                    map[name] = value()
                }
            }
            '[' -> ArrayList<Any?>().also { list -> items('[', ']') { list.add(value()) } }
            '"' -> string()
            else -> word()
        }

        private fun items(start: Char, end: Char, read: () -> Unit) {
            expect(start)
            while (peek() != end) {
                read()
                if (peek() == ',') i++
            }
            i++
        }

        private fun string(): String {
            expect('"')
            val end = text.indexOf('"', i)
            val parts = text.substring(i, end).split("\\u")
            i = end + 1
            return parts[0] + parts.drop(1).joinToString("") { it.take(4).toInt(16).toChar() + it.drop(4) }
        }

        private fun word(): Any? {
            val start = i
            while (text[i].isLetterOrDigit()) i++
            return when (val word = text.substring(start, i)) {
                "true" -> true
                "false" -> false
                "null" -> null
                else -> word.toLong()
            }
        }
    }
}
