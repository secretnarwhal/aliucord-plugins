package com.github.secretnarwhal.securechats.protocol

import java.util.regex.Pattern

// The phrases that people without the plugin see instead of an encrypted message.
// The patterns have no \w, \s, \d or \b, because those mean something else on Android

const val DEFAULT_PHRASE = "Encrypted message"

/** In UTF-16 units */
const val MAX_PHRASE = 100
const val MAX_PHRASES = 50

data class PhraseSettings(
    /** Off if somebody with an old version can't read hidden messages */
    val isOn: Boolean = true,
    val phrases: List<String> = listOf(DEFAULT_PHRASE),
    val isShuffled: Boolean = false,
)

private const val SPACES = "\\t-\\r\\x{20}\\x{a0}\\x{1680}\\x{2000}-\\x{200a}\\x{2028}\\x{2029}\\x{202f}\\x{205f}\\x{3000}\\x{feff}"
private const val WORD = "A-Za-z0-9_"

private val CUSTOM_EMOJI = Pattern.compile("<a?:[$WORD]{2,32}:[0-9]{17,20}>")
private val ANY_SPACE = Pattern.compile("[$SPACES]+")

private val INVISIBLE = Pattern.compile(
    "[\\x{ad}\\x{61c}\\x{180e}\\x{200b}\\x{200e}\\x{200f}\\x{202a}-\\x{202e}\\x{2060}-\\x{206f}\\x{feff}\\x{fff9}-\\x{fffb}\\x{e0100}-\\x{e01ef}]",
)

/** Joiners are also in emojis and in some languages, so those are only removed next to a space or each other */
private val LOOSE_JOINER = Pattern.compile("(^|[$SPACES\\x{200c}\\x{200d}])[\\x{200c}\\x{200d}]+|[\\x{200c}\\x{200d}]+(?=[$SPACES]|$)")

/** These are only part of the flags of England, Scotland and Wales */
private val LOOSE_TAGS = Pattern.compile("(^|[^\\x{1f3f4}\\x{e0000}-\\x{e007f}])[\\x{e0000}-\\x{e007f}]+")

/** Look empty, but aren't spaces */
private val EMPTY = Pattern.compile(
    "[$SPACES\\x{115f}\\x{1160}\\x{2800}\\x{3164}\\x{ffa0}\\x{17b4}\\x{17b5}\\x{fe00}-\\x{fe0f}\\x{34f}]",
)

private fun remove(pattern: Pattern, text: String) = pattern.matcher(text).replaceAll("")

/** Android versions don't agree on what a group that isn't there is replaced with */
private fun removeAfterGroup(pattern: Pattern, text: String) = buildString {
    val matcher = pattern.matcher(text)
    var end = 0
    while (matcher.find()) {
        append(text, end, matcher.start())
        append(matcher.group(1).orEmpty())
        end = matcher.end()
    }
    append(text, end, text.length)
}

/** As it is sent. What was copied from a hidden message must not become part of another one */
fun cleanPhrase(phrase: String): String {
    val visible = removeAfterGroup(LOOSE_TAGS, remove(INVISIBLE, phrase))
    return removeAfterGroup(LOOSE_JOINER, ANY_SPACE.matcher(visible).replaceAll(" ")).trim()
}

private class Rule(pattern: String, val reason: String) {
    val pattern: Pattern = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE)
}

/** Each has a reason that is shown under the phrase */
private val RULES = listOf(
    Rule("@(?:everyone|here|silent)(?![$WORD])", "Can't have @everyone, @here or @silent"),
    Rule("<(?:[@#/]|t:|id:)", "Can't mention people or channels"),
    Rule("://|(?<![$WORD])www\\.|(?<![$WORD])discord(?:app)?\\.[$WORD]", "Can't have a link"),
    Rule(":(?=[0-9]*[a-z_])[$WORD]{2,}:", "Use the emoji itself, not its name"),
    Rule("^[/!+#>$;\\-]|^\\.(?!\\.)|^s/|^[0-9]+\\. ", "Can't start like a command or a list"),
    Rule("[*_`\\\\]|~~|\\|\\|", "Can't have * _ ` \\ ~~ or ||"),
)

private val PASSWORD_MESSAGE = Pattern.compile("[$WORD+/=\\-]{36,}")

/** Of this plugin or of EncryptDMs */
private fun isEncryptedLooking(text: String) = parse(text) != null || PASSWORD_MESSAGE.matcher(text).matches()

/** Why a phrase can't be used, or null if it can. [others] are those before it in the list */
fun getPhraseProblem(phrase: String, others: List<String> = emptyList()): String? {
    val text = cleanPhrase(phrase)
    if (remove(EMPTY, text).isEmpty()) return "Write something, or remove it"
    if (text.length > MAX_PHRASE) return "Too long, use up to $MAX_PHRASE characters"
    if (isEncryptedLooking(text)) return "Looks like an encrypted message"
    val withoutEmojis = remove(CUSTOM_EMOJI, text)
    val rule = RULES.find { it.pattern.matcher(withoutEmojis).find() }
    if (rule != null) return rule.reason
    return if (others.any { cleanPhrase(it) == text }) "Already in the list" else null
}

/** What can be sent, without what the user is still typing */
fun getValidPhrases(phrases: List<String>): List<String> =
    phrases.filterIndexed { i, phrase -> getPhraseProblem(phrase, phrases.take(i)) == null }.take(MAX_PHRASES).map { cleanPhrase(it) }

/** The phrases in the order in which they should be tried for the next message. Never the [last] one first, if there are others */
fun getNextPhrases(settings: PhraseSettings, last: String?): List<String> {
    val valid = getValidPhrases(settings.phrases)
    val next = valid.indexOfFirst { it == last } + 1
    val inOrder = valid.drop(next) + valid.take(next)
    return if (settings.isShuffled) inOrder.filter { it != last }.shuffled() + inOrder.filter { it == last } else inOrder
}

/** The line under the name of the list */
fun describePhrases(settings: PhraseSettings): String {
    if (!settings.isOn) return "Off"
    val valid = getValidPhrases(settings.phrases)
    return if (valid.size > 1) "${valid.size} phrases" else valid.firstOrNull() ?: DEFAULT_PHRASE
}
