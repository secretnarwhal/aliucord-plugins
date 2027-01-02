package com.github.secretnarwhal.securechats.menu

import com.aliucord.Logger
import com.github.secretnarwhal.securechats.Chats
import com.github.secretnarwhal.securechats.getChatName
import com.github.secretnarwhal.securechats.getMyId
import com.github.secretnarwhal.securechats.getUserName
import com.github.secretnarwhal.securechats.protocol.ALSO_OLD
import com.github.secretnarwhal.securechats.protocol.ChatText
import com.github.secretnarwhal.securechats.protocol.Engine
import com.github.secretnarwhal.securechats.protocol.Exchange
import com.github.secretnarwhal.securechats.protocol.GroupAction
import com.github.secretnarwhal.securechats.protocol.GroupState
import com.github.secretnarwhal.securechats.protocol.GroupView
import com.github.secretnarwhal.securechats.protocol.HISTORY_WARNING
import com.github.secretnarwhal.securechats.protocol.Member
import com.github.secretnarwhal.securechats.protocol.MemberState
import com.github.secretnarwhal.securechats.protocol.NO_ANSWER_TITLE
import com.github.secretnarwhal.securechats.protocol.ONLY_NEW
import com.github.secretnarwhal.securechats.protocol.Offer
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.Status
import com.github.secretnarwhal.securechats.protocol.Tone
import com.github.secretnarwhal.securechats.protocol.describeCurrent
import com.github.secretnarwhal.securechats.protocol.describeGroup
import com.github.secretnarwhal.securechats.protocol.describeMember
import com.github.secretnarwhal.securechats.protocol.describeNoAnswer
import com.github.secretnarwhal.securechats.protocol.describeOffer
import com.github.secretnarwhal.securechats.protocol.describeOther
import com.github.secretnarwhal.securechats.protocol.getAsksAgain
import com.github.secretnarwhal.securechats.protocol.getHistoryQuestion
import com.github.secretnarwhal.securechats.protocol.getRemoveText
import com.github.secretnarwhal.securechats.protocol.isIn
import com.github.secretnarwhal.securechats.protocol.needsAnswer
import com.github.secretnarwhal.securechats.protocol.sortMembers

/** Who can read a group, and who wants to */
class GroupMenu(
    chats: Chats,
    channelId: Long,
    logger: Logger,
    private val onPhrases: () -> Unit,
    onChange: () -> Unit,
) : Menu(chats, channelId, logger, onChange) {
    private enum class PageKind { PERSON, LET_IN, REMOVE }

    private class Page(val kind: PageKind, val memberId: Long)

    @Volatile private var page: Page? = null

    private fun open(kind: PageKind, member: Member) {
        page = Page(kind, member.id)
        onChange()
    }

    override fun goBack(): Boolean {
        if (page == null) return false
        page = null
        onChange()
        return true
    }

    /** Somebody else can answer at the same time, and then a page makes no sense anymore */
    private fun isPossible(kind: PageKind, member: Member) = when {
        member.state == MemberState.JOINING || member.state == MemberState.LEAVING -> false
        kind == PageKind.REMOVE -> isIn(member)
        kind == PageKind.LET_IN -> member.canLetIn && !isIn(member)
        else -> true
    }

    override fun show(views: Views, engine: Engine) {
        val view = engine.getGroupView(channelId)
        val page = page
        val member = view.members.find { it.id == page?.memberId }
        if (page == null || member == null || view.state != GroupState.IN || !isPossible(page.kind, member)) {
            this.page = null
            return views.showGroup(engine, view)
        }
        val name = getUserName(member.id)
        when (page.kind) {
            PageKind.PERSON -> views.showPerson(engine, view, member, name)
            PageKind.LET_IN -> views.showLetIn(engine, member, name)
            PageKind.REMOVE -> views.showRemove(engine, member, name)
        }
    }

    // The group

    private fun Views.showGroup(engine: Engine, view: GroupView) {
        val status = describeGroup(view)
        title("Secure chat: ${getChatName(channelId)}")
        summary(status.title, status.text, status.tone, view.state == GroupState.NONE)
        if (chats.isDamaged(channelId) && !chats.isOff(channelId)) body(DAMAGED_TEXT)
        showLostLink()
        when (status.action) {
            GroupAction.START -> action("Encrypt this group") { engine.start(channelId) }
            GroupAction.ASK -> action("Ask to be let in") { engine.askToJoin(channelId) }
            null -> {}
        }
        if (!view.hasChat) showOthers(engine, view)
        if (view.state != GroupState.NONE || chats.isDamaged(channelId)) showOffWarning()

        if (view.isSplit) showOtherSection(engine, view)
        val (waiting, others) = view.members.partition { needsAnswer(it, view.state) }
        if (waiting.isNotEmpty()) {
            section("Waiting for your answer")
            for (member in waiting) showMember(view, member)
        }
        // Above the members, so that nobody has to scroll to get out of this
        when (view.state) {
            GroupState.NONE -> if (chats.isDamaged(channelId)) showTurnOff()
            GroupState.IN, GroupState.CHOOSE -> showTurnOff()
            else -> if (!chats.isOff(channelId)) showNoAnswer(engine, view)
        }
        section("Members")
        person(getMyId(), "${getUserName(getMyId())} (you)", describeMyself(view.state))
        for (member in sortMembers(others)) showMember(view, member)
        if (view.state != GroupState.NONE) {
            section("Your messages")
            showPhrasesEntry(chats, onPhrases)
        }

        if (view.hasChat && view.others.isNotEmpty() && !view.isSplit) showOtherSection(engine, view)
    }

    private fun Views.showOtherSection(engine: Engine, view: GroupView) {
        section("Other secure chats in this group")
        showOthers(engine, view)
    }

    private fun describeMyself(state: GroupState) = when (state) {
        GroupState.IN -> Status("Can read this chat", Tone.GOOD)
        GroupState.NONE, GroupState.CHOOSE -> Status("Uses SecureChats", Tone.MUTED)
        else -> Status("Can't read new messages yet", Tone.MUTED)
    }

    private fun Views.showMember(view: GroupView, member: Member) {
        val name = getUserName(member.id)
        val hasWarning = member.exchange?.dm?.offer != null
        val isAsking = needsAnswer(member, view.state)
        val hasPage = view.state == GroupState.IN && (hasWarning || isAsking || member.canLetIn || isIn(member))
        val openPerson = { open(PageKind.PERSON, member) }
        val button = when {
            hasWarning && hasPage -> PersonButton("Check", "Check $name", ButtonStyle.DANGER, openPerson)
            !hasWarning && isAsking && member.canLetIn ->
                PersonButton("Let in", "Let $name in", ButtonStyle.PRIMARY) { open(PageKind.LET_IN, member) }
            else -> null
        }
        person(
            member.id,
            name,
            describeMember(member, view.state, view.hasChat),
            button,
            onMore = if (button != null && !hasWarning) openPerson else null,
            onOpen = if (hasPage) openPerson else null,
        )
    }

    /** The buttons are about the chats that are shown here, so they do nothing if those changed in the meantime */
    private fun Views.showOthers(engine: Engine, view: GroupView) {
        val style = if (view.hasChat) ButtonStyle.SECONDARY else ButtonStyle.PRIMARY
        if (view.state == GroupState.CHOOSE) {
            val seenIds = view.others.map { it.id }
            showChat(describeCurrent(view, getMyId(), ::getUserName), style) { engine.stay(channelId, seenIds) }
        }
        for (other in view.others) {
            showChat(describeOther(other, view, getMyId(), ::getUserName), style) { engine.askToJoin(channelId, other.id) }
        }
    }

    private fun Views.showChat(text: ChatText, style: ButtonStyle, onChoose: () -> Promise<*>) = card {
        title(text.title)
        body(text.text)
        if (text.warning != null) hint(text.warning)
        action(text.button, style, onChoose)
    }

    private fun Views.showNoAnswer(engine: Engine, view: GroupView) {
        section(NO_ANSWER_TITLE)
        body(describeNoAnswer(view))
        if (view.canStart && view.state != GroupState.REMOVED) {
            action("Start a new secure chat", ButtonStyle.SECONDARY) { engine.start(channelId) }
        }
        showOffButton()
    }

    // One member

    /** Goes back to the group once it worked */
    private fun Views.finalAction(text: String, style: ButtonStyle, onPress: () -> Promise<*>) {
        val opened = page
        action(text, style) { onPress().map { if (page === opened) page = null } }
    }

    private fun Views.showPerson(engine: Engine, view: GroupView, member: Member, name: String) {
        val exchange = member.exchange
        val offer = exchange?.dm?.offer
        header(member.id, name) { goBack() }
        status(describeMember(member, view.state, view.hasChat))
        if (exchange != null && offer != null) {
            showWarning(engine, exchange, offer, name)
        } else if (isIn(member)) {
            val session = exchange?.dm?.session
            if (exchange != null && session != null && member.canCompare) {
                showCode(engine, exchange.dm, session, name, true, exchange.channelId, exchange.partnerId)
            } else {
                body("You can compare a code with $name once both of you were online.")
            }
        } else if (member.canLetIn) {
            button("Let in") { open(PageKind.LET_IN, member) }
        }
        if (offer == null && needsAnswer(member, view.state)) {
            finalAction("Ignore", ButtonStyle.SECONDARY) { engine.ignore(channelId, member.id) }
            hint("If you ignore this, others can still let $name in.")
        }
        if (isIn(member)) button("Remove from this chat…", ButtonStyle.SECONDARY) { open(PageKind.REMOVE, member) }
    }

    private fun Views.showWarning(engine: Engine, exchange: Exchange, offer: Offer, name: String) {
        val question = describeOffer(offer, exchange.dm, name)
        body(question.text)
        action(question.accept, ButtonStyle.DANGER) { engine.accept(exchange.channelId, offer, exchange.partnerId) }
        action(question.decline, ButtonStyle.SECONDARY) { engine.decline(exchange.channelId, offer, exchange.partnerId) }
    }

    private fun Views.showLetIn(engine: Engine, member: Member, name: String) {
        header(member.id, "Let $name in?") { goBack() }
        if (member.state == MemberState.ASKS_AGAIN) status(Status(getAsksAgain(name), Tone.WARNING))
        body(getHistoryQuestion(name))
        finalAction(ONLY_NEW, ButtonStyle.PRIMARY) { engine.letIn(channelId, member.id, false, member.wish) }
        finalAction(ALSO_OLD, ButtonStyle.SECONDARY) { engine.letIn(channelId, member.id, true, member.wish) }
        hint(HISTORY_WARNING)
    }

    private fun Views.showRemove(engine: Engine, member: Member, name: String) {
        header(member.id, "Remove $name?") { goBack() }
        body(getRemoveText(name))
        finalAction("Remove from this chat", ButtonStyle.DANGER) { engine.removeMember(channelId, member.id) }
        button("Cancel", ButtonStyle.SECONDARY) { goBack() }
    }
}
