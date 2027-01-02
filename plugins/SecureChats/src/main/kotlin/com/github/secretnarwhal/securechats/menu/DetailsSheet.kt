package com.github.secretnarwhal.securechats.menu

import android.os.Bundle
import android.view.View
import com.aliucord.Utils
import com.aliucord.utils.DimenUtils
import com.aliucord.widgets.BottomSheet
import com.github.secretnarwhal.securechats.protocol.DETAILS
import com.github.secretnarwhal.securechats.protocol.Details
import com.github.secretnarwhal.securechats.protocol.Status
import com.github.secretnarwhal.securechats.protocol.Tone

/** How one message is encrypted */
class DetailsSheet(private val details: Details) : BottomSheet() {
    override fun onViewCreated(view: View, bundle: Bundle?) {
        super.onViewCreated(view, bundle)
        setPadding(DimenUtils.defaultPadding)
        Views(requireContext(), linearLayout).showDetails(details)
    }
}

private fun Views.showDetails(details: Details) {
    title(DETAILS)
    summary(details.summary.title, details.summary.text, details.summary.tone, false)
    for (note in details.notes) status(Status(note, Tone.WARNING))
    for (row in details.rows) fact(row.label, row.value)
    if (details.raw == null && details.files.isEmpty()) return

    section("What Discord sees")
    if (details.phrase != null) body("“${details.phrase}”, with this hidden in it:")
    if (details.raw != null) {
        raw(details.raw)
        button("Copy", ButtonStyle.SECONDARY) {
            Utils.setClipboard("Message", details.raw)
            Utils.showToast("Copied")
        }
    }
    for (file in details.files) fact(file.label, file.value)
}
